//! Core functions for managing the execution of uprobestats tasks.
//! Functions should be called in the order documented.
use crate::{
    bpf_handler::poll_registry, bpf_map::binder_transaction::BinderInterfaceMapAccessor,
    is_user_build, offsets::OffsetResolverImpl, process::ProcessResolverImpl,
};
use anyhow::{anyhow, bail, Result};
use binder::LazyServiceGuard;
use log::{debug, error, info, trace};
use std::{
    collections::{HashMap, HashSet},
    os::fd::{AsRawFd, OwnedFd},
    sync::MutexGuard,
    thread,
};
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_bpf::{bpf_perf_event_open, bpf_ring_buffer_discard, UpdateMapElemFlags};
use uprobestats_core::atom::{
    AtomWriter, CodegenAtom, InternalErrorBuilder, UprobeStatsInternalErrorType,
};
use uprobestats_core::bpf_types::BpfMap;
use uprobestats_core::config_resolver::{
    self, ConfigError, InterfaceConfig, ResolvedProbe, ResolvedTask,
};
use uprobestats_core::error::{ReportedToStatsd, UprobeStatsError};
use uprobestats_core::task::TaskInterface;

/// The global state for the uprobestats daemon process.
/// - Some(ActiveState): tracks metadata when there are tasks currently running.
/// - None: means there are no tasks currently running, and the service may be stopped.
pub type GlobalState = Option<ActiveState>;
/// The active state for the uprobestats daemon process.
///
/// This is only set when there are tasks currently running.
pub struct ActiveState {
    polled_bpf_maps: HashSet<BpfMap>,
    _lazy_service_guard: LazyServiceGuard,
}

impl ActiveState {
    /// Creates a new instance of ActiveState.
    ///
    /// Should only be called when there are no existing tasks running (as in, `GlobalState` is `None`)
    pub fn new(polled_bpf_maps: HashSet<BpfMap>) -> Self {
        ActiveState { polled_bpf_maps, _lazy_service_guard: LazyServiceGuard::new() }
    }
}

struct AndroidTaskInterface;
impl TaskInterface for AndroidTaskInterface {
    type Fd = OwnedFd;

    fn attach_uprobe(
        &self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
    ) -> Result<Self::Fd> {
        bpf_perf_event_open(container_path, method_offset.try_into()?, pid, bpf_prog_path)
    }

    fn discard_ring_buffer(&self, map_path: &str) -> Result<bool> {
        bpf_ring_buffer_discard(map_path)
    }
}

/// Step 1: performs the synchronous setup for a uprobestats task:
/// - parses the configuration
/// - checks guardrails
/// - resolves the BPF probes to be attached
///
/// Returns the task and the probes that were resolved.
pub fn resolve_config(config_bytes: &[u8]) -> Result<ResolvedTask, ConfigError> {
    config_resolver::resolve_config(
        config_bytes,
        is_user_build(),
        &ProcessResolverImpl {},
        &OffsetResolverImpl {},
    )
}

/// Step 2: checks for conflicts with other tasks, and updates the global state accordingly.
///
/// Once this step completes, step 4 (cleaning up the polled maps) *must* also complete.
pub fn update_polled_bpf_maps(
    state: &mut MutexGuard<GlobalState>,
    task: &ResolvedTask,
) -> Result<()> {
    let new_maps: HashSet<BpfMap> = task.bpf_maps.iter().cloned().collect();

    let polled_bpf_maps = match &mut **state {
        None => {
            **state = Some(ActiveState::new(new_maps));
            return Ok(());
        }
        Some(ref mut active_state) => &mut active_state.polled_bpf_maps,
    };

    let conflicts: Vec<_> = new_maps.intersection(polled_bpf_maps).collect();
    if !conflicts.is_empty() {
        bail!("BPF maps already in use: {:?}", conflicts);
    }

    polled_bpf_maps.extend(new_maps);
    Ok(())
}

/// Step 3: executes the blocking, long-running part of a task:
/// - sets up the BPF map for binder transaction filters.
/// - attaches the BPF probes
/// - polls the BPF maps for the specified duration
/// - drains the binder transaction filters map when done.
///
/// This step must not fail, as the following cleanup steps are always required.
pub fn execute(task: &ResolvedTask) {
    match setup_binder_transaction_filters(&task.resolved_probes) {
        Ok(map) => {
            if let Err(e) = attach_probes_and_poll_maps(task, &AndroidTaskInterface) {
                if !e.is::<ReportedToStatsd>() && !e.is::<UprobeStatsError>() {
                    CodegenAtomWriter::default().write(
                        InternalErrorBuilder::new(
                            UprobeStatsInternalErrorType::TaskExecutionFailed,
                            task.id,
                        )
                        .build(),
                    );
                }
                error!("task execution failed: {e:?}");
            }
            cleanup_binder_transaction_filters(map, task.id);
        }
        Err(e) => {
            CodegenAtomWriter::default().write(
                InternalErrorBuilder::new(
                    UprobeStatsInternalErrorType::BinderFilterSetupFailed,
                    task.id,
                )
                .build(),
            );
            error!(
                "Failed to setup binder transaction filters. Abandoning execution of task: {e:?}"
            );
        }
    }
}

/// Step 3a: sets up the BPF map for binder transaction filters.
///
/// This function iterates through the resolved probes and, if any of them are for binder
/// transactions, it creates and populates the necessary BPF map.
///
/// Once this step complete, step 3c (draining the filters) *must* also complete.
fn setup_binder_transaction_filters(
    probes: &[ResolvedProbe],
) -> Result<Option<BinderInterfaceMapAccessor>> {
    let mut maybe_binder_interface_bpf_map = None;
    for probe in probes {
        if !probe.binder_transaction_filters.is_empty() {
            let binder_interface_bpf_map = if let Some(map) = &mut maybe_binder_interface_bpf_map {
                map
            } else {
                maybe_binder_interface_bpf_map = Some(BinderInterfaceMapAccessor::new()?);
                maybe_binder_interface_bpf_map.as_mut().unwrap()
            };
            write_binder_transaction_filter_to_binder_bpf_map(&probe.binder_transaction_filters, binder_interface_bpf_map)
                .map_err(|e| {
                    // unwrap here, as if we've failed to write to the map *and* failed to drain it,
                    // something is horribly wrong.
                    match binder_interface_bpf_map.drain() {
                        Ok(()) => anyhow!("Failed to write binder transaction filter to bpf map: {}", e),
                        Err(drain_err) => anyhow!("Failed to write *and* drain binder interface bpf map. write error: {}, drain error: {}", e, drain_err),
                    }
                })?;
        }
    }
    Ok(maybe_binder_interface_bpf_map)
}

fn write_binder_transaction_filter_to_binder_bpf_map(
    binder_transaction_filters: &HashMap<String, InterfaceConfig>,
    binder_interface_bpf_map: &BinderInterfaceMapAccessor,
) -> Result<()> {
    for (interface_name, interface_config) in binder_transaction_filters {
        let method_ids = interface_config.method_ids();
        binder_interface_bpf_map.put(interface_name, &method_ids, UpdateMapElemFlags::Insert)?;
        trace!("wrote {interface_name}:{:?} to binder interface bpf map", method_ids);
    }
    Ok(())
}

/// Step 3b: executes the blocking, long-running part of a task:
/// - attaches the BPF probes
/// - polls the BPF maps for the specified duration
fn attach_probes_and_poll_maps(
    task: &ResolvedTask,
    backend: &impl TaskInterface<Fd = OwnedFd>,
) -> Result<()> {
    // Discard maps before attaching probes to ensure a clean slate.
    for map in &task.bpf_maps {
        if backend.discard_ring_buffer(map.path())? {
            info!("discarded stale values from map path {}", map.path());
        }
    }

    // keep the fds in scope so they don't get closed immediately. They will be closed when they
    // go out of scope at the end of this function.
    let _perf_event_fds: Vec<OwnedFd> = task
        .resolved_probes
        .iter()
        .map(|probe| -> Result<OwnedFd> {
            debug!(
                "attaching bpf {} to {} at {}",
                probe.bpf_program.path(),
                &probe.offsets.container_path,
                &probe.offsets.method_offset
            );
            let fd = backend
                .attach_uprobe(
                    probe.offsets.container_path.clone(),
                    probe.offsets.method_offset.try_into()?,
                    task.resolved_process.pid,
                    probe.bpf_program.path().to_string(),
                )
                .map_err(|e| {
                    error!(
                        "Failed to open BPF perf event for map_path {}: {:?}",
                        probe.bpf_program.path(),
                        e
                    );
                    CodegenAtomWriter::default().write(
                        InternalErrorBuilder::new(
                            UprobeStatsInternalErrorType::BpfProgramAttachFailed,
                            task.id,
                        )
                        .with_bpf_program(probe.bpf_program)
                        .build(),
                    );
                    ReportedToStatsd(e)
                })?;

            CodegenAtomWriter::default().write(CodegenAtom::UprobeStatsBpfAttached {
                bpf_program: probe.bpf_program,
                fully_qualified_class_name: probe
                    .method_descriptor
                    .fully_qualified_class_name
                    .clone(),
                method_name: probe.method_descriptor.method_name.clone(),
                process_name: task.resolved_process.name.clone(),
                task_id: task.id,
            });
            trace!(
                "successfully attached bpf {} to {} at {}. fd: {}",
                probe.bpf_program.path(),
                &probe.offsets.container_path,
                &probe.offsets.method_offset,
                fd.as_raw_fd(),
            );
            Ok(fd)
        })
        .collect::<Result<Vec<OwnedFd>>>()?;

    let duration = task.duration;
    let errors = thread::scope(|s| {
        let mut handles = vec![];
        for map in &task.bpf_maps {
            let task_ref = &task;
            handles.push(s.spawn(move || {
                trace!("Spawned thread for map_path: {}", map.path());
                poll_registry(*map, task_ref, duration)
                    .map_err(|e| anyhow!("poll_registry error: {}", e))
            }));
        }

        handles
            .into_iter()
            .map(|handle| handle.join().map_err(|p| anyhow!("Thread panic: {p:?}")).and_then(|r| r))
            .filter_map(|r| r.err())
            .collect::<Vec<_>>()
    });

    if !errors.is_empty() {
        let msg = errors.into_iter().map(|e| e.to_string()).collect::<Vec<String>>().join(",");
        bail!("At least one thread returned error: {}", msg);
    }

    trace!("done with task for maps: {:?}", task.bpf_maps);
    Ok(())
}

/// Step 3c: drains the binder transaction filters map.
///
/// This function iterates through the resolved probes and, if any of them are for binder
/// transactions, it drains the necessary BPF map.
///
/// This step must not fail, as the following cleanup steps are always required.
fn cleanup_binder_transaction_filters(
    binder_interface_bpf_map: Option<BinderInterfaceMapAccessor>,
    task_id: i64,
) {
    let Some(binder_interface_bpf_map) = binder_interface_bpf_map else {
        return;
    };
    if let Err(e) = binder_interface_bpf_map.drain() {
        CodegenAtomWriter::default().write(
            InternalErrorBuilder::new(
                UprobeStatsInternalErrorType::BinderFilterCleanupFailed,
                task_id,
            )
            .build(),
        );
        error!("Failed to drain binder interface bpf map: {e:?}");
    }
}

/// Step 4: cleans up the global state.
/// - removes the BPF maps from the actively polled set
/// - if no more maps are being polled, removes the active state entirely.
///
pub fn cleanup_polled_bpf_maps(state: &mut MutexGuard<GlobalState>, task: &ResolvedTask) {
    let polled_bpf_maps = match &mut **state {
        None => {
            panic!("cleanup_active_maps called with no active state. This should never happen.");
        }
        Some(ref mut active_state) => &mut active_state.polled_bpf_maps,
    };

    for map in &task.bpf_maps {
        polled_bpf_maps.remove(map);
    }

    trace!("remaining active maps: {:?}", polled_bpf_maps);

    if polled_bpf_maps.is_empty() {
        **state = None;
    }
}
