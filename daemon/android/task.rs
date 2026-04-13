//! Core functions for managing the execution of uprobestats tasks.
//! Functions should be called in the order documented.
use crate::{
    bpf_handler::poll_registry, bpf_map::binder_transaction::BinderInterfaceMapAccessor,
    is_user_build, offsets::OffsetResolverImpl, process::ProcessResolverImpl,
};
use anyhow::Result;
use binder::LazyServiceGuard;
use std::ffi::c_ulong;
use std::os::fd::OwnedFd;
use std::sync::MutexGuard;
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_bpf::{bpf_perf_event_open, bpf_ring_buffer_discard, UpdateMapElemFlags};
use uprobestats_core::config_resolver::{self, ConfigError, ResolvedTask};
use uprobestats_core::task::{TaskInterface, TaskRegistry};

/// The global state for the uprobestats daemon process.
/// - Some(ActiveState): tracks metadata when there are tasks currently running.
/// - None: means there are no tasks currently running, and the service may be stopped.
pub type GlobalState = Option<ActiveState>;

/// The active state for the uprobestats daemon process.
///
/// This is only set when there are tasks currently running.
pub struct ActiveState {
    /// The registry tracking actively polled BPF maps.
    task_registry: TaskRegistry,
    /// A guard that keeps the service alive while tasks are running.
    _lazy_service_guard: LazyServiceGuard,
}

impl Default for ActiveState {
    fn default() -> Self {
        Self::new()
    }
}

impl ActiveState {
    /// Creates a new instance of ActiveState.
    ///
    /// Should only be called when there are no existing tasks running (as in, `GlobalState` is `None`)
    pub fn new() -> Self {
        ActiveState {
            task_registry: TaskRegistry::new(),
            _lazy_service_guard: LazyServiceGuard::new(),
        }
    }
}

struct AndroidTaskInterface;
impl TaskInterface for AndroidTaskInterface {
    type Fd = OwnedFd;
    type BinderFilterMap = BinderInterfaceMapAccessor;
    type LifecycleGuard = LazyServiceGuard;

    fn attach_uprobe(
        &mut self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
    ) -> Result<Self::Fd> {
        bpf_perf_event_open(container_path, method_offset.try_into()?, pid, bpf_prog_path)
    }

    fn discard_ring_buffer(&mut self, map_path: &str) -> Result<bool> {
        bpf_ring_buffer_discard(map_path)
    }

    fn create_binder_filter_map(&mut self) -> Result<Self::BinderFilterMap> {
        BinderInterfaceMapAccessor::new()
    }

    fn add_binder_filter(
        &mut self,
        map: &Self::BinderFilterMap,
        interface: &str,
        method_ids: &[c_ulong],
    ) -> Result<()> {
        let interface = interface.to_string();
        let method_ids = method_ids.to_vec();
        map.put(&interface, &method_ids, UpdateMapElemFlags::Insert)?;
        Ok(())
    }

    fn drain_binder_filter_map(&mut self, map: &Self::BinderFilterMap) -> Result<()> {
        map.drain()
    }

    fn acquire_lifecycle_guard(&self) -> Self::LifecycleGuard {
        LazyServiceGuard::new()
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
    state.get_or_insert_with(ActiveState::new).task_registry.register_task(task)
}

/// Step 3: executes the blocking, long-running part of a task.
pub fn execute(task: &ResolvedTask) {
    uprobestats_core::task::execute(
        task,
        &mut AndroidTaskInterface,
        &mut CodegenAtomWriter::default(),
        poll_registry,
    );
}

/// Step 4: cleans up the global state.
/// - removes the BPF maps from the actively polled set
/// - if no more maps are being polled, removes the active state entirely.
///
pub fn cleanup_polled_bpf_maps(state: &mut MutexGuard<GlobalState>, task: &ResolvedTask) {
    let active_state = state
        .as_mut()
        .expect("cleanup_active_maps called with no active state. This should never happen.");

    active_state.task_registry.unregister_task(task);

    if active_state.task_registry.is_empty() {
        **state = None;
    }
}
