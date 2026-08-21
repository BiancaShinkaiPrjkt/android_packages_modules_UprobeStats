//! Task management core functionality
use crate::atom::{AtomWriter, CodegenAtom, InternalErrorBuilder, UprobeStatsInternalErrorType};
use crate::bpf_types::{BpfMap, BpfProgram, InternalBpfMap};
use crate::config_resolver::{
    ArgumentLocation, InterfaceConfig, ResolvedArgumentConfigs, ResolvedInstruction, ResolvedTask,
};
use crate::error::{UprobeStatsError, UprobeStatsErrorKind};
use uprobestats_proto::config::uprobestats_config::task::ValueType;

use anyhow::{Result, anyhow, bail};
use log::{debug, error, info, trace};
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::c_ulong;
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};
use uprobestats_bpf_structs::{UPROBE_COOKIE_ID_MASK, UPROBE_COOKIE_JIT_FLAG};

/// Provide the OS-dependent details necessary for managing UprobeStats tasks.
pub trait TaskInterface {
    /// The type of file descriptor returned by `attach_uprobe`.
    type Fd;

    /// The type of the binder filter map handle.
    type BinderFilterMap;

    /// Attaches a uprobe to the given method in the specified process.
    fn attach_uprobe(
        &mut self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
        cookie: u64,
    ) -> Result<Self::Fd>;

    /// Discards stale values from the specified BPF ring buffer.
    fn discard_ring_buffer(&mut self, map_path: &str) -> Result<bool>;

    /// Creates an empty binder filter map.
    fn create_binder_filter_map(&mut self, bpf_prog: BpfProgram) -> Result<Self::BinderFilterMap>;

    /// Adds a filter entry to the map.
    fn add_binder_filter(
        &mut self,
        map: &Self::BinderFilterMap,
        interface: &str,
        method_ids: &[c_ulong],
    ) -> Result<()>;

    /// Drains the specified internal BPF map by its enum type.
    fn drain_internal_map(&mut self, map: InternalBpfMap) -> Result<()>;

    /// Writes generic argument configs for a method.
    fn write_generic_argument_configs(
        &mut self,
        method_id: u64,
        configs: &ResolvedArgumentConfigs,
    ) -> Result<()>;
}

/// Tracks actively polled BPF maps and detects conflicts between tasks.
#[derive(Default)]
pub struct TaskRegistry {
    polled_bpf_maps: HashSet<BpfMap>,
}

impl TaskRegistry {
    /// Creates a new, empty task registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks if a task's maps conflict with currently active tasks.
    /// If no conflict, registers the maps.
    pub fn register_task(&mut self, task: &ResolvedTask) -> Result<()> {
        let new_maps: HashSet<BpfMap> = task.bpf_maps.iter().cloned().collect();
        let conflicts: Vec<_> = new_maps.intersection(&self.polled_bpf_maps).collect();
        if !conflicts.is_empty() {
            bail!("BPF maps already in use: {:?}", conflicts);
        }
        self.polled_bpf_maps.extend(new_maps);
        Ok(())
    }

    /// Unregisters a task's maps from the registry.
    pub fn unregister_task(&mut self, task: &ResolvedTask) {
        for map in &task.bpf_maps {
            self.polled_bpf_maps.remove(map);
        }
    }

    /// Returns true if no tasks are currently registered.
    pub fn is_empty(&self) -> bool {
        self.polled_bpf_maps.is_empty()
    }
}

/// Manages the execution of tasks, ensuring no conflicts and handling lifecycle guards.
pub struct TaskManager {
    registry: Mutex<TaskRegistry>,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskManager {
    /// Creates a new TaskManager.
    pub fn new() -> Self {
        Self { registry: Mutex::new(TaskRegistry::new()) }
    }

    /// Runs a task, checking for conflicts and acquiring lifecycle guard.
    pub fn run_task<T, W>(
        self: &Arc<Self>,
        task: ResolvedTask,
        task_interface: &mut T,
        writer: &mut W,
        poll_fn: impl Fn(BpfMap, &ResolvedTask, Duration) -> Result<()> + Sync,
    ) -> Result<()>
    where
        T: TaskInterface,
        W: AtomWriter<CodegenAtom> + Send + 'static,
    {
        // Lock the registry to check for map conflicts and register this task.
        // The temporary lock guard is dropped at the semicolon, ensuring we don't hold it during execution.
        if let Err(e) = self.registry.lock().unwrap().register_task(&task) {
            writer.write(
                InternalErrorBuilder::new(UprobeStatsInternalErrorType::TaskConflict, task.id)
                    .build(),
            );
            return Err(e);
        }

        execute(&task, task_interface, writer, poll_fn);

        self.registry.lock().unwrap().unregister_task(&task);

        Ok(())
    }
}

/// Executes the blocking, long-running part of a task.
pub fn execute<T, W>(
    task: &ResolvedTask,
    task_interface: &mut T,
    writer: &mut W,
    poll_fn: impl Fn(BpfMap, &ResolvedTask, Duration) -> Result<()> + Sync,
) where
    T: TaskInterface,
    W: AtomWriter<CodegenAtom>,
{
    // Pre-Setup Phase: Ensure a clean state and initialize BPF maps.
    if !drain_internal_maps(
        task_interface,
        task,
        writer,
        UprobeStatsInternalErrorType::BinderFilterSetupFailed,
    ) {
        return;
    }

    execute_task(task, task_interface, writer, poll_fn);

    // Teardown Phase: Unconditionally clean up internal maps after execution.
    drain_internal_maps(
        task_interface,
        task,
        writer,
        UprobeStatsInternalErrorType::BinderFilterCleanupFailed,
    );
}

/// Drains internal BPF maps to prevent stale data from prior runs or clean up after execution.
///
/// Emits `error_type` if any map fails to drain.
/// Returns `true` if all maps drained successfully, or `false` on failure.
fn drain_internal_maps<T: TaskInterface, W: AtomWriter<CodegenAtom>>(
    task_interface: &mut T,
    task: &ResolvedTask,
    writer: &mut W,
    error_type: UprobeStatsInternalErrorType,
) -> bool {
    let mut success = true;

    if let Err(e) = task_interface.drain_internal_map(InternalBpfMap::BinderInterfaces) {
        error!("Failed to clear Binder map: {:?}", e);
        success = false;
    }

    if let Err(e) = task_interface.drain_internal_map(InternalBpfMap::NfcTransceiveTidToUid) {
        error!("Failed to clear NFC map: {:?}", e);
        success = false;
    }

    if uprobestats_flags_rust::generic_instrumentation() {
        if let Err(e) = task_interface
            .drain_internal_map(InternalBpfMap::GenericInstrumentationV2BinderInterfaces)
        {
            error!("Failed to clear GenericV2 Binder map: {:?}", e);
            success = false;
        }

        if let Err(e) = task_interface
            .drain_internal_map(InternalBpfMap::GenericInstrumentationV2ArgumentConfigs)
        {
            error!("Failed to clear generic argument configs: {:?}", e);
            success = false;
        }
    }

    if !success {
        writer.write(InternalErrorBuilder::new(error_type, task.id).build());
    }

    success
}

fn execute_task<T, W>(
    task: &ResolvedTask,
    task_interface: &mut T,
    writer: &mut W,
    poll_fn: impl Fn(BpfMap, &ResolvedTask, Duration) -> Result<()> + Sync,
) where
    T: TaskInterface,
    W: AtomWriter<CodegenAtom>,
{
    // Task Setup: Write resolved configs to BPF maps
    if populate_internal_maps(task, task_interface, writer).is_err() {
        return;
    }

    // Execution Phase: Attach BPF probes and poll maps.
    let Err(e) = attach_probes_and_poll_maps(task, task_interface, writer, poll_fn) else {
        return;
    };

    let (error_type, failure_point, bpf_program, bpf_map) =
        match e.downcast_ref::<UprobeStatsError>() {
            Some(u_err) => {
                let (err_type, point) = match &u_err.kind {
                    UprobeStatsErrorKind::BpfProgramError(p) => {
                        (UprobeStatsInternalErrorType::BpfProgramError, *p)
                    }
                    UprobeStatsErrorKind::BpfDataInvalid(p) => {
                        (UprobeStatsInternalErrorType::BpfRingBufferDataInvalid, *p)
                    }
                    UprobeStatsErrorKind::BpfRingBufferPollFailed(_) => {
                        (UprobeStatsInternalErrorType::BpfRingBufferPollFailed, 0)
                    }
                    UprobeStatsErrorKind::BpfProgramAttachFailed(_) => {
                        (UprobeStatsInternalErrorType::BpfProgramAttachFailed, 0)
                    }
                    UprobeStatsErrorKind::BpfRingBufferCreateFailed(_) => {
                        (UprobeStatsInternalErrorType::BpfRingBufferCreateFailed, 0)
                    }
                    UprobeStatsErrorKind::GenericError(_) => {
                        (UprobeStatsInternalErrorType::TaskExecutionFailed, 0)
                    }
                };
                (err_type, point, u_err.bpf_program, u_err.bpf_map)
            }
            None => (UprobeStatsInternalErrorType::TaskExecutionFailed, 0, None, None),
        };

    writer.write(CodegenAtom::UprobeStatsInternalError {
        error_type,
        task_id: task.id,
        bpf_program,
        bpf_map,
        failure_point,
    });
    error!("task execution failed: {e:?}");
}

/// Performs the synchronous setup for the task.
///
/// This helper orchestrates the configuration of the BPF maps for both generic argument configs
/// and binder transaction filters.
fn populate_internal_maps<T: TaskInterface, W: AtomWriter<CodegenAtom>>(
    task: &ResolvedTask,
    task_interface: &mut T,
    writer: &mut W,
) -> Result<()> {
    setup_generic_argument_configs(task, task_interface).inspect_err(|e| {
        writer.write(
            InternalErrorBuilder::new(
                UprobeStatsInternalErrorType::BinderFilterSetupFailed,
                task.id,
            )
            .build(),
        );
        error!("Failed to setup generic argument configs: {:?}", e);
    })?;

    setup_binder_filters(task, task_interface).inspect_err(|e| {
        writer.write(
            InternalErrorBuilder::new(
                UprobeStatsInternalErrorType::BinderFilterSetupFailed,
                task.id,
            )
            .build(),
        );
        error!("Failed to setup binder transaction filters. Abandoning execution: {:?}", e);
    })?;

    Ok(())
}

/// Sets up BPF maps for binder transaction filters (both V1 and V2).
fn setup_binder_filters<T: TaskInterface>(
    task: &ResolvedTask,
    task_interface: &mut T,
) -> Result<()> {
    setup_v1_binder_filters(task, task_interface)?;
    setup_v2_binder_filters(task, task_interface)?;
    Ok(())
}

/// Sets up V1 Binder interface filters (Binder.c).
fn setup_v1_binder_filters<T: TaskInterface>(
    task: &ResolvedTask,
    task_interface: &mut T,
) -> Result<()> {
    let v1_probes: Vec<_> =
        task.resolved_probes.iter().filter(|p| !p.binder_transaction_filters.is_empty()).collect();

    if v1_probes.is_empty() {
        return Ok(());
    }

    let map = task_interface.create_binder_filter_map(BpfProgram::BinderExecTransactInternal)?;

    for probe in v1_probes {
        write_binder_transaction_filter_to_bpf_map(
            &probe.binder_transaction_filters,
            task_interface,
            &map,
        )
        .map_err(|e| {
            match task_interface.drain_internal_map(InternalBpfMap::BinderInterfaces) {
                Ok(()) => anyhow!("Failed to write binder transaction filter to bpf map: {}", e),
                Err(drain_err) => anyhow!(
                    "Failed to write *and* drain binder interface bpf map. write error: {}, drain error: {}",
                    e, drain_err
                ),
            }
        })?;
    }
    Ok(())
}

/// Sets up V2 Generic Instrumentation Binder interface filters (GenericInstrumentationV2.c).
fn setup_v2_binder_filters<T: TaskInterface>(
    task: &ResolvedTask,
    task_interface: &mut T,
) -> Result<()> {
    let mut grouped_mappings: HashMap<&str, HashSet<c_ulong>> = HashMap::new();
    for mapping in task.resolved_probes.iter().filter_map(|p| p.aidl_method_mapping.as_ref()) {
        let descriptor = mapping.interface_descriptor.as_deref().unwrap_or_default();
        let code = mapping.transaction_code.unwrap_or(0) as c_ulong;
        grouped_mappings.entry(descriptor).or_default().insert(code);
    }

    if grouped_mappings.is_empty() {
        return Ok(());
    }

    let map = task_interface
        .create_binder_filter_map(BpfProgram::GenericInstrumentationV2BinderExecTransactInternal)?;

    for (descriptor, method_set) in grouped_mappings {
        let method_ids: Vec<c_ulong> = method_set.into_iter().collect();
        task_interface.add_binder_filter(&map, descriptor, &method_ids).map_err(|e| {
            match task_interface
                .drain_internal_map(InternalBpfMap::GenericInstrumentationV2BinderInterfaces)
            {
                Ok(()) => anyhow!("Failed to write generic binder filter to bpf map: {}", e),
                Err(drain_err) => anyhow!(
                    "Failed to write *and* drain generic binder interface bpf map. write error: {}, drain error: {}",
                    e, drain_err
                ),
            }
        })?;
        trace!("wrote {descriptor}:{:?} to generic binder interface bpf map", method_ids);
    }
    Ok(())
}

fn write_binder_transaction_filter_to_bpf_map<T: TaskInterface>(
    binder_transaction_filters: &HashMap<String, InterfaceConfig>,
    task_interface: &mut T,
    map: &T::BinderFilterMap,
) -> Result<()> {
    for (interface_name, interface_config) in binder_transaction_filters {
        let method_ids = interface_config.methods.keys().cloned().collect::<Vec<_>>();
        task_interface.add_binder_filter(map, interface_name, &method_ids)?;
        trace!("wrote {interface_name}:{:?} to binder interface bpf map", method_ids);
    }
    Ok(())
}

/// Sets up the BPF map for generic argument configurations.
fn setup_generic_argument_configs<T: TaskInterface>(
    task: &ResolvedTask,
    task_interface: &mut T,
) -> Result<()> {
    for probe in &task.resolved_probes {
        if probe.resolved_arguments.is_empty() && probe.aidl_method_mapping.is_none() {
            continue;
        }
        let method_id = probe.offsets.method_identifier();
        // Construct the fixed-size array element-by-element on the stack.
        // Using `std::array::from_fn` avoids the need for mutable variables, loops,
        // or heap allocations (Vec), and keeps lookup logic unified.
        let instructions = std::array::from_fn(|i| {
            probe
                .resolved_arguments
                .get(i)
                .map(|arg| arg.bpf_instruction)
                // If less than 6 arguments are specified, populate empty slots with a
                // default placeholder. The BPF program ignores slots with VALUE_TYPE_UNKNOWN.
                .unwrap_or(ResolvedInstruction {
                    location: ArgumentLocation::Register(0),
                    value_type: ValueType::VALUE_TYPE_UNKNOWN,
                    slot_index: i.try_into().expect("slot index conversion overflow"),
                    path_length: 0,
                    field_offsets: [0; 3],
                })
        });
        let bpf_configs = ResolvedArgumentConfigs {
            instructions,
            requires_calling_uid: probe.aidl_method_mapping.is_some(),
        };

        task_interface.write_generic_argument_configs(method_id, &bpf_configs).map_err(|e| {
            let _ = task_interface
                .drain_internal_map(InternalBpfMap::GenericInstrumentationV2ArgumentConfigs);
            anyhow!("Failed to write generic argument configs to BPF map: {}", e)
        })?;
        trace!("wrote generic argument configs for method {:#x} to bpf map", method_id);
    }
    Ok(())
}

/// Executes the blocking, long-running part of a task:
/// - attaches the BPF probes
/// - polls the BPF maps for the specified duration
pub fn attach_probes_and_poll_maps<T, W>(
    task: &ResolvedTask,
    task_interface: &mut T,
    writer: &mut W,
    poll_fn: impl Fn(BpfMap, &ResolvedTask, Duration) -> Result<()> + Sync,
) -> Result<()>
where
    T: TaskInterface,
    W: AtomWriter<CodegenAtom>,
{
    // Discard maps before attaching probes to ensure a clean slate.
    for map in &task.bpf_maps {
        if task_interface.discard_ring_buffer(map.path())? {
            info!("discarded stale values from map path {}", map.path());
        }
    }

    // keep the fds in scope so they don't get closed immediately. They will be closed when they
    // go out of scope at the end of this function.
    let _perf_event_fds: Vec<T::Fd> = task
        .resolved_probes
        .iter()
        .map(|probe| -> Result<T::Fd> {
            debug!(
                "attaching bpf {} to {} at {}",
                probe.bpf_program.path(),
                &probe.offsets.container_path,
                probe.offsets.method_offset
            );
            const JIT_CONTAINER_EXTENSION: &str = "so";
            let is_jit = probe.offsets.container_path.ends_with(JIT_CONTAINER_EXTENSION);
            let identifier = probe.offsets.method_identifier();
            let cookie = if is_jit {
                (identifier & UPROBE_COOKIE_ID_MASK) | (UPROBE_COOKIE_JIT_FLAG as u64)
            } else {
                identifier & UPROBE_COOKIE_ID_MASK
            };
            let fd = task_interface
                .attach_uprobe(
                    probe.offsets.container_path.clone(),
                    probe.offsets.method_offset.try_into()?,
                    task.resolved_process.pid,
                    probe.bpf_program.path().to_string(),
                    cookie,
                )
                .map_err(|e| {
                    error!(
                        "Failed to open BPF perf event for map_path {}: {:?}",
                        probe.bpf_program.path(),
                        e
                    );
                    anyhow!(UprobeStatsError {
                        bpf_program: Some(probe.bpf_program),
                        bpf_map: None,
                        kind: UprobeStatsErrorKind::BpfProgramAttachFailed(e),
                    })
                })?;

            writer.write(CodegenAtom::UprobeStatsBpfAttached {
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
                "successfully attached bpf {} to {} at {}.",
                probe.bpf_program.path(),
                &probe.offsets.container_path,
                &probe.offsets.method_offset,
            );
            Ok(fd)
        })
        .collect::<Result<Vec<T::Fd>>>()?;

    let duration = task.duration;
    let errors = thread::scope(|s| {
        let mut handles = vec![];
        for map in &task.bpf_maps {
            let task_ref = &task;
            let poll_fn_ref = &poll_fn;
            handles.push(s.spawn(move || {
                trace!("Spawned thread for map_path: {}", map.path());
                poll_fn_ref(*map, task_ref, duration).map_err(|e| e.context("poll_registry error"))
            }));
        }

        handles
            .into_iter()
            .map(|handle| handle.join().map_err(|p| anyhow!("Thread panic: {p:?}")).and_then(|r| r))
            .filter_map(|r| r.err())
            .collect::<Vec<_>>()
    });

    if let Some(err) = errors.into_iter().next() {
        return Err(err);
    }

    trace!("done with task for maps: {:?}", task.bpf_maps);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atom::test::TestAtomWriter;
    use crate::bpf_types::BpfProgram;
    use crate::config_resolver::{
        ExecutableMethodFileOffsets, InterfaceConfig, MethodConfig, MethodDescriptor,
        ResolvedArgumentConfig, ResolvedProbe, ResolvedProcess, ResolvedTask,
    };
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;
    use uprobestats_proto::config::uprobestats_config::task::AidlMethodMapping;

    #[derive(Default)]
    struct TestTaskInterface {
        should_fail_attach: bool,
        should_fail_add_binder_filter: bool,
        // Counter representing how many times the drain operation should succeed
        // before failing. Default is None, which means it always succeeds.
        // We need this to allow the startup drain check to succeed in test
        // binder_filter_cleanup_failure_reports_error, and fail only on later cleanup calls.
        drain_binder_filter_map_successes: Option<usize>,
        should_fail_discard_ring_buffer: bool,
        mock_map_content: HashMap<String, Vec<c_ulong>>,
        drained_maps: Vec<InternalBpfMap>,
        written_configs: HashMap<u64, ResolvedArgumentConfigs>,
        should_fail_write_configs: bool,
    }

    impl TaskInterface for TestTaskInterface {
        type Fd = i32;
        type BinderFilterMap = ();

        fn drain_internal_map(&mut self, map: InternalBpfMap) -> Result<()> {
            let is_binder = map == InternalBpfMap::BinderInterfaces;
            self.drained_maps.push(map);
            if let Some(successes) = &mut self.drain_binder_filter_map_successes {
                if *successes > 0 {
                    *successes -= 1;
                } else {
                    return Err(anyhow!("drain_internal_map error"));
                }
            }
            if is_binder {
                self.mock_map_content.clear();
            }
            Ok(())
        }

        fn write_generic_argument_configs(
            &mut self,
            method_id: u64,
            configs: &ResolvedArgumentConfigs,
        ) -> Result<()> {
            if self.should_fail_write_configs {
                return Err(anyhow!("write_generic_argument_configs error"));
            }
            self.written_configs.insert(method_id, *configs);
            Ok(())
        }

        fn attach_uprobe(
            &mut self,
            _container_path: String,
            _method_offset: u32,
            _pid: i32,
            _bpf_prog_path: String,
            _cookie: u64,
        ) -> Result<Self::Fd> {
            if self.should_fail_attach { Err(anyhow!("attach error")) } else { Ok(42) }
        }

        fn discard_ring_buffer(&mut self, _map_path: &str) -> Result<bool> {
            if self.should_fail_discard_ring_buffer {
                return Err(anyhow!("discard error"));
            }
            Ok(true)
        }

        fn create_binder_filter_map(
            &mut self,
            _bpf_prog: BpfProgram,
        ) -> Result<Self::BinderFilterMap> {
            Ok(())
        }

        fn add_binder_filter(
            &mut self,
            _map: &Self::BinderFilterMap,
            interface: &str,
            method_ids: &[c_ulong],
        ) -> Result<()> {
            if self.should_fail_add_binder_filter {
                return Err(anyhow!("add_binder_filter error"));
            }
            self.mock_map_content.insert(interface.to_string(), method_ids.to_vec());
            Ok(())
        }
    }

    fn create_test_task() -> ResolvedTask {
        ResolvedTask {
            id: 123,
            duration: Duration::from_millis(100),
            resolved_process: ResolvedProcess { pid: 1, uid: 0, name: "test".to_string() },
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::BinderExecTransactInternal,
                binder_transaction_filters: HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: Vec::new(),
                generic_delivery_config: None,
            }],
        }
    }

    fn mock_poll(_map: BpfMap, _task: &ResolvedTask, _duration: Duration) -> Result<()> {
        Ok(())
    }

    #[test]
    fn drain_internal_map_called_on_startup() {
        let task = create_test_task();
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let mut expected_maps =
            vec![InternalBpfMap::BinderInterfaces, InternalBpfMap::NfcTransceiveTidToUid];
        if uprobestats_flags_rust::generic_instrumentation() {
            expected_maps.push(InternalBpfMap::GenericInstrumentationV2BinderInterfaces);
            expected_maps.push(InternalBpfMap::GenericInstrumentationV2ArgumentConfigs);
        }
        let expected_total: Vec<InternalBpfMap> =
            expected_maps.iter().chain(expected_maps.iter()).cloned().collect();
        assert_eq!(task_interface.drained_maps, expected_total);
    }

    #[test]
    fn successful_attachment_telemetry() {
        let task = create_test_task();
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        attach_probes_and_poll_maps(&task, &mut task_interface, &mut writer, mock_poll).unwrap();

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsBpfAttached { task_id, .. } => {
                assert_eq!(*task_id, 123);
            }
            _ => panic!("Expected UprobeStatsBpfAttached, got {:?}", written[0]),
        }
    }

    #[test]
    fn failed_attachment_telemetry() {
        let task = create_test_task();
        let manager = Arc::new(TaskManager::default());
        let mut task_interface =
            TestTaskInterface { should_fail_attach: true, ..Default::default() };
        let mut writer = TestAtomWriter::default();

        let result = manager.run_task(task, &mut task_interface, &mut writer, mock_poll);
        assert!(result.is_ok());

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, task_id, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BpfProgramAttachFailed);
                assert_eq!(task_id, &123);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn binder_filter_setup_failure_cleans_up() {
        let mut task = create_test_task();
        let mut interface_config = InterfaceConfig::default();
        let method_config = MethodConfig { event_service_config: None, atom_config: None };
        interface_config.insert_method(1, method_config).unwrap();
        task.resolved_probes[0]
            .binder_transaction_filters
            .insert("foo".to_string(), interface_config);

        let mut task_interface =
            TestTaskInterface { should_fail_add_binder_filter: true, ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        assert!(task_interface.mock_map_content.is_empty());

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn binder_filter_cleanup_failure_reports_error() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let mut task = create_test_task();
        let mut interface_config = InterfaceConfig::default();
        let method_config = MethodConfig { event_service_config: None, atom_config: None };
        interface_config.insert_method(1, method_config).unwrap();
        task.resolved_probes[0]
            .binder_transaction_filters
            .insert("foo".to_string(), interface_config);

        let mut task_interface =
            TestTaskInterface { drain_binder_filter_map_successes: Some(4), ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert_eq!(written.len(), 2);
        match &written[1] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterCleanupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[1]),
        }
    }

    #[test]
    fn drain_internal_map_startup_failure_reports_error() {
        let task = create_test_task();
        let mut task_interface =
            TestTaskInterface { drain_binder_filter_map_successes: Some(0), ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn drain_internal_map_startup_second_failure_reports_error() {
        let task = create_test_task();
        let mut task_interface =
            TestTaskInterface { drain_binder_filter_map_successes: Some(1), ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn registry_detects_conflicts() {
        let mut registry = TaskRegistry::new();
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::BinderOutputBuf);

        registry.register_task(&task).unwrap();
        assert!(registry.register_task(&task).is_err());

        registry.unregister_task(&task);
        assert!(registry.register_task(&task).is_ok());
    }

    #[test]
    fn registry_allows_non_conflicting_tasks() {
        let mut registry = TaskRegistry::new();

        let mut task_a = create_test_task();
        task_a.id = 1;
        task_a.bpf_maps.insert(BpfMap::BinderOutputBuf);

        let mut task_b = create_test_task();
        task_b.id = 2;
        task_b.bpf_maps.insert(BpfMap::BitmapAllocationOutput);

        assert!(registry.register_task(&task_a).is_ok());
        assert!(registry.register_task(&task_b).is_ok());
        assert!(!registry.is_empty());
    }

    #[test]
    fn registry_detects_partial_conflict() {
        let mut registry = TaskRegistry::new();

        let mut task_a = create_test_task();
        task_a.id = 1;
        task_a.bpf_maps.insert(BpfMap::BinderOutputBuf);

        let mut task_b = create_test_task();
        task_b.id = 2;
        task_b.bpf_maps.insert(BpfMap::BinderOutputBuf);
        task_b.bpf_maps.insert(BpfMap::BitmapAllocationOutput);

        assert!(registry.register_task(&task_a).is_ok());
        assert!(registry.register_task(&task_b).is_err());
    }

    #[test]
    fn registry_lifecycle_and_is_empty() {
        let mut registry = TaskRegistry::new();
        assert!(registry.is_empty());

        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::BinderOutputBuf);
        registry.register_task(&task).unwrap();
        assert!(!registry.is_empty());

        registry.unregister_task(&task);
        assert!(registry.is_empty());
    }

    #[test]
    fn discard_ring_buffer_failure_reports_error() {
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::BinderOutputBuf);

        let mut task_interface =
            TestTaskInterface { should_fail_discard_ring_buffer: true, ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::TaskExecutionFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn multiple_probes_success() {
        let mut task = create_test_task();
        // Add a second probe
        let mut probe2 = task.resolved_probes[0].clone();
        probe2.bpf_program = BpfProgram::BitmapAllocationBitmapCreationForSnapshot;
        task.resolved_probes.push(probe2);

        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        // We expect 2 UprobeStatsBpfAttached atoms!
        assert_eq!(written.len(), 2);
        match (&written[0], &written[1]) {
            (
                CodegenAtom::UprobeStatsBpfAttached { bpf_program: p1, .. },
                CodegenAtom::UprobeStatsBpfAttached { bpf_program: p2, .. },
            ) => {
                assert_eq!(*p1, BpfProgram::BinderExecTransactInternal);
                assert_eq!(*p2, BpfProgram::BitmapAllocationBitmapCreationForSnapshot);
            }
            _ => panic!("Expected two UprobeStatsBpfAttached atoms, got {:?}", written),
        }
    }

    #[test]
    fn poll_failure_reports_error() {
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::BinderOutputBuf);

        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        // Pass a polling function that fails!
        let failing_poll =
            |_map, _task: &ResolvedTask, _duration| -> Result<()> { Err(anyhow!("poll failure")) };

        execute(&task, &mut task_interface, &mut writer, failing_poll);

        let written = &writer.written;
        // We expect 2 atoms: 1 for success (attached) and 1 for task failure!
        assert_eq!(written.len(), 2);
        match &written[1] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::TaskExecutionFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[1]),
        }
    }

    #[test]
    fn manager_detects_conflicts() {
        let manager = Arc::new(TaskManager::new());
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::BinderOutputBuf);

        let (started_tx, started_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let rx = Mutex::new(rx);
        let poll_fn =
            move |_map: BpfMap, _task: &ResolvedTask, _duration: Duration| -> Result<()> {
                let _ = started_tx.send(());
                rx.lock().unwrap().recv().unwrap();
                Ok(())
            };

        let manager_clone = manager.clone();
        let task_clone = task.clone();
        let handle = thread::spawn(move || {
            let mut task_interface = TestTaskInterface::default();
            let mut writer = TestAtomWriter::default();
            manager_clone.run_task(task_clone, &mut task_interface, &mut writer, poll_fn).unwrap();
        });

        started_rx.recv().unwrap();

        let mut task_interface2 = TestTaskInterface::default();
        let mut writer2 = TestAtomWriter::default();
        let result = manager.run_task(task.clone(), &mut task_interface2, &mut writer2, mock_poll);

        assert!(result.is_err());

        // Assert that TaskConflict atom was reported
        let written = &writer2.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, task_id, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::TaskConflict);
                assert_eq!(task_id, &123); // 123 is the default ID in create_test_task()
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }

        tx.send(()).unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn execute_reports_bpf_program_error() {
        use crate::bpf_types::{BpfMap, BpfProgram};

        let manager = std::sync::Arc::new(TaskManager::new());
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::GenericInstrumentationCallDetailBuf);
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        let poll_fn =
            move |_map: BpfMap, _task: &ResolvedTask, _duration: Duration| -> Result<()> {
                Err(anyhow!(UprobeStatsError {
                    bpf_program: Some(BpfProgram::GenericInstrumentationCallDetail),
                    bpf_map: Some(BpfMap::GenericInstrumentationCallDetailBuf),
                    kind: UprobeStatsErrorKind::BpfProgramError(42),
                }))
            };

        let result = manager.run_task(task, &mut task_interface, &mut writer, poll_fn);

        assert!(result.is_ok());

        let written = &writer.written;
        assert_eq!(written.len(), 2);
        match &written[1] {
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BpfProgramError);
                assert_eq!(task_id, &123);
                assert_eq!(bpf_program, &Some(BpfProgram::GenericInstrumentationCallDetail));
                assert_eq!(bpf_map, &Some(BpfMap::GenericInstrumentationCallDetailBuf));
                assert_eq!(failure_point, &42);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }

    fn create_test_task_with_generic_configs() -> ResolvedTask {
        use uprobestats_proto::config::uprobestats_config::task::ValueType;
        let mut task = create_test_task();
        task.resolved_probes[0].bpf_program = BpfProgram::GenericInstrumentationV2CallDetail;
        task.resolved_probes[0].resolved_arguments = vec![ResolvedArgumentConfig {
            delivery: crate::config_resolver::ArgumentDeliveryConfig {
                parameter_index: 0,
                bundle_key: None,
                atom_field_index: Some(1),
            },
            bpf_instruction: ResolvedInstruction {
                location: ArgumentLocation::Register(1),
                value_type: ValueType::VALUE_TYPE_INT32,
                slot_index: 0,
                path_length: 0,
                field_offsets: [0; 3],
            },
        }];
        task
    }

    #[test]
    fn drain_internal_map_startup_third_failure_reports_error() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let task = create_test_task();
        let mut task_interface =
            TestTaskInterface { drain_binder_filter_map_successes: Some(2), ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn generic_argument_configs_setup_success_and_cleanup() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        use uprobestats_proto::config::uprobestats_config::task::ValueType;
        let task = create_test_task_with_generic_configs();
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        // Verify configurations were written to mock BPF map
        let method_id = task.resolved_probes[0].offsets.method_identifier();
        let configs = task_interface.written_configs.get(&method_id).unwrap().instructions;

        // First slot should be populated with our resolved instruction
        assert_eq!(configs[0].value_type, ValueType::VALUE_TYPE_INT32);
        assert_eq!(configs[0].location, ArgumentLocation::Register(1));
        assert_eq!(configs[0].slot_index, 0);

        for (i, config) in configs.iter().enumerate().skip(1) {
            assert_eq!(config.value_type, ValueType::VALUE_TYPE_UNKNOWN);
            assert_eq!(config.slot_index, i as u8);
        }

        // Verify that cleanup drained the map (meaning it was drained on startup AND teardown)
        let expected_drained_count = 2;
        let drained_count = task_interface
            .drained_maps
            .iter()
            .filter(|&&map| map == InternalBpfMap::GenericInstrumentationV2ArgumentConfigs)
            .count();
        assert_eq!(drained_count, expected_drained_count);
    }

    #[test]
    fn generic_argument_configs_setup_failure_cleans_up() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let task = create_test_task_with_generic_configs();
        let mut task_interface =
            TestTaskInterface { should_fail_write_configs: true, ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        // Verify execution failed and reported the error
        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }

        // Verify that teardown still drained the configs map (1 startup + 1 on setup failure + 1 on teardown)
        let expected_drained_count = 3;
        let drained_count = task_interface
            .drained_maps
            .iter()
            .filter(|&&map| map == InternalBpfMap::GenericInstrumentationV2ArgumentConfigs)
            .count();
        assert_eq!(drained_count, expected_drained_count);
    }

    #[test]
    fn drain_internal_map_cleanup_failure_on_generic_configs_reports_error() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let task = create_test_task_with_generic_configs();
        let mut task_interface =
            TestTaskInterface { drain_binder_filter_map_successes: Some(6), ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert!(written.len() >= 2);
        match written.last().unwrap() {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterCleanupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError as last atom, got {:?}", written.last()),
        }
    }

    #[test]
    fn write_generic_argument_configs_error_and_drain_error_propagates() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let task = create_test_task_with_generic_configs();
        let initial_successes = 3;
        let mut task_interface = TestTaskInterface {
            should_fail_write_configs: true,
            drain_binder_filter_map_successes: Some(initial_successes),
            ..Default::default()
        };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let written = &writer.written;
        assert!(!written.is_empty());
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn setup_generic_argument_configs_multiple_slots() {
        use uprobestats_proto::config::uprobestats_config::task::ValueType;
        let mut task = create_test_task();
        task.resolved_probes[0].bpf_program = BpfProgram::GenericInstrumentationV2CallDetail;
        task.resolved_probes[0].resolved_arguments = vec![
            ResolvedArgumentConfig {
                delivery: crate::config_resolver::ArgumentDeliveryConfig {
                    parameter_index: 2,
                    bundle_key: None,
                    atom_field_index: Some(1),
                },
                bpf_instruction: ResolvedInstruction {
                    location: ArgumentLocation::Register(3),
                    value_type: ValueType::VALUE_TYPE_INT32,
                    slot_index: 2,
                    path_length: 0,
                    field_offsets: [0; 3],
                },
            },
            ResolvedArgumentConfig {
                delivery: crate::config_resolver::ArgumentDeliveryConfig {
                    parameter_index: 5,
                    bundle_key: None,
                    atom_field_index: Some(2),
                },
                bpf_instruction: ResolvedInstruction {
                    location: ArgumentLocation::Register(6),
                    value_type: ValueType::VALUE_TYPE_INT64,
                    slot_index: 5,
                    path_length: 0,
                    field_offsets: [0; 3],
                },
            },
        ];
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let method_id = task.resolved_probes[0].offsets.method_identifier();
        let configs = task_interface.written_configs.get(&method_id).unwrap().instructions;

        assert_eq!(configs[0].value_type, ValueType::VALUE_TYPE_INT32);
        assert_eq!(configs[0].location, ArgumentLocation::Register(3));
        assert_eq!(configs[0].slot_index, 2);

        assert_eq!(configs[1].value_type, ValueType::VALUE_TYPE_INT64);
        assert_eq!(configs[1].location, ArgumentLocation::Register(6));
        assert_eq!(configs[1].slot_index, 5);

        for (offset, config) in configs[2..6].iter().enumerate() {
            let i = offset + 2;
            assert_eq!(config.value_type, ValueType::VALUE_TYPE_UNKNOWN);
            assert_eq!(config.slot_index, i as u8);
        }
    }

    #[test]
    fn populate_internal_maps_binder_filter_fails_after_generic_configs() {
        let mut task = create_test_task_with_generic_configs();
        let mut interface_config = InterfaceConfig::default();
        let method_config = MethodConfig { event_service_config: None, atom_config: None };
        interface_config.insert_method(1, method_config).unwrap();
        task.resolved_probes[0]
            .binder_transaction_filters
            .insert("foo".to_string(), interface_config);

        let mut task_interface =
            TestTaskInterface { should_fail_add_binder_filter: true, ..Default::default() };
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let method_id = task.resolved_probes[0].offsets.method_identifier();
        assert!(task_interface.written_configs.contains_key(&method_id));

        let written = &writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BinderFilterSetupFailed);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }

    #[test]
    fn aidl_method_mapping_setup_v2_binder_filters_and_requires_calling_uid() {
        let mut task = create_test_task_with_generic_configs();
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.example.IFoo".to_string());
        mapping.set_transaction_code(42);
        task.resolved_probes[0].aidl_method_mapping = Some(mapping);
        task.resolved_probes[0].bpf_program =
            BpfProgram::GenericInstrumentationV2BinderExecTransactInternal;

        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        execute(&task, &mut task_interface, &mut writer, mock_poll);

        let method_id = task.resolved_probes[0].offsets.method_identifier();
        let written_config = task_interface.written_configs.get(&method_id).unwrap();
        assert!(written_config.requires_calling_uid);
    }

    #[test]
    fn aidl_method_mapping_multiple_methods_same_interface_grouped() {
        let mut task = create_test_task_with_generic_configs();
        let mut mapping1 = AidlMethodMapping::new();
        mapping1.set_interface_descriptor("android.example.IFoo".to_string());
        mapping1.set_transaction_code(42);
        task.resolved_probes[0].aidl_method_mapping = Some(mapping1);

        let mut probe2 = task.resolved_probes[0].clone();
        let mut mapping2 = AidlMethodMapping::new();
        mapping2.set_interface_descriptor("android.example.IFoo".to_string());
        mapping2.set_transaction_code(43);
        probe2.aidl_method_mapping = Some(mapping2);
        task.resolved_probes.push(probe2);

        let mut probe3 = task.resolved_probes[0].clone();
        let mut mapping3 = AidlMethodMapping::new();
        mapping3.set_interface_descriptor("android.example.IFoo".to_string());
        mapping3.set_transaction_code(42);
        probe3.aidl_method_mapping = Some(mapping3);
        task.resolved_probes.push(probe3);

        let mut task_interface = TestTaskInterface::default();
        let res = setup_v2_binder_filters(&task, &mut task_interface);
        assert!(res.is_ok());
        let filters = task_interface.mock_map_content.get("android.example.IFoo").unwrap();
        assert_eq!(filters.len(), 2);
        assert!(filters.contains(&42));
        assert!(filters.contains(&43));
    }
}
