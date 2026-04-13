//! Task management core functionality
use crate::atom::{AtomWriter, CodegenAtom, InternalErrorBuilder, UprobeStatsInternalErrorType};
use crate::bpf_types::BpfMap;
use crate::config_resolver::{InterfaceConfig, ResolvedTask};
use crate::error::{UprobeStatsError, UprobeStatsErrorKind};
use anyhow::{anyhow, bail, Result};
use log::{debug, error, info, trace};
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::c_ulong;
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};

/// Provide the OS-dependent details necessary for managing UprobeStats tasks.
pub trait TaskInterface {
    /// The type of file descriptor returned by `attach_uprobe`.
    type Fd;

    /// The type of the binder filter map handle.
    type BinderFilterMap;

    /// Some reference-counted type that tells the OS when the entire daemon can be torn down.
    /// Used to keep the daemon alive while there are tasks running.
    type LifecycleGuard;

    /// Attaches a uprobe to the given method in the specified process.
    fn attach_uprobe(
        &mut self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
    ) -> Result<Self::Fd>;

    /// Discards stale values from the specified BPF ring buffer.
    fn discard_ring_buffer(&mut self, map_path: &str) -> Result<bool>;

    /// Creates an empty binder filter map.
    fn create_binder_filter_map(&mut self) -> Result<Self::BinderFilterMap>;

    /// Adds a filter entry to the map.
    fn add_binder_filter(
        &mut self,
        map: &Self::BinderFilterMap,
        interface: &str,
        method_ids: &[c_ulong],
    ) -> Result<()>;

    /// Drains the map.
    fn drain_binder_filter_map(&mut self, map: &Self::BinderFilterMap) -> Result<()>;

    /// Acquires a guard that keeps the service alive while tasks are running.
    fn acquire_lifecycle_guard(&self) -> Self::LifecycleGuard;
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

        // Acquire the lifecycle guard to increment its ref count, and decrement when
        // execution and cleanup are finished.
        let _lifecycle_guard = task_interface.acquire_lifecycle_guard();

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
    match setup_binder_filters(task, task_interface) {
        Ok(map) => {
            if let Err(e) = attach_probes_and_poll_maps(task, task_interface, writer, poll_fn) {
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
            cleanup_binder_transaction_filters(task_interface, map, task.id, writer);
        }
        Err(e) => {
            writer.write(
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
/// Once this step complete, Step 3c (draining the filters) *must* also complete.
fn setup_binder_filters<T: TaskInterface>(
    task: &ResolvedTask,
    task_interface: &mut T,
) -> Result<Option<T::BinderFilterMap>> {
    let mut maybe_map = None;
    for probe in &task.resolved_probes {
        if !probe.binder_transaction_filters.is_empty() {
            let map = if let Some(ref m) = maybe_map {
                m
            } else {
                maybe_map = Some(task_interface.create_binder_filter_map()?);
                maybe_map.as_ref().unwrap()
            };

            write_binder_transaction_filter_to_bpf_map(
                &probe.binder_transaction_filters,
                task_interface,
                map,
            )
            .map_err(|e| {
                match task_interface.drain_binder_filter_map(map) {
                    Ok(()) => anyhow!("Failed to write binder transaction filter to bpf map: {}", e),
                    Err(drain_err) => anyhow!("Failed to write *and* drain binder interface bpf map. write error: {}, drain error: {}", e, drain_err),
                }
            })?;
        }
    }
    Ok(maybe_map)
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

/// Step 3c: drains the binder transaction filters map.
///
/// This function iterates through the resolved probes and, if any of them are for binder
/// transactions, it drains the necessary BPF map.
///
/// This step must not fail, as the following cleanup steps are always required.
fn cleanup_binder_transaction_filters<T: TaskInterface, W: AtomWriter<CodegenAtom>>(
    task_interface: &mut T,
    binder_filter_map: Option<T::BinderFilterMap>,
    task_id: i64,
    writer: &mut W,
) {
    let Some(map) = binder_filter_map else {
        return;
    };
    if let Err(e) = task_interface.drain_binder_filter_map(&map) {
        writer.write(
            InternalErrorBuilder::new(
                UprobeStatsInternalErrorType::BinderFilterCleanupFailed,
                task_id,
            )
            .build(),
        );
        error!("Failed to drain binder interface bpf map: {e:?}");
    }
}

/// Step 3b: executes the blocking, long-running part of a task:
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
            let fd = task_interface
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
        ResolvedProbe, ResolvedProcess, ResolvedTask,
    };
    use std::collections::{HashMap, HashSet};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    };
    use std::time::Duration;

    struct TestGuard {
        count: Arc<AtomicUsize>,
    }
    impl TestGuard {
        fn new(count: Arc<AtomicUsize>) -> Self {
            count.fetch_add(1, Ordering::SeqCst);
            Self { count }
        }
    }
    impl Drop for TestGuard {
        fn drop(&mut self) {
            self.count.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct TestTaskInterface {
        should_fail_attach: bool,
        should_fail_add_binder_filter: bool,
        should_fail_drain_binder_filter_map: bool,
        should_fail_discard_ring_buffer: bool,
        mock_map_content: HashMap<String, Vec<c_ulong>>,
        guard_count: Arc<AtomicUsize>,
    }

    impl TaskInterface for TestTaskInterface {
        type Fd = i32;
        type BinderFilterMap = ();
        type LifecycleGuard = TestGuard;

        fn attach_uprobe(
            &mut self,
            _container_path: String,
            _method_offset: u32,
            _pid: i32,
            _bpf_prog_path: String,
        ) -> Result<Self::Fd> {
            if self.should_fail_attach {
                Err(anyhow!("attach error"))
            } else {
                Ok(42)
            }
        }

        fn discard_ring_buffer(&mut self, _map_path: &str) -> Result<bool> {
            if self.should_fail_discard_ring_buffer {
                return Err(anyhow!("discard error"));
            }
            Ok(true)
        }

        fn create_binder_filter_map(&mut self) -> Result<Self::BinderFilterMap> {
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

        fn drain_binder_filter_map(&mut self, _map: &Self::BinderFilterMap) -> Result<()> {
            if self.should_fail_drain_binder_filter_map {
                return Err(anyhow!("drain_binder_filter_map error"));
            }
            self.mock_map_content.clear();
            Ok(())
        }

        fn acquire_lifecycle_guard(&self) -> Self::LifecycleGuard {
            TestGuard::new(self.guard_count.clone())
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
            }],
        }
    }

    fn mock_poll(_map: BpfMap, _task: &ResolvedTask, _duration: Duration) -> Result<()> {
        Ok(())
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
        let mut task = create_test_task();
        let mut interface_config = InterfaceConfig::default();
        let method_config = MethodConfig { event_service_config: None, atom_config: None };
        interface_config.insert_method(1, method_config).unwrap();
        task.resolved_probes[0]
            .binder_transaction_filters
            .insert("foo".to_string(), interface_config);

        let mut task_interface =
            TestTaskInterface { should_fail_drain_binder_filter_map: true, ..Default::default() };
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

        let count = Arc::new(AtomicUsize::new(0));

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
        let count_clone = count.clone();
        let handle = thread::spawn(move || {
            let mut task_interface =
                TestTaskInterface { guard_count: count_clone.clone(), ..Default::default() };
            let mut writer = TestAtomWriter::default();
            manager_clone.run_task(task_clone, &mut task_interface, &mut writer, poll_fn).unwrap();
        });

        started_rx.recv().unwrap();
        // Assert that the first task acquired the guard
        assert_eq!(count.load(Ordering::SeqCst), 1);

        let mut task_interface2 =
            TestTaskInterface { guard_count: count.clone(), ..Default::default() };
        let mut writer2 = TestAtomWriter::default();
        let result = manager.run_task(task.clone(), &mut task_interface2, &mut writer2, mock_poll);

        assert!(result.is_err());
        // Assert that the second task did NOT acquire a guard
        assert_eq!(count.load(Ordering::SeqCst), 1);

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

        // Assert that the guard was released
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn manager_lifecycle_guard() {
        let manager = std::sync::Arc::new(TaskManager::new());
        let mut task = create_test_task();
        task.bpf_maps.insert(crate::bpf_types::BpfMap::BinderOutputBuf);

        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut task_interface =
            TestTaskInterface { guard_count: count.clone(), ..Default::default() };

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
            let mut writer = TestAtomWriter::default();
            manager_clone.run_task(task_clone, &mut task_interface, &mut writer, poll_fn).unwrap();
        });

        started_rx.recv().unwrap();

        assert_eq!(count.load(Ordering::SeqCst), 1);

        tx.send(()).unwrap();
        handle.join().unwrap();

        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn execute_reports_bpf_program_error() {
        use crate::bpf_types::{BpfMap, BpfProgram};

        let manager = std::sync::Arc::new(TaskManager::new());
        let mut task = create_test_task();
        task.bpf_maps.insert(BpfMap::ArtTestOutputBufJit);
        let mut task_interface = TestTaskInterface::default();
        let mut writer = TestAtomWriter::default();

        let poll_fn =
            move |_map: BpfMap, _task: &ResolvedTask, _duration: Duration| -> Result<()> {
                Err(anyhow!(UprobeStatsError {
                    bpf_program: Some(BpfProgram::ArtTestStartActivityAsUser),
                    bpf_map: Some(BpfMap::ArtTestOutputBufJit),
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
                assert_eq!(bpf_program, &Some(BpfProgram::ArtTestStartActivityAsUser));
                assert_eq!(bpf_map, &Some(BpfMap::ArtTestOutputBufJit));
                assert_eq!(failure_point, &42);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }
}
