//! Task management core functionality
use crate::atom::{AtomWriter, CodegenAtom, InternalErrorBuilder, UprobeStatsInternalErrorType};
use crate::bpf_types::BpfMap;
use crate::config_resolver::ResolvedTask;
use crate::error::ReportedToStatsd;
use anyhow::{anyhow, bail, Result};
use log::{debug, error, info, trace};
use std::{thread, time::Duration};

/// Provide the OS-dependent details necessary for managing UprobeStats tasks.
pub trait TaskInterface {
    /// The type of file descriptor returned by `attach_uprobe`.
    type Fd;

    /// Attaches a uprobe to the given method in the specified process.
    fn attach_uprobe(
        &self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
    ) -> Result<Self::Fd>;

    /// Discards stale values from the specified BPF ring buffer.
    fn discard_ring_buffer(&self, map_path: &str) -> Result<bool>;
}

/// Executes the blocking, long-running part of a task:
/// - attaches the BPF probes
/// - polls the BPF maps for the specified duration
pub fn attach_probes_and_poll_maps<T, W>(
    task: &ResolvedTask,
    task_interface: &T,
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
                    writer.write(
                        InternalErrorBuilder::new(
                            UprobeStatsInternalErrorType::BpfProgramAttachFailed,
                            task.id,
                        )
                        .with_bpf_program(probe.bpf_program)
                        .build(),
                    );
                    ReportedToStatsd(e)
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
                poll_fn_ref(*map, task_ref, duration)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atom::test::TestAtomWriter;
    use crate::bpf_types::BpfProgram;
    use crate::config_resolver::{
        ExecutableMethodFileOffsets, MethodDescriptor, ResolvedProbe, ResolvedProcess, ResolvedTask,
    };
    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    struct TestTaskInterface {
        should_fail: bool,
    }

    impl TaskInterface for TestTaskInterface {
        type Fd = i32;

        fn attach_uprobe(
            &self,
            _container_path: String,
            _method_offset: u32,
            _pid: i32,
            _bpf_prog_path: String,
        ) -> Result<Self::Fd> {
            if self.should_fail {
                Err(anyhow!("attach error"))
            } else {
                Ok(42)
            }
        }

        fn discard_ring_buffer(&self, _map_path: &str) -> Result<bool> {
            Ok(true)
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

    fn mock_poll(
        _map: crate::bpf_types::BpfMap,
        _task: &ResolvedTask,
        _duration: Duration,
    ) -> Result<()> {
        Ok(())
    }

    #[test]
    fn successful_attachment_telemetry() {
        let task = create_test_task();
        let task_interface = TestTaskInterface { should_fail: false };
        let mut writer = TestAtomWriter::default();

        attach_probes_and_poll_maps(&task, &task_interface, &mut writer, mock_poll).unwrap();

        let written = writer.written;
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
        let task_interface = TestTaskInterface { should_fail: true };
        let mut writer = TestAtomWriter::default();

        let result = attach_probes_and_poll_maps(&task, &task_interface, &mut writer, mock_poll);
        assert!(result.is_err());

        let written = writer.written;
        assert_eq!(written.len(), 1);
        match &written[0] {
            CodegenAtom::UprobeStatsInternalError { error_type, task_id, .. } => {
                assert_eq!(error_type, &UprobeStatsInternalErrorType::BpfProgramAttachFailed);
                assert_eq!(task_id, &123);
            }
            _ => panic!("Expected UprobeStatsInternalError, got {:?}", written[0]),
        }
    }
}
