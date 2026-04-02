//! Handles the data emitted from eBPF programs via their associated maps.
use crate::atom::{AtomWriter, CodegenAtom, UprobeStatsInternalErrorType};
use crate::bpf_types::{BpfMap, BpfProgram};
use crate::config_resolver::ResolvedTask;
use crate::error::{ReportedToStatsd, UprobeStatsError};
use crate::timer::Timer;
use anyhow::Result;
use log::{debug, error, trace};
use std::{
    collections::HashMap,
    fmt::Debug,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// a11y handler
pub mod accessibility;
/// A module only for testing JIT integration.
#[cfg(feature = "art-test")]
pub mod art_test;
/// Binder transaction handlers
pub mod binder_transaction;
/// Bitmap allocation handlers
pub mod bitmap_allocation;
/// Disruptive app handlers
pub mod disruptive_app;
/// Generic instrumentation handlers
pub mod generic_instrumentation;
/// KeepAlive handlers
pub mod keepalive;
/// Process management handlers
pub mod process_management;

/// Interface for reading items out of a BPF ring buffer.
pub trait BpfRingBufferReader<T> {
    /// Polls the ring buffer.
    fn poll(&mut self, timeout_ms: i32) -> Result<Vec<T>>;
}

/// Interface for processing items emitted from a BPF ring buffer.
/// # Safety
/// There *must* exist a BPF ring buffer at the path represented by `MAP.path()`
/// which holds items of type `Handler::T`.
pub unsafe trait Handler {
    /// The BPF map backing this handler.
    const MAP: BpfMap;
    /// The BPF program associated with this handler, IIF it's a 1:1 relationship.
    const PROG: Option<BpfProgram> = None;
    /// The type of value emitted by the map at `MAP.path()`.
    type T: Debug + Copy;
    /// Handle an individual item emitted from the map.
    fn on_item(&mut self, task: &ResolvedTask, data: &Self::T) -> Result<()>;
    /// Called once after the last item is emitted (e.g. the BPF polling has expired).
    fn on_finished(&mut self) -> Result<()> {
        Ok(())
    }
}

/// A registry of handlers for events emitted by eBPF programs.
pub type HandlerRegistry = HashMap<BpfMap, fn(&ResolvedTask, Duration) -> Result<()>>;

enum DynamicInstrumentationPayloadIds {
    BinderTransaction = 1,
    DisabledLauncherActivity = 2,
    BindAllowBackgroundActivityStarts = 3,
    RuntimePermissionGrant = 4,
}

fn get_current_timestamp_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards") // Handle the potential error
        .as_millis()
        .try_into()
        .expect("Overflow in timestamp")
}

/// Generic polling loop for BPF ring buffers.
pub fn poll_loop<H, R, W>(
    mut ring_buffer: R,
    task: &ResolvedTask,
    mut handler: H,
    mut writer: W,
    duration: Duration,
    keep_running: Arc<AtomicBool>,
) -> Result<()>
where
    H: Handler,
    R: BpfRingBufferReader<H::T>,
    W: AtomWriter<CodegenAtom>,
{
    let timer = Timer::new(duration);
    let mut total_events: i64 = 0;
    let map_path = H::MAP.path();

    while keep_running.load(Ordering::Relaxed) {
        let remaining_millis = match timer.remaining_millis() {
            Some(millis) => millis,
            None => break,
        };

        let remaining_millis: i32 = remaining_millis.try_into()?;
        debug!("polling {} for {} seconds", map_path, remaining_millis / 1000);

        let result = match ring_buffer.poll(remaining_millis) {
            Ok(res) => res,
            Err(e) => {
                error!("Failed to poll BPF ring buffer for map_path {}: {:?}", map_path, e);
                writer.write(CodegenAtom::UprobeStatsInternalError {
                    error_type: UprobeStatsInternalErrorType::BpfRingBufferPollFailed,
                    task_id: task.id,
                    bpf_program: H::PROG,
                    bpf_map: Some(H::MAP),
                    failure_point: 0,
                });
                return Err(ReportedToStatsd(e).into());
            }
        };

        trace!("Done polling {}, event count: {}", map_path, result.len());
        total_events += result.len() as i64;

        for i in &result {
            if let Err(e) = handler.on_item(task, i) {
                error!("Error in on_item for map_path {}: {:?}", map_path, e);
                let (error_type, failure_point) = match e.downcast_ref::<UprobeStatsError>() {
                    Some(UprobeStatsError::BpfProgramError(point)) => {
                        (UprobeStatsInternalErrorType::BpfProgramError, *point)
                    }
                    Some(UprobeStatsError::BpfDataInvalid(point)) => {
                        (UprobeStatsInternalErrorType::BpfRingBufferDataInvalid, *point)
                    }
                    _ => (UprobeStatsInternalErrorType::TaskExecutionFailed, 0),
                };
                writer.write(CodegenAtom::UprobeStatsInternalError {
                    error_type,
                    task_id: task.id,
                    bpf_program: H::PROG,
                    bpf_map: Some(H::MAP),
                    failure_point,
                });
                return Err(ReportedToStatsd(e).into());
            }
        }
    }
    handler.on_finished()?;

    writer.write(CodegenAtom::UprobeStatsBpfMapPolled {
        bpf_map: H::MAP,
        duration_millis: duration.as_millis().try_into()?,
        total_events,
        task_id: task.id,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atom::test::TestAtomWriter;
    use crate::atom::{CodegenAtom, UprobeStatsInternalErrorType};
    use crate::config_resolver::{ResolvedProcess, ResolvedTask};
    use anyhow::anyhow;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    struct TestBpfRingBuffer<T> {
        keep_running: Arc<AtomicBool>,
        results: Vec<Result<Vec<T>>>,
    }

    impl<T> BpfRingBufferReader<T> for TestBpfRingBuffer<T> {
        fn poll(&mut self, _timeout_ms: i32) -> Result<Vec<T>> {
            if self.results.is_empty() {
                self.keep_running.store(false, Ordering::Relaxed);
                return Ok(vec![]);
            }
            self.results.remove(0)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TestErrorType {
        None,
        ProgramError(i64),
        DataInvalid(i64),
        Generic,
    }

    struct TestHandler<'a> {
        items_received: &'a mut Vec<i32>,
        finished_called: &'a mut bool,
        error_to_return: TestErrorType,
    }

    // SAFETY: This is a test, only a test.
    unsafe impl<'a> Handler for TestHandler<'a> {
        const MAP: BpfMap = BpfMap::ArtTestOutputBufJit;
        const PROG: Option<BpfProgram> = Some(BpfProgram::ArtTestStartActivityAsUser);
        type T = i32;

        fn on_item(&mut self, _task: &ResolvedTask, data: &Self::T) -> Result<()> {
            match self.error_to_return {
                TestErrorType::None => {
                    self.items_received.push(*data);
                    Ok(())
                }
                TestErrorType::ProgramError(point) => {
                    Err(anyhow!(UprobeStatsError::BpfProgramError(point)))
                }
                TestErrorType::DataInvalid(point) => {
                    Err(anyhow!(UprobeStatsError::BpfDataInvalid(point)))
                }
                TestErrorType::Generic => Err(anyhow!("generic error")),
            }
        }

        fn on_finished(&mut self) -> Result<()> {
            *self.finished_called = true;
            Ok(())
        }
    }

    struct TestAtomWriterRef<'a>(&'a mut TestAtomWriter<CodegenAtom>);
    impl<'a> AtomWriter<CodegenAtom> for TestAtomWriterRef<'a> {
        fn write(&mut self, atom: CodegenAtom) {
            self.0.write(atom);
        }
    }

    fn create_test_task() -> ResolvedTask {
        ResolvedTask {
            id: 123,
            duration: Duration::from_secs(10),
            resolved_process: ResolvedProcess { pid: 1, uid: 0, name: "test".to_string() },
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
            resolved_probes: vec![],
        }
    }

    #[test]
    fn poll_loop_success() {
        let keep_running = Arc::new(AtomicBool::new(true));
        let ring_buffer = TestBpfRingBuffer {
            keep_running: keep_running.clone(),
            results: vec![Ok(vec![1, 2]), Ok(vec![3])],
        };
        let mut items_received = vec![];
        let mut finished_called = false;
        let handler = TestHandler {
            items_received: &mut items_received,
            finished_called: &mut finished_called,
            error_to_return: TestErrorType::None,
        };
        let mut writer = TestAtomWriter::default();
        let task = create_test_task();

        let result = poll_loop(
            ring_buffer,
            &task,
            handler,
            TestAtomWriterRef(&mut writer),
            Duration::from_secs(10),
            keep_running,
        );

        assert!(result.is_ok());
        assert!(finished_called);
        assert_eq!(items_received, vec![1, 2, 3]);
        assert_eq!(writer.written.len(), 1);
        match &writer.written[0] {
            CodegenAtom::UprobeStatsBpfMapPolled {
                bpf_map,
                duration_millis,
                total_events,
                task_id,
            } => {
                assert_eq!(*bpf_map, BpfMap::ArtTestOutputBufJit);
                assert_eq!(*duration_millis, 10000);
                assert_eq!(*total_events, 3);
                assert_eq!(*task_id, 123);
            }
            _ => panic!("Expected UprobeStatsBpfMapPolled"),
        }
    }

    #[test]
    fn poll_loop_buffer_error() {
        let keep_running = Arc::new(AtomicBool::new(true));
        let ring_buffer = TestBpfRingBuffer {
            keep_running: keep_running.clone(),
            results: vec![Err(anyhow!("poll error"))],
        };
        let mut items_received = vec![];
        let mut finished_called = false;
        let handler = TestHandler {
            items_received: &mut items_received,
            finished_called: &mut finished_called,
            error_to_return: TestErrorType::None,
        };
        let mut writer = TestAtomWriter::default();
        let task = create_test_task();

        let result = poll_loop(
            ring_buffer,
            &task,
            handler,
            TestAtomWriterRef(&mut writer),
            Duration::from_secs(10),
            keep_running,
        );

        assert!(result.is_err());
        assert!(!finished_called);
        assert!(items_received.is_empty());
        assert_eq!(writer.written.len(), 1);
        match &writer.written[0] {
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                assert_eq!(*error_type, UprobeStatsInternalErrorType::BpfRingBufferPollFailed);
                assert_eq!(*task_id, 123);
                assert_eq!(*bpf_program, Some(BpfProgram::ArtTestStartActivityAsUser));
                assert_eq!(*bpf_map, Some(BpfMap::ArtTestOutputBufJit));
                assert_eq!(*failure_point, 0);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }

    #[test]
    fn poll_loop_handler_bpf_program_error() {
        let keep_running = Arc::new(AtomicBool::new(true));
        let ring_buffer =
            TestBpfRingBuffer { keep_running: keep_running.clone(), results: vec![Ok(vec![1])] };
        let mut items_received = vec![];
        let mut finished_called = false;
        let handler = TestHandler {
            items_received: &mut items_received,
            finished_called: &mut finished_called,
            error_to_return: TestErrorType::ProgramError(42),
        };
        let mut writer = TestAtomWriter::default();
        let task = create_test_task();

        let result = poll_loop(
            ring_buffer,
            &task,
            handler,
            TestAtomWriterRef(&mut writer),
            Duration::from_secs(10),
            keep_running,
        );

        assert!(result.is_err());
        assert!(!finished_called);
        assert!(items_received.is_empty());
        assert_eq!(writer.written.len(), 1);
        match &writer.written[0] {
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                assert_eq!(*error_type, UprobeStatsInternalErrorType::BpfProgramError);
                assert_eq!(*task_id, 123);
                assert_eq!(*bpf_program, Some(BpfProgram::ArtTestStartActivityAsUser));
                assert_eq!(*bpf_map, Some(BpfMap::ArtTestOutputBufJit));
                assert_eq!(*failure_point, 42);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }

    #[test]
    fn poll_loop_handler_bpf_data_invalid() {
        let keep_running = Arc::new(AtomicBool::new(true));
        let ring_buffer =
            TestBpfRingBuffer { keep_running: keep_running.clone(), results: vec![Ok(vec![1])] };
        let mut items_received = vec![];
        let mut finished_called = false;
        let handler = TestHandler {
            items_received: &mut items_received,
            finished_called: &mut finished_called,
            error_to_return: TestErrorType::DataInvalid(99),
        };
        let mut writer = TestAtomWriter::default();
        let task = create_test_task();

        let result = poll_loop(
            ring_buffer,
            &task,
            handler,
            TestAtomWriterRef(&mut writer),
            Duration::from_secs(10),
            keep_running,
        );

        assert!(result.is_err());
        assert!(!finished_called);
        assert!(items_received.is_empty());
        assert_eq!(writer.written.len(), 1);
        match &writer.written[0] {
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                assert_eq!(*error_type, UprobeStatsInternalErrorType::BpfRingBufferDataInvalid);
                assert_eq!(*task_id, 123);
                assert_eq!(*bpf_program, Some(BpfProgram::ArtTestStartActivityAsUser));
                assert_eq!(*bpf_map, Some(BpfMap::ArtTestOutputBufJit));
                assert_eq!(*failure_point, 99);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }

    #[test]
    fn poll_loop_handler_generic_error() {
        let keep_running = Arc::new(AtomicBool::new(true));
        let ring_buffer =
            TestBpfRingBuffer { keep_running: keep_running.clone(), results: vec![Ok(vec![1])] };
        let mut items_received = vec![];
        let mut finished_called = false;
        let handler = TestHandler {
            items_received: &mut items_received,
            finished_called: &mut finished_called,
            error_to_return: TestErrorType::Generic,
        };
        let mut writer = TestAtomWriter::default();
        let task = create_test_task();

        let result = poll_loop(
            ring_buffer,
            &task,
            handler,
            TestAtomWriterRef(&mut writer),
            Duration::from_secs(10),
            keep_running,
        );

        assert!(result.is_err());
        assert!(!finished_called);
        assert!(items_received.is_empty());
        assert_eq!(writer.written.len(), 1);
        match &writer.written[0] {
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                assert_eq!(*error_type, UprobeStatsInternalErrorType::TaskExecutionFailed);
                assert_eq!(*task_id, 123);
                assert_eq!(*bpf_program, Some(BpfProgram::ArtTestStartActivityAsUser));
                assert_eq!(*bpf_map, Some(BpfMap::ArtTestOutputBufJit));
                assert_eq!(*failure_point, 0);
            }
            _ => panic!("Expected UprobeStatsInternalError"),
        }
    }
}
