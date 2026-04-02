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
