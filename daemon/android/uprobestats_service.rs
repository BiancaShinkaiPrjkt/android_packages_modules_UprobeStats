//! UprobeStatsService is a binder service that receives task configurations from the statsd
//! process and starts tasks according to the configuration.
use crate::task;
use binder::{Interface, Status};
use log::{error, trace};
use std::sync::Arc;
use std::thread;
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_core::atom::{AtomWriter, CodegenAtom, UprobeStatsInvocationType};
use uprobestats_core::task::TaskManager;
use uprobestats_service_aidl::aidl::com::android::uprobestats::IUprobeStatsService::IUprobeStatsService;

/// The name of the UprobeStatsService.
pub const UPROBESTATS_SERVICE_NAME: &str = "uprobestats_service";

/// UprobeStatsService is a binder service that receives task configurations from the statsd
/// process and starts tasks according to the configuration.
pub struct UprobeStatsService {
    state: Arc<TaskManager>,
}

impl UprobeStatsService {
    /// Constructor
    pub fn new(state: Arc<TaskManager>) -> Self {
        Self { state }
    }
}

impl Interface for UprobeStatsService {}

impl IUprobeStatsService for UprobeStatsService {
    fn startTasks(&self, config: &[u8]) -> Result<(), Status> {
        trace!("received startTasks call");
        CodegenAtomWriter::default().write(CodegenAtom::UprobeStatsInvocation {
            invocation_type: UprobeStatsInvocationType::StartTasksReceived,
        });

        // Create a guard immediately to prevent lazy service shutdown while the thread is starting.
        let guard = binder::LazyServiceGuard::new();

        let config = config.to_vec();
        let state = self.state.clone();
        thread::spawn(move || {
            // Move the guard into the thread so it stays alive until the task is done.
            let _guard = guard;

            let task = match task::resolve_config(&config) {
                Ok(task) => task,
                Err(e) => {
                    error!("{e}");
                    return;
                }
            };

            if let Err(e) = task::run(&state, task) {
                error!("{e}");
            }
        });

        Ok(())
    }
}
