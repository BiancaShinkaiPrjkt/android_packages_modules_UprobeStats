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
use std::sync::Arc;
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_bpf::{bpf_perf_event_open, bpf_ring_buffer_discard, UpdateMapElemFlags};
use uprobestats_core::atom::{AtomWriter, InternalErrorBuilder, UprobeStatsInternalErrorType};
use uprobestats_core::config_resolver::{self, ConfigError, ResolvedTask};
use uprobestats_core::task::{TaskInterface, TaskManager};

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

/// Performs the synchronous setup for a uprobestats task:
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
    .inspect_err(|e| {
        CodegenAtomWriter::default().write(
            InternalErrorBuilder::new(
                UprobeStatsInternalErrorType::ConfigParseFailed,
                // `None` means the error was not for a specific task. Write -1 to signify that.
                e.task_id().unwrap_or(-1),
            )
            .build(),
        );
    })
}

/// Runs a task using the TaskManager.
/// This handles conflict detection, lifecycle management, and execution.
pub fn run(manager: &Arc<TaskManager>, task: ResolvedTask) -> Result<()> {
    manager.run_task(
        task,
        &mut AndroidTaskInterface,
        &mut CodegenAtomWriter::default(),
        poll_registry,
    )
}
