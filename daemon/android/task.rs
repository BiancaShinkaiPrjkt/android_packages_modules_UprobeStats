//! Core functions for managing the execution of uprobestats tasks.
//! Functions should be called in the order documented.
use crate::bpf_map::generic_argument_configs::GenericArgumentConfigsBpfMap;
use crate::bpf_map::nfc_transceive::NfcTransceiveTidToUidBpfMap;
use crate::{
    bpf_handler::poll_registry,
    bpf_map::{BpfMapAccessor, binder_transaction::BinderInterfaceBpfMap},
    is_user_build,
    offsets::OffsetResolverImpl,
    process::ProcessResolverImpl,
};
use anyhow::{Result, bail};
use std::ffi::c_ulong;
use std::sync::Arc;
use uprobestats_android_statsd::CodegenAtomWriter;
use uprobestats_bpf::{
    BpfUprobeLink, UpdateMapElemFlags, bpf_perf_event_open, bpf_perf_event_open_link,
    bpf_ring_buffer_discard,
};
use uprobestats_core::atom::{AtomWriter, InternalErrorBuilder, UprobeStatsInternalErrorType};
use uprobestats_core::bpf_types::InternalBpfMap;
use uprobestats_core::config_resolver::{self, ConfigError, ResolvedArgumentConfigs, ResolvedTask};
use uprobestats_core::task::{TaskInterface, TaskManager};

struct AndroidTaskInterface;
impl TaskInterface for AndroidTaskInterface {
    type Fd = BpfUprobeLink;
    type BinderFilterMap = BpfMapAccessor<BinderInterfaceBpfMap>;

    fn attach_uprobe(
        &mut self,
        container_path: String,
        method_offset: u32,
        pid: i32,
        bpf_prog_path: String,
        cookie: u64,
    ) -> Result<Self::Fd> {
        let is_generic = uprobestats_flags_rust::generic_instrumentation();
        log::debug!(
            target: "uprobestats",
            "JETS_DEBUG: attach_uprobe: container_path={}, method_offset={}, pid={}, bpf_prog_path={}, cookie={:#x}, generic_instrumentation={}",
            container_path,
            method_offset,
            pid,
            bpf_prog_path,
            cookie,
            is_generic
        );
        if is_generic {
            bpf_perf_event_open_link(
                container_path,
                method_offset.try_into()?,
                pid,
                bpf_prog_path,
                cookie,
            )
        } else {
            let fd =
                bpf_perf_event_open(container_path, method_offset.try_into()?, pid, bpf_prog_path)?;
            Ok(BpfUprobeLink::new_legacy(fd))
        }
    }

    fn discard_ring_buffer(&mut self, map_path: &str) -> Result<bool> {
        bpf_ring_buffer_discard(map_path)
    }

    fn create_binder_filter_map(&mut self) -> Result<Self::BinderFilterMap> {
        BpfMapAccessor::new()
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

    fn drain_internal_map(&mut self, map: InternalBpfMap) -> Result<()> {
        match map {
            InternalBpfMap::BinderInterfaces => {
                let accessor = BpfMapAccessor::<BinderInterfaceBpfMap>::new()?;
                accessor.drain()?;
            }
            InternalBpfMap::NfcTransceiveTidToUid => {
                let accessor = BpfMapAccessor::<NfcTransceiveTidToUidBpfMap>::new()?;
                accessor.drain()?;
            }
            InternalBpfMap::GenericInstrumentationV2ArgumentConfigs => {
                let accessor = BpfMapAccessor::<GenericArgumentConfigsBpfMap>::new()?;
                accessor.drain()?;
            }
            _ => bail!("Unsupported internal map: {:?}", map),
        }
        Ok(())
    }

    fn write_generic_argument_configs(
        &mut self,
        method_id: u64,
        configs: &ResolvedArgumentConfigs,
    ) -> Result<()> {
        let accessor = BpfMapAccessor::<GenericArgumentConfigsBpfMap>::new()?;
        accessor.put(&method_id, configs, UpdateMapElemFlags::Upsert)?;
        Ok(())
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
        let (error_type, task_id, bpf_prog, bpf_map) = match e {
            ConfigError::ProtoUnmarshal { .. } => {
                (UprobeStatsInternalErrorType::ConfigProtoUnmarshalFailed, -1, None, None)
            }
            ConfigError::ValidationFailed { task_id, .. } => {
                (UprobeStatsInternalErrorType::ConfigValidationFailed, *task_id, None, None)
            }
            ConfigError::GuardrailDisallowed { task_id, .. } => {
                (UprobeStatsInternalErrorType::ConfigGuardrailDisallowed, *task_id, None, None)
            }
            ConfigError::FlagDisabled { task_id, bpf_program, bpf_map, .. } => {
                (UprobeStatsInternalErrorType::ConfigFlagDisabled, *task_id, *bpf_program, *bpf_map)
            }
            ConfigError::ProcessResolution { task_id, .. } => {
                (UprobeStatsInternalErrorType::ConfigProcessResolutionFailed, *task_id, None, None)
            }
            ConfigError::OffsetResolution { task_id, bpf_program, .. } => (
                UprobeStatsInternalErrorType::ConfigOffsetResolutionFailed,
                *task_id,
                *bpf_program,
                None,
            ),
        };

        let mut builder = InternalErrorBuilder::new(error_type, task_id);
        if let Some(prog) = bpf_prog {
            builder = builder.with_bpf_program(prog);
        }
        if let Some(map) = bpf_map {
            builder = builder.with_bpf_map(map);
        }
        CodegenAtomWriter::default().write(builder.build());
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
