//! Resolves UprobestatsConfig protos into a list of concrete probes to be attached.
use crate::bpf_types::{BpfMap, BpfProgram};
use anyhow::{Result, anyhow, bail, ensure};
use protobuf::Message;
use std::clone::Clone;
use std::collections::{HashMap, HashSet};
use std::ffi::c_ulong;
use std::time::Duration;
use thiserror::Error;
use uprobestats_bpf_structs::{MAX_BYTES_SLOTS, MAX_PRIMITIVE_SLOTS};
use uprobestats_proto::config::{
    UprobestatsConfig,
    uprobestats_config::{
        Task,
        task::{
            AidlMethodMapping, ArgumentConfig, DeliveryConfig, InstrumentationConfig, ProbeConfig,
            StatsdLoggingConfig, TargetProcessSelection, ValueType,
            binder_transaction_filter::method_config,
            binder_transaction_filter::method_config::AtomFieldPosition,
        },
    },
};

mod guardrail;
mod offsets;
pub use offsets::{ExecutableMethodFileOffsets, MethodDescriptor, OffsetResolver};
mod process;
pub use process::{ProcessResolver, ResolvedProcess};

/// Validated task configuration + resolved process.
#[derive(Clone, Debug)]
pub struct ResolvedTask {
    /// Unique identifier for the task.
    pub id: i64,
    /// The duration of the task in seconds.
    pub duration: Duration,
    /// The resolved target process info.
    pub resolved_process: ResolvedProcess,
    /// The set of bpf maps used by the task.
    pub bpf_maps: HashSet<BpfMap>,
    /// The statsd logging config for the task (if applicable)
    pub statsd_logging_config: Option<StatsdLoggingConfig>,
    /// The individual probes for the task.
    pub resolved_probes: Vec<ResolvedProbe>,
}

/// Validated probe configuration + resolved offsets.
#[derive(Clone, Debug)]
pub struct ResolvedProbe {
    /// The descriptor of the method being probed.
    pub method_descriptor: MethodDescriptor,
    /// The offsets of the method being probed.
    pub offsets: ExecutableMethodFileOffsets,
    /// The bpf program to attach.
    pub bpf_program: BpfProgram,
    /// Binder transaction filters (if applicable), keyed by binder interface name.
    pub binder_transaction_filters: HashMap<String, InterfaceConfig>,
    /// Aidl method mapping (if applicable) for V2 Generic Instrumentation programs.
    pub aidl_method_mapping: Option<AidlMethodMapping>,
    /// Resolved arguments in userspace representation
    pub resolved_arguments: Vec<ResolvedArgumentConfig>,
    /// V2 delivery config (if applicable)
    pub generic_delivery_config: Option<DeliveryConfig>,
}

/// Common delivery metadata shared across argument configurations.
#[derive(Clone, Debug, PartialEq)]
pub struct ArgumentDeliveryConfig {
    /// The parameter index in the method signature.
    pub parameter_index: usize,
    /// The key name used for EventService delivery.
    pub bundle_key: Option<String>,
    /// The field index used for StatsD custom atom delivery.
    pub atom_field_index: Option<u32>,
}

/// Where an argument is passed when a method is invoked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ArgumentLocation {
    /// Passed in a CPU register (register index 0–7).
    Register(u8),
    /// Passed on the stack at the specified byte offset from SP.
    StackOffset(u16),
}

impl ArgumentLocation {
    /// Returns true if the argument is located on the stack.
    pub fn on_stack(&self) -> bool {
        matches!(self, Self::StackOffset(_))
    }

    /// Returns the raw source offset (register index or stack offset).
    pub fn source_offset(&self) -> u16 {
        match *self {
            Self::Register(reg) => reg.into(),
            Self::StackOffset(offset) => offset,
        }
    }
}

/// A clean, safe userspace representation of a BPF argument recording instruction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedInstruction {
    /// The argument location (register or stack offset).
    pub location: ArgumentLocation,
    /// The value type of the argument.
    pub value_type: ValueType,
    /// The assigned eBPF storage slot.
    pub slot_index: u8,
    /// Nested Java object field path depth.
    pub path_length: u8,
    /// Nested Java object field offsets.
    pub field_offsets: [u16; 3],
}

/// A wrapper for the set of argument recording configs targeting a probe.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResolvedArgumentConfigs {
    /// The 6 instructions mapping BPF registers/memory to parsed configurations
    pub instructions: [ResolvedInstruction; 6],
    /// Indicates whether the task recording required calling UID tracing
    pub requires_calling_uid: bool,
}

/// A fully resolved and validated method argument configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedArgumentConfig {
    /// Common delivery metadata.
    pub delivery: ArgumentDeliveryConfig,
    /// The low-level BPF instruction details.
    pub bpf_instruction: ResolvedInstruction,
}

/// Configuration for a specific binder interface.
#[derive(Clone, Debug, Default)]
pub struct InterfaceConfig {
    /// key = method ID a.k.a. binder transaction code
    pub methods: HashMap<c_ulong, MethodConfig>,
}

impl InterfaceConfig {
    /// Inserts a method configuration for the given method ID.
    /// Returns an error if the method ID is already present.
    pub fn insert_method(&mut self, method_id: c_ulong, method_config: MethodConfig) -> Result<()> {
        if self.methods.insert(method_id, method_config).is_some() {
            bail!("Duplicate method_id {}", method_id);
        }
        Ok(())
    }

    /// Returns the method configuration for the given method ID, if it exists.
    pub fn get_method(&self, method_id: &c_ulong) -> Option<&MethodConfig> {
        self.methods.get(method_id)
    }

    /// Returns the method IDs for the interface.
    pub fn method_ids(&self) -> Vec<c_ulong> {
        self.methods.keys().cloned().collect()
    }
}

/// Configuration for a specific binder method.
#[derive(Clone, Debug)]
pub struct MethodConfig {
    /// For sending events to `DynamicInstrumentationEventService`. Required if `atom_config` is `None.
    pub event_service_config: Option<EventServiceConfig>,
    /// For sending atoms to statsd. Required if `event_service_config` is `None`.
    pub atom_config: Option<AtomConfig>,
}

/// Configuration for sending events to `DynamicInstrumentationEventService`.
#[derive(Clone, Debug, PartialEq)]
pub struct EventServiceConfig {
    /// The mode of the event service config.
    pub mode: EventMode,
}

impl From<method_config::EventServiceConfig> for EventServiceConfig {
    fn from(event_service_config: method_config::EventServiceConfig) -> Self {
        EventServiceConfig {
            mode: match event_service_config.flush {
                Some(true) => EventMode::Flush,
                _ => EventMode::Buffer,
            },
        }
    }
}

/// The mode of an event service config - controls how events are sent to `DynamicInstrumentationEventService`.
#[derive(Clone, Debug, PartialEq)]
pub enum EventMode {
    /// Flush the event immediately, including any previously buffered events.
    Flush,
    /// Add the event to the event buffer to be sent with the next flush.
    Buffer,
}

/// Configuration for logging a binder interface method invocation to statsd.
#[derive(Clone, Debug)]
pub struct AtomConfig {
    /// Which atom to log
    pub atom_id: u32,
    /// Where to put any extra data for the atom. If empty, an empty atom with the given ID is logged (which is still useful for e.g. counting invocations)
    pub atom_field_positions: Vec<AtomFieldPosition>,
}

impl TryFrom<method_config::AtomConfig> for AtomConfig {
    type Error = anyhow::Error;
    fn try_from(atom_config: method_config::AtomConfig) -> Result<Self> {
        let Some(atom_id) = atom_config.atom_id else {
            bail!("atom_config.atom_id is required");
        };
        if atom_id <= 0 {
            bail!("atom_config.atom_id must be positive integer");
        }
        let atom_id = atom_id.try_into()?;
        Ok(AtomConfig {
            atom_id,
            atom_field_positions: atom_config
                .atom_field_positions
                .into_iter()
                .map(|e| e.enum_value_or_default())
                .collect(),
        })
    }
}

/// Detailed error types encountered during configuration parsing, validation, and probe resolution.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to unmarshal raw protobuf bytes.
    #[error("Failed to unmarshal raw config proto bytes: {error}")]
    ProtoUnmarshal {
        /// The underlying error.
        #[source]
        error: anyhow::Error,
    },
    /// A single task failed structural or field validation.
    #[error("Task {task_id}: Configuration validation failed: {error}")]
    ValidationFailed {
        /// The ID of the task that failed validation.
        task_id: i64,
        /// The underlying validation error.
        #[source]
        error: anyhow::Error,
    },
    /// A task was rejected by security allowlist guardrails on a user build device.
    #[error("Task {task_id}: Guardrail disallowed configuration on this device: {error}")]
    GuardrailDisallowed {
        /// The ID of the disallowed task.
        task_id: i64,
        /// The underlying guardrail rejection error.
        #[source]
        error: anyhow::Error,
    },
    /// A required feature flag for a BPF map or program is disabled.
    #[error("Task {task_id}: Required feature flag disabled: {error}")]
    FlagDisabled {
        /// The ID of the task.
        task_id: i64,
        /// The disabled BPF program, if applicable.
        bpf_program: Option<BpfProgram>,
        /// The disabled BPF map, if applicable.
        bpf_map: Option<BpfMap>,
        /// The underlying flag error.
        #[source]
        error: anyhow::Error,
    },
    /// Failed to resolve the target process PID/UID.
    #[error("Task {task_id}: Failed to resolve target process: {error}")]
    ProcessResolution {
        /// The ID of the task.
        task_id: i64,
        /// The underlying process resolution error.
        #[source]
        error: anyhow::Error,
    },
    /// Failed to resolve ART JIT/AOT method offsets for a probe.
    #[error("Task {task_id}: Failed to resolve ART offsets for probe: {error}")]
    OffsetResolution {
        /// The ID of the task.
        task_id: i64,
        /// The BPF program associated with the probe.
        bpf_program: Option<BpfProgram>,
        /// The underlying offset resolution error.
        #[source]
        error: anyhow::Error,
    },
}

impl ConfigError {
    /// Returns the task ID if this error is for a specific task, None otherwise.
    pub fn task_id(&self) -> Option<i64> {
        match self {
            ConfigError::ProtoUnmarshal { .. } => None,
            ConfigError::ValidationFailed { task_id, .. }
            | ConfigError::GuardrailDisallowed { task_id, .. }
            | ConfigError::FlagDisabled { task_id, .. }
            | ConfigError::ProcessResolution { task_id, .. }
            | ConfigError::OffsetResolution { task_id, .. } => {
                if *task_id < 0 {
                    None
                } else {
                    Some(*task_id)
                }
            }
        }
    }
}

/// Parses a byte array into a UprobestatsConfig proto, validates it, and resolves it into a
/// ResolvedTask.
pub fn resolve_config(
    config_bytes: &[u8],
    is_user_build: bool,
    process_resolver: &impl ProcessResolver,
    offset_resolver: &impl OffsetResolver,
) -> Result<ResolvedTask, ConfigError> {
    let config = read_config_from_bytes(config_bytes)
        .map_err(|e| ConfigError::ProtoUnmarshal { error: e })?;
    if config.tasks.len() != 1 {
        return Err(ConfigError::ValidationFailed {
            task_id: -1,
            error: anyhow!("Config must have exactly one task, got {}", config.tasks.len()),
        });
    }

    let task = &config.tasks[0];
    let statsd_subscription_id = config.statsd_metadata.as_ref().and_then(|m| m.subscription_id);
    let id = task.task_id.or(statsd_subscription_id).unwrap_or(0);

    // Check guardrails.
    // We assume offsets_api_enabled is true, as the daemon always uses the offsets API now.
    let is_allowed = guardrail::is_allowed(&config, is_user_build, true)
        .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;

    if !is_allowed {
        return Err(ConfigError::GuardrailDisallowed {
            task_id: id,
            error: anyhow!("uprobestats probing config disallowed on this device"),
        });
    }

    resolve_single_task(task, id, process_resolver, offset_resolver)
}

/// Validates a single task proto and enriches it with the information needed to attach
/// uprobes and consume their results.
fn resolve_single_task(
    task: &Task,
    id: i64,
    process_resolver: &impl ProcessResolver,
    offset_resolver: &impl OffsetResolver,
) -> Result<ResolvedTask, ConfigError> {
    if task.probe_configs.iter().any(|p| p.instrumentation_config.is_some())
        && !uprobestats_flags_rust::generic_instrumentation()
    {
        return Err(ConfigError::FlagDisabled {
            task_id: id,
            bpf_program: None,
            bpf_map: None,
            error: anyhow!(
                "generic_instrumentation flag is disabled, rejecting task with instrumentation_config"
            ),
        });
    }

    let bpf_maps: Result<HashSet<BpfMap>, ConfigError> = task
        .bpf_maps
        .iter()
        .map(|bpf_map| {
            let bpf_map = BpfMap::from_filename(bpf_map.as_str())
                .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;
            if !is_bpf_map_enabled(&bpf_map) {
                return Err(ConfigError::FlagDisabled {
                    task_id: id,
                    bpf_program: None,
                    bpf_map: Some(bpf_map),
                    error: anyhow!("{} is disabled by flag", bpf_map.path()),
                });
            }
            Ok(bpf_map)
        })
        .collect();

    let bpf_maps = bpf_maps?;

    let duration_seconds = task.duration_seconds.ok_or_else(|| ConfigError::ValidationFailed {
        task_id: id,
        error: anyhow!("Task duration is required"),
    })?;
    if duration_seconds <= 0 {
        return Err(ConfigError::ValidationFailed {
            task_id: id,
            error: anyhow!("Task duration must be greater than 0"),
        });
    }
    let duration = Duration::from_secs(duration_seconds.try_into().map_err(
        |e: std::num::TryFromIntError| ConfigError::ValidationFailed {
            task_id: id,
            error: e.into(),
        },
    )?);

    let statsd_logging_config = task.statsd_logging_config.clone().into_option();

    let target_process_selection = task
        .target_process_selection
        .unwrap_or(TargetProcessSelection::UNKNOWN.into())
        .enum_value_or_default();

    let resolved_process = process_resolver
        .resolve_process(
            task.target_process_name.as_deref(), // Pass optional process name
            target_process_selection,
            duration,
        )
        .map_err(|e| ConfigError::ProcessResolution { task_id: id, error: e })?;

    let resolved_probes =
        resolve_probes(task.probe_configs.clone(), id, &resolved_process, offset_resolver)?;

    Ok(ResolvedTask {
        id,
        duration,
        resolved_process,
        bpf_maps,
        statsd_logging_config,
        resolved_probes,
    })
}

fn resolve_probes(
    probe_configs: Vec<ProbeConfig>,
    id: i64,
    resolved_process: &ResolvedProcess,
    resolver: &impl OffsetResolver,
) -> Result<Vec<ResolvedProbe>, ConfigError> {
    let arch =
        get_current_arch().map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;
    probe_configs
        .into_iter()
        .map(|probe| {
            let bpf_name =
                probe.bpf_name.as_ref().ok_or_else(|| ConfigError::ValidationFailed {
                    task_id: id,
                    error: anyhow!("bpf_name is required"),
                })?;
            let bpf_program = BpfProgram::from_filename(bpf_name.as_str())
                .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;
            if !is_bpf_program_enabled(&bpf_program) {
                return Err(ConfigError::FlagDisabled {
                    task_id: id,
                    bpf_program: Some(bpf_program),
                    bpf_map: None,
                    error: anyhow!("{} is disabled by flag", bpf_name),
                });
            }

            let aidl_method_mapping = resolve_aidl_method_mapping(&probe, &bpf_program)
                .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;

            let binder_transaction_filters =
                resolve_binder_transaction_filters(&probe, bpf_name)
                    .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?;

            let fully_qualified_class_name =
                probe.fully_qualified_class_name.clone().ok_or_else(|| {
                    ConfigError::ValidationFailed {
                        task_id: id,
                        error: anyhow!("fully_qualified_class_name is required"),
                    }
                })?;
            let method_name =
                probe.method_name.clone().ok_or_else(|| ConfigError::ValidationFailed {
                    task_id: id,
                    error: anyhow!("method_name is required"),
                })?;
            let fully_qualified_parameters = probe.fully_qualified_parameters.clone();
            let method_descriptor = MethodDescriptor {
                fully_qualified_class_name,
                method_name,
                fully_qualified_parameters,
            };

            let offsets =
                resolver.resolve_offsets(resolved_process, &method_descriptor).map_err(|e| {
                    ConfigError::OffsetResolution {
                        task_id: id,
                        bpf_program: Some(bpf_program),
                        error: e,
                    }
                })?;
            let offsets = offsets.ok_or_else(|| ConfigError::OffsetResolution {
                task_id: id,
                bpf_program: Some(bpf_program),
                error: anyhow!(
                    "Failed to get offsets for class: {}, method: {}, params: {:?}",
                    method_descriptor.fully_qualified_class_name,
                    method_descriptor.method_name,
                    method_descriptor.fully_qualified_parameters
                ),
            })?;

            let is_static = probe.is_static.unwrap_or(false);
            let has_aidl_mapping = aidl_method_mapping.is_some();
            let resolved_arguments = if let Some(config) = probe.instrumentation_config.as_ref() {
                resolve_instrumentation_config(
                    config,
                    &method_descriptor,
                    is_static,
                    arch,
                    has_aidl_mapping,
                )
                .map_err(|e| ConfigError::ValidationFailed { task_id: id, error: e })?
            } else {
                Vec::new()
            };

            let generic_delivery_config = probe
                .instrumentation_config
                .as_ref()
                .and_then(|config| config.delivery_config.clone().into_option());

            Ok(ResolvedProbe {
                method_descriptor,
                offsets,
                bpf_program,
                binder_transaction_filters,
                aidl_method_mapping,
                resolved_arguments,
                generic_delivery_config,
            })
        })
        .collect::<Result<Vec<_>, ConfigError>>()
}

fn resolve_aidl_method_mapping(
    probe: &ProbeConfig,
    bpf_program: &BpfProgram,
) -> Result<Option<AidlMethodMapping>> {
    let mapping = probe.aidl_method_mapping.clone().into_option();
    if let Some(ref m) = mapping {
        let is_v2 = matches!(
            bpf_program,
            BpfProgram::GenericInstrumentationV2CallDetail
                | BpfProgram::GenericInstrumentationV2BinderExecTransactInternal
        );
        ensure!(
            is_v2,
            "aidl_method_mapping is only supported for GenericInstrumentationV2 programs"
        );
        ensure!(
            !m.interface_descriptor.as_ref().is_none_or(|s| s.is_empty()),
            "aidl_method_mapping.interface_descriptor must be non-empty"
        );
        ensure!(
            m.transaction_code.unwrap_or(0) > 0,
            "aidl_method_mapping.transaction_code must be a positive non-zero integer"
        );
    }
    Ok(mapping)
}

const BINDER_BPF_PROGRAM_NAME: &str = "prog_Binder_uprobe_exec_transact_internal";
fn resolve_binder_transaction_filters(
    probe: &ProbeConfig,
    bpf_name: &str,
) -> Result<HashMap<String, InterfaceConfig>> {
    match bpf_name {
        BINDER_BPF_PROGRAM_NAME => {
            ensure!(
                !probe.binder_transaction_filters.is_empty(),
                "{BINDER_BPF_PROGRAM_NAME} requires at least one binder_transaction_filter",
            );
            let mut filters = HashMap::new();
            for filter in &probe.binder_transaction_filters {
                let Some(ref interface_name) = filter.interface_name else {
                    bail!("binder_transaction_filter.interface_name is required");
                };
                ensure!(
                    !interface_name.is_empty(),
                    "binder_transaction_filter.interface_name must be non-empty"
                );
                ensure!(
                    !filter.method_configs.is_empty(),
                    "binder_transaction_filter.method_configs must be non-empty"
                );

                let mut interface_config = InterfaceConfig::default();
                for method_config_proto in &filter.method_configs {
                    let method_id: c_ulong = method_config_proto.method_id
                               .filter(|&id| id > 0)
                               .map(|id| id.try_into())
                               .transpose()?
                               .ok_or_else(|| {
                                   anyhow!("binder_transaction_filter.method_config.method_id is required and must be a positive integer")
                               })?;

                    ensure!(
                        method_config_proto.event_service_config.is_some()
                            || method_config_proto.atom_config.is_some(),
                        "either method_config.event_service_config, method_config.atom_config, or both, must be present"
                    );

                    let event_service_config = method_config_proto
                        .event_service_config
                        .clone()
                        .into_option()
                        .map(|config| config.try_into())
                        .transpose()?;

                    let atom_config = method_config_proto
                        .atom_config
                        .clone()
                        .into_option()
                        .map(|config| config.try_into())
                        .transpose()?;

                    interface_config.insert_method(
                        method_id,
                        MethodConfig { event_service_config, atom_config },
                    )?;
                }

                if filters.insert(interface_name.to_string(), interface_config).is_some() {
                    bail!("Duplicate interface_name {}", interface_name);
                }
            }
            Ok(filters)
        }
        _ => {
            ensure!(
                probe.binder_transaction_filters.is_empty(),
                "binder_transaction_filters is only supported for {BINDER_BPF_PROGRAM_NAME} but got {bpf_name}",
            );
            Ok(HashMap::new())
        }
    }
}

/// Parses a byte array into a UprobestatsConfig proto.
pub fn read_config_from_bytes(config_bytes: &[u8]) -> Result<UprobestatsConfig> {
    UprobestatsConfig::parse_from_bytes(config_bytes)
        .map_err(|e| anyhow!("Failed to parse config from bytes: {e}"))
}

fn is_bpf_program_enabled(bpf_prog: &BpfProgram) -> bool {
    match bpf_prog {
        BpfProgram::DisruptiveAppBindServiceLocked
        | BpfProgram::DisruptiveAppSetComponentEnabledSetting => {
            uprobestats_mainline_flags_rust::uprobestats_monitor_disruptive_app_activities()
        }
        BpfProgram::BitmapAllocationBitmapCreationForSnapshot
        | BpfProgram::BitmapAllocationApplyFreeFunction => {
            uprobestats_mainline_flags_rust::enable_bitmap_snapshot()
        }
        BpfProgram::BitmapAllocationCreateScaledBitmap => {
            uprobestats_mainline_flags_rust::enable_bitmap_scaled_instrumentation()
        }
        BpfProgram::BitmapAllocationActivityPerformStart => {
            uprobestats_mainline_flags_rust::enable_bitmap_snapshot()
        }
        BpfProgram::BinderExecTransactInternal => {
            uprobestats_mainline_flags_rust::enable_binder_transaction()
        }
        BpfProgram::AccessibilityDispatchGesture
        | BpfProgram::AccessibilityGrantRuntimePermission => {
            uprobestats_flags_rust::a11y_runtime_permission()
        }
        BpfProgram::AccessibilityPerformGlobalAction => {
            uprobestats_flags_rust::screenshot_abuse_tracking()
        }
        BpfProgram::KeepAliveAcquireWakeLockInternal
        | BpfProgram::KeepAliveReleaseWakeLockInternal => {
            uprobestats_flags_rust::keepalive_wakelock_abuse()
        }
        BpfProgram::NfcTransceive | BpfProgram::NfcTransceiveBinderExecTransactInternal => {
            uprobestats_flags_rust::nfc_transceive()
        }
        BpfProgram::ProcessManagementSetUidTempAllowlistState
        | BpfProgram::ProcessManagementUpdateDeviceIdleTempAllowlist
        | BpfProgram::GenericInstrumentationCallDetail
        | BpfProgram::GenericInstrumentationCallTimestamp => true,
        BpfProgram::GenericInstrumentationV2CallDetail
        | BpfProgram::GenericInstrumentationV2BinderExecTransactInternal => {
            uprobestats_flags_rust::generic_instrumentation()
        }
    }
}

fn is_bpf_map_enabled(bpf_map: &BpfMap) -> bool {
    match bpf_map {
        BpfMap::DisruptiveAppBindServiceLockedOutputBuf
        | BpfMap::DisruptiveAppComponentEnabledSettingOutputBuf => {
            uprobestats_mainline_flags_rust::uprobestats_monitor_disruptive_app_activities()
        }
        BpfMap::BitmapAllocationOutput => {
            uprobestats_mainline_flags_rust::enable_bitmap_snapshot()
                || uprobestats_mainline_flags_rust::enable_bitmap_scaled_instrumentation()
        }
        BpfMap::BinderOutputBuf => uprobestats_mainline_flags_rust::enable_binder_transaction(),
        BpfMap::AccessibilityOutputBuf => {
            uprobestats_flags_rust::a11y_runtime_permission()
                || uprobestats_flags_rust::screenshot_abuse_tracking()
        }
        BpfMap::KeepAliveOutputBuf => uprobestats_flags_rust::keepalive_wakelock_abuse(),
        BpfMap::NfcTransceiveOutputBuf => uprobestats_flags_rust::nfc_transceive(),
        BpfMap::ProcessManagementSetUidTempAllowlistStateRecords
        | BpfMap::ProcessManagementUpdateDeviceIdleTempAllowlistRecords
        | BpfMap::GenericInstrumentationCallDetailBuf
        | BpfMap::GenericInstrumentationCallTimestampBuf => true,
        BpfMap::GenericInstrumentationV2CallDetailBuf => {
            uprobestats_flags_rust::generic_instrumentation()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arch {
    Arm64,
    X86_64,
}

fn get_current_arch() -> Result<Arch> {
    match std::env::consts::ARCH {
        "aarch64" => Ok(Arch::Arm64),
        "x86_64" => Ok(Arch::X86_64),
        _ => bail!("Unsupported architecture: {}", std::env::consts::ARCH),
    }
}

fn map_type_string_to_value_type(type_str: &str) -> Option<ValueType> {
    match type_str {
        "boolean" => Some(ValueType::VALUE_TYPE_BOOL),
        "int" => Some(ValueType::VALUE_TYPE_INT32),
        "long" => Some(ValueType::VALUE_TYPE_INT64),
        "byte" => Some(ValueType::VALUE_TYPE_BYTE),
        "short" => Some(ValueType::VALUE_TYPE_SHORT),
        "char" => Some(ValueType::VALUE_TYPE_CHAR),
        "java.lang.String" => Some(ValueType::VALUE_TYPE_STRING),
        "[B" => Some(ValueType::VALUE_TYPE_ARRAY),
        _ => None,
    }
}

fn validate_argument_config(
    config: &ArgumentConfig,
    method_descriptor: &MethodDescriptor,
    has_event_service: bool,
    has_statsd: bool,
) -> Result<(ArgumentDeliveryConfig, ValueType)> {
    let parameter_index =
        config.parameter_index.ok_or_else(|| anyhow!("parameter_index is required"))? as usize;

    if has_event_service {
        let bundle_key = config.bundle_key.as_ref().ok_or_else(|| {
            anyhow!("bundle_key is required when event_service_config is configured")
        })?;
        ensure!(
            !bundle_key.is_empty(),
            "bundle_key must be non-empty when event_service_config is configured"
        );
    }

    let atom_field_index = if has_statsd {
        let index = config.atom_field_index.ok_or_else(|| {
            anyhow!("atom_field_index is required when statsd_config is configured")
        })? as u32;
        ensure!(index > 0, "atom_field_index must be a positive integer");
        Some(index)
    } else {
        None
    };

    if parameter_index == 0 {
        bail!(
            "parameter_index 0 (reserved for 'this') is not yet supported. Deferring until nested field extraction is supported."
        );
    }

    if parameter_index > method_descriptor.fully_qualified_parameters.len() {
        bail!(
            "parameter_index {} is out of bounds for method with {} parameters",
            parameter_index,
            method_descriptor.fully_qualified_parameters.len()
        );
    }

    let param_type = &method_descriptor.fully_qualified_parameters[parameter_index - 1];
    let val_type = map_type_string_to_value_type(param_type);

    if let Some(java_obj_config) = config.java_object_config.as_ref() {
        if !java_obj_config.java_object_field_path.is_empty() {
            bail!("Nested field extraction is not supported in this version");
        }
        if let Some(proto_val_type) = java_obj_config.value_type {
            let proto_val_type = proto_val_type.enum_value_or_default();
            if let Some(sig_val_type) = val_type {
                if sig_val_type != proto_val_type {
                    bail!(
                        "Configured value_type {:?} does not match method signature type {:?}",
                        proto_val_type,
                        sig_val_type
                    );
                }
            } else {
                if proto_val_type != ValueType::VALUE_TYPE_STRING
                    && proto_val_type != ValueType::VALUE_TYPE_ARRAY
                {
                    bail!(
                        "Configured value_type {:?} for non-primitive parameter {}",
                        proto_val_type,
                        param_type
                    );
                }
            }
        }
    }

    let Some(resolved_val_type) = val_type else {
        bail!("Unsupported parameter type for generic instrumentation: {}", param_type);
    };

    Ok((
        ArgumentDeliveryConfig {
            parameter_index,
            bundle_key: config.bundle_key.clone(),
            atom_field_index,
        },
        resolved_val_type,
    ))
}

fn art_parameter_stack_slot_size(param_type: &str) -> usize {
    match param_type {
        "long" | "double" => 8,
        _ => 4,
    }
}

fn resolve_art_argument_location(
    arch: Arch,
    fully_qualified_parameters: &[String],
    is_static: bool,
    parameter_index: usize,
) -> Result<ArgumentLocation> {
    ensure!(
        parameter_index > 0,
        "parameter_index 0 (reserved for 'this') is not yet supported. Deferring until nested field extraction is supported."
    );
    ensure!(
        parameter_index <= fully_qualified_parameters.len(),
        "parameter_index {} exceeds formal parameters length {}",
        parameter_index,
        fully_qualified_parameters.len()
    );

    // For instance methods, Reg0 = ArtMethod*, Reg1 = this. Formal pars start at Reg2 (+1 relative to index).
    // For static methods, Reg0 = ArtMethod*. Formal pars start at Reg1 (equal to index).
    let position = if is_static { parameter_index } else { parameter_index + 1 };

    let max_registers = match arch {
        Arch::Arm64 => 8,
        Arch::X86_64 => 6,
    };

    if position < max_registers {
        Ok(ArgumentLocation::Register(position.try_into().expect("Register index must fit in u8")))
    } else {
        let initial_offset = if is_static { 8 } else { 12 };
        let cumulative_bytes: usize = initial_offset
            + fully_qualified_parameters
                .iter()
                .take(parameter_index - 1)
                .map(|param_type| art_parameter_stack_slot_size(param_type))
                .sum::<usize>();

        Ok(ArgumentLocation::StackOffset(
            cumulative_bytes.try_into().expect("Method stack offset must fit in u16"),
        ))
    }
}

fn resolve_instrumentation_config(
    instrumentation_config: &InstrumentationConfig,
    method_descriptor: &MethodDescriptor,
    is_static: bool,
    arch: Arch,
    has_aidl_method_mapping: bool,
) -> Result<Vec<ResolvedArgumentConfig>> {
    let delivery_config = instrumentation_config.delivery_config.as_ref();
    let has_event_service = delivery_config.and_then(|d| d.event_service_config.as_ref()).is_some();
    let statsd_config = delivery_config.and_then(|d| d.statsd_config.as_ref());
    let has_statsd = statsd_config.is_some();

    ensure!(
        has_event_service || has_statsd,
        "InstrumentationConfig must configure at least one delivery target (event_service_config or statsd_config)"
    );

    let mut primitive_slot_count = 0;
    let mut bytes_slot_count = 0;

    let validated_configs = instrumentation_config
        .argument_configs
        .iter()
        .map(|config| {
            validate_argument_config(config, method_descriptor, has_event_service, has_statsd)
        })
        .collect::<Result<Vec<_>>>()?;

    if let Some(statsd) = statsd_config {
        let mut all_indices = Vec::new();
        if let Some(calling_uid_idx) = statsd.calling_uid_atom_field_index {
            ensure!(
                has_aidl_method_mapping,
                "calling_uid_atom_field_index requires aidl_method_mapping"
            );
            all_indices.push(calling_uid_idx);
        }
        for (delivery, _) in &validated_configs {
            if let Some(atom_field_idx) = delivery.atom_field_index {
                // The proto defines atom_field_index as int32, though we sometimes treat it as u32.
                // We convert it to i32 here for a uniform collection type with calling_uid_idx.
                all_indices
                    .push(atom_field_idx.try_into().expect("atom_field_index should fit in i32"));
            }
        }

        all_indices.sort_unstable();

        for (i, &idx) in all_indices.iter().enumerate() {
            let expected = (i + 1) as i32;
            ensure!(
                idx == expected,
                "StatsD atom field indices must be strictly contiguous starting from 1 with no duplicates. Expected field index {}, but found {}.",
                expected,
                idx
            );
        }
    }

    if validated_configs.len() > MAX_PRIMITIVE_SLOTS as usize {
        bail!(
            "Too many total arguments configured across bytes and primitives (max {})",
            MAX_PRIMITIVE_SLOTS
        );
    }

    validated_configs
        .into_iter()
        .map(|(delivery, value_type)| {
            let slot_index;
            if value_type == ValueType::VALUE_TYPE_STRING
                || value_type == ValueType::VALUE_TYPE_ARRAY
            {
                if bytes_slot_count >= MAX_BYTES_SLOTS as usize {
                    bail!("Too many bytes arguments configured (max {})", MAX_BYTES_SLOTS);
                }
                slot_index = bytes_slot_count;
                bytes_slot_count += 1;
            } else {
                if primitive_slot_count >= MAX_PRIMITIVE_SLOTS as usize {
                    bail!("Too many primitive arguments configured (max {})", MAX_PRIMITIVE_SLOTS);
                }
                slot_index = primitive_slot_count;
                primitive_slot_count += 1;
            }

            let location = resolve_art_argument_location(
                arch,
                &method_descriptor.fully_qualified_parameters,
                is_static,
                delivery.parameter_index,
            )?;

            Ok(ResolvedArgumentConfig {
                delivery,
                bpf_instruction: ResolvedInstruction {
                    location,
                    value_type,
                    slot_index: slot_index.try_into().expect("Slot index must fit in u8"),
                    path_length: 0,
                    field_offsets: [0; 3],
                },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use protobuf::Message;
    use uprobestats_proto::config::{
        UprobestatsConfig,
        uprobestats_config::{
            StatsdUprobeMetadata, Task,
            task::{
                AidlMethodMapping, ArgumentConfig, BinderTransactionFilter, JavaObjectConfig,
                ProbeConfig, StatsdConfig,
                binder_transaction_filter::MethodConfig as ProtoMethodConfig,
                binder_transaction_filter::method_config::{
                    AtomConfig as ProtoAtomConfig, EventServiceConfig as ProtoEventServiceConfig,
                },
            },
        },
    };

    fn make_task(duration: i32) -> Task {
        let mut task = Task::new();
        task.duration_seconds = Some(duration);
        task
    }

    fn make_probe(bpf_name: &str, class: &str, method: &str) -> ProbeConfig {
        let mut probe = ProbeConfig::new();
        probe.bpf_name = Some(bpf_name.to_string());
        probe.fully_qualified_class_name = Some(class.to_string());
        probe.method_name = Some(method.to_string());
        probe
    }

    fn default_probe() -> ProbeConfig {
        make_probe(
            "prog_GenericInstrumentation_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        )
    }

    fn default_resolved_process() -> ResolvedProcess {
        ResolvedProcess { name: "test_process".to_string(), pid: 123, uid: 456 }
    }

    fn make_filter(
        interface: Option<&str>,
        methods: Vec<(i64, Option<bool>, Option<i32>)>,
    ) -> BinderTransactionFilter {
        let mut filter = BinderTransactionFilter::new();
        filter.interface_name = interface.map(|s| s.to_string());
        filter.method_configs = methods
            .into_iter()
            .map(|(method_id, flush, atom_id)| {
                let event_service_config = flush.map(|f| {
                    let mut config = ProtoEventServiceConfig::new();
                    config.flush = Some(f);
                    config
                });
                let atom_config = atom_id.map(|id| {
                    let mut config = ProtoAtomConfig::new();
                    config.atom_id = Some(id);
                    config
                });
                ProtoMethodConfig {
                    method_id: Some(method_id),
                    event_service_config: event_service_config.into(),
                    atom_config: atom_config.into(),
                    ..ProtoMethodConfig::default()
                }
            })
            .collect();
        filter
    }

    fn default_filter() -> BinderTransactionFilter {
        make_filter(Some("test.interface"), vec![(1, Some(false), None)])
    }

    fn assert_err_contains<T: std::fmt::Debug, E: std::fmt::Display + std::fmt::Debug>(
        result: Result<T, E>,
        substring: &str,
    ) {
        let err = result.expect_err("Expected error, got Ok");
        assert!(
            err.to_string().contains(substring),
            "Error {:?} did not contain '{}'",
            err,
            substring
        );
    }

    fn resolve_task_simple(task: &Task) -> Result<ResolvedTask, ConfigError> {
        resolve_single_task(task, 0, &MockProcessResolver::success(), &MockOffsetResolver::none())
    }

    fn resolve_probes_simple(
        probes: Vec<ProbeConfig>,
        resolver: &impl OffsetResolver,
    ) -> Result<Vec<ResolvedProbe>, ConfigError> {
        resolve_probes(probes, 0, &default_resolved_process(), resolver)
    }

    struct MockProcessResolver {
        result: Result<ResolvedProcess, anyhow::Error>,
    }

    impl MockProcessResolver {
        fn success() -> Self {
            Self { result: Ok(default_resolved_process()) }
        }
    }

    impl ProcessResolver for MockProcessResolver {
        fn resolve_process(
            &self,
            _process_name: Option<&str>,
            _target_process_selection: TargetProcessSelection,
            _timeout: Duration,
        ) -> Result<ResolvedProcess> {
            // A simple way to handle clonable errors for testing purposes
            match &self.result {
                Ok(p) => Ok(p.clone()),
                Err(e) => Err(anyhow!(e.to_string())),
            }
        }
    }

    struct MockOffsetResolver {
        result: Result<Option<ExecutableMethodFileOffsets>, anyhow::Error>,
    }

    impl MockOffsetResolver {
        fn success() -> Self {
            Self {
                result: Ok(Some(ExecutableMethodFileOffsets {
                    container_path: "/path/to/file".to_string(),
                    container_offset: 0,
                    method_offset: 1234,
                })),
            }
        }
        fn none() -> Self {
            Self { result: Ok(None) }
        }
    }

    impl OffsetResolver for MockOffsetResolver {
        fn resolve_offsets(
            &self,
            _target_process: &ResolvedProcess,
            _method_descriptor: &MethodDescriptor,
        ) -> Result<Option<ExecutableMethodFileOffsets>> {
            match &self.result {
                Ok(opt) => Ok(opt.clone()),
                Err(e) => Err(anyhow!(e.to_string())),
            }
        }
    }

    #[test]
    fn resolve_single_task_success() {
        let resolved_task = resolve_task_simple(&make_task(10)).unwrap();
        let expected = default_resolved_process();
        assert_eq!(resolved_task.resolved_process.pid, expected.pid);
        assert_eq!(resolved_task.resolved_process.uid, expected.uid);
        assert_eq!(resolved_task.resolved_process.name, expected.name);
    }

    #[test]
    fn resolve_single_task_no_tasks() {
        let config = UprobestatsConfig::new(); // No tasks
        let result = resolve_config(
            &config.write_to_bytes().unwrap(),
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::none(),
        );
        assert_err_contains(result, "Config must have exactly one task, got 0");
    }

    #[test]
    fn resolve_single_task_no_duration() {
        assert_err_contains(resolve_task_simple(&Task::new()), "Task duration is required");
    }

    #[test]
    fn resolve_single_task_process_resolver_error() {
        let resolver = MockProcessResolver { result: Err(anyhow!("process not found")) };
        let task = make_task(10);
        let result = resolve_single_task(&task, 0, &resolver, &MockOffsetResolver::none());
        assert_err_contains(result, "process not found");
    }

    #[test]
    fn resolve_single_task_multiple_tasks() {
        let task1 = make_task(10);
        let task2 = make_task(20);
        let config = UprobestatsConfig { tasks: vec![task1, task2], ..Default::default() };

        let result = resolve_config(
            &config.write_to_bytes().unwrap(),
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::none(),
        );
        assert_err_contains(result, "Config must have exactly one task, got 2");
    }

    #[test]
    fn resolve_single_task_zero_duration() {
        assert_err_contains(resolve_task_simple(&make_task(0)), "must be greater than 0");
    }

    #[test]
    fn resolve_probes_success() {
        let resolved_probes =
            resolve_probes_simple(vec![default_probe()], &MockOffsetResolver::success()).unwrap();
        assert_eq!(resolved_probes.len(), 1);
        assert_eq!(resolved_probes[0].offsets.container_path, "/path/to/file");
        assert_eq!(resolved_probes[0].offsets.method_offset, 1234);
        assert_eq!(resolved_probes[0].bpf_program, BpfProgram::GenericInstrumentationCallDetail);
    }

    #[test]
    fn resolve_probes_offset_not_found() {
        let result = resolve_probes_simple(vec![default_probe()], &MockOffsetResolver::none());
        assert_err_contains(result, "Failed to get offsets");
    }

    #[test]
    fn resolve_probes_missing_bpf_name() {
        let mut probe = default_probe();
        probe.bpf_name = None;
        assert_err_contains(
            resolve_probes_simple(vec![probe], &MockOffsetResolver::none()),
            "bpf_name is required",
        );
    }

    #[test]
    fn resolve_probes_missing_method_name() {
        let mut probe = default_probe();
        probe.method_name = None;
        assert_err_contains(
            resolve_probes_simple(vec![probe], &MockOffsetResolver::none()),
            "method_name is required",
        );
    }

    #[test]
    fn resolve_probes_multiple_probes() {
        let probe1 = make_probe(
            "prog_GenericInstrumentation_uprobe_call_detail",
            "com.example.Test1",
            "testMethod1",
        );
        let probe2 = make_probe(
            "prog_GenericInstrumentation_uprobe_call_timestamp",
            "com.example.Test2",
            "testMethod2",
        );

        let resolved_probes =
            resolve_probes_simple(vec![probe1, probe2], &MockOffsetResolver::success()).unwrap();
        assert_eq!(resolved_probes.len(), 2);
    }

    #[test]
    fn resolve_probes_missing_class_name() {
        let mut probe = default_probe();
        probe.fully_qualified_class_name = None;
        assert_err_contains(
            resolve_probes_simple(vec![probe], &MockOffsetResolver::none()),
            "fully_qualified_class_name is required",
        );
    }

    #[test]
    fn resolve_probes_offset_resolver_error() {
        let resolver = MockOffsetResolver { result: Err(anyhow!("resolver error")) };
        assert_err_contains(
            resolve_probes_simple(vec![default_probe()], &resolver),
            "resolver error",
        );
    }

    #[test]
    fn read_config_from_bytes_valid() {
        let config = UprobestatsConfig { tasks: vec![Task::new()], ..Default::default() };
        let bytes = config.write_to_bytes().unwrap();
        let parsed_config = read_config_from_bytes(&bytes).unwrap();
        assert_eq!(config, parsed_config);
    }

    #[test]
    fn read_config_from_bytes_invalid() {
        let bytes = vec![0xDE, 0xAD, 0xBE, 0xEF];
        assert!(read_config_from_bytes(&bytes).is_err());
    }

    #[test]
    fn read_config_from_bytes_empty() {
        assert_eq!(read_config_from_bytes(&[]).unwrap(), UprobestatsConfig::new());
    }

    #[test]
    fn resolve_binder_transaction_filters_success() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![make_filter(
            Some("test.interface"),
            vec![(1, Some(false), None), (2, Some(true), None)],
        )];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME).unwrap();
        assert_eq!(result.len(), 1);
        let interface_config = result.get("test.interface").expect("interface not found");
        assert_eq!(interface_config.methods.len(), 2);

        let method1 = interface_config.get_method(&1).expect("method 1 not found");
        assert_eq!(method1.event_service_config.as_ref().unwrap().mode, EventMode::Buffer);

        let method2 = interface_config.get_method(&2).expect("method 2 not found");
        assert_eq!(method2.event_service_config.as_ref().unwrap().mode, EventMode::Flush);
    }

    #[test]
    fn resolve_binder_transaction_filters_atom_config_success() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![make_filter(
            Some("test.interface"),
            vec![(1, None, Some(100)), (2, None, Some(200))],
        )];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME).unwrap();
        assert_eq!(result.len(), 1);
        let interface_config = result.get("test.interface").expect("interface not found");
        assert_eq!(interface_config.methods.len(), 2);

        let method1 = interface_config.get_method(&1).expect("method 1 not found");
        assert_eq!(method1.atom_config.as_ref().unwrap().atom_id, 100);

        let method2 = interface_config.get_method(&2).expect("method 2 not found");
        assert_eq!(method2.atom_config.as_ref().unwrap().atom_id, 200);
    }

    #[test]
    fn resolve_binder_transaction_filters_both_configs_success() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters =
            vec![make_filter(Some("test.interface"), vec![(1, Some(true), Some(100))])];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME).unwrap();
        assert_eq!(result.len(), 1);
        let interface_config = result.get("test.interface").expect("interface not found");
        assert_eq!(interface_config.methods.len(), 1);

        let method1 = interface_config.get_method(&1).expect("method 1 not found");
        assert_eq!(method1.event_service_config.as_ref().unwrap().mode, EventMode::Flush);
        assert_eq!(method1.atom_config.as_ref().unwrap().atom_id, 100);
    }

    #[test]
    fn resolve_binder_transaction_filters_atom_config_invalid_id() {
        let mut probe = ProbeConfig::new();
        let mut filter = BinderTransactionFilter::new();
        filter.interface_name = Some("test.interface".to_string());
        // Manually construct the method config with invalid atom_id because make_filter uses u32
        let mut atom_config = ProtoAtomConfig::new();
        atom_config.atom_id = Some(0);
        let method_config = ProtoMethodConfig {
            method_id: Some(1),
            atom_config: Some(atom_config).into(),
            ..ProtoMethodConfig::default()
        };
        filter.method_configs = vec![method_config];
        probe.binder_transaction_filters = vec![filter];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "atom_config.atom_id must be positive integer");
    }

    #[test]
    fn resolve_binder_transaction_filters_negative_method_id() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters =
            vec![make_filter(Some("test.interface"), vec![(-1, Some(false), None)])];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(
            result,
            "binder_transaction_filter.method_config.method_id is required and must be a positive integer",
        );
    }

    #[test]
    fn resolve_binder_transaction_filters_missing_event_service_config() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters =
            vec![make_filter(Some("test.interface"), vec![(1, None, None)])];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(
            result,
            "either method_config.event_service_config, method_config.atom_config, or both, must be present",
        );
    }

    #[test]
    fn resolve_binder_transaction_filters_empty_filters_for_binder_bpf() {
        let probe = ProbeConfig::new();
        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "requires at least one binder_transaction_filter");
    }

    #[test]
    fn resolve_binder_transaction_filters_with_filters_for_non_binder_bpf() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![default_filter()];
        let result = resolve_binder_transaction_filters(&probe, "other.bpf.o");
        assert_err_contains(result, "binder_transaction_filters is only supported for");
    }

    #[test]
    fn resolve_binder_transaction_filters_missing_interface_name() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![make_filter(None, vec![(1, Some(false), None)])];
        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "binder_transaction_filter.interface_name is required");
    }

    #[test]
    fn resolve_binder_transaction_filters_empty_interface_name() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters =
            vec![make_filter(Some(""), vec![(1, Some(false), None)])];
        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "binder_transaction_filter.interface_name must be non-empty");
    }

    #[test]
    fn resolve_binder_transaction_filters_duplicate_interface_names() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![default_filter(), default_filter()];
        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "Duplicate interface_name");
    }

    #[test]
    fn resolve_binder_transaction_filters_duplicate_method_ids() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![make_filter(
            Some("test.interface"),
            vec![(1, Some(false), None), (1, Some(false), None)],
        )];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "Duplicate method_id");
    }

    #[test]
    fn resolve_binder_transaction_filters_empty_method_ids() {
        let mut probe = ProbeConfig::new();
        probe.binder_transaction_filters = vec![make_filter(Some("test.interface"), vec![])];

        let result = resolve_binder_transaction_filters(&probe, BINDER_BPF_PROGRAM_NAME);
        assert_err_contains(result, "binder_transaction_filter.method_configs must be non-empty");
    }

    fn make_instrumentation_config_with_statsd() -> InstrumentationConfig {
        let mut inst_config = InstrumentationConfig::new();
        let mut delivery_config = DeliveryConfig::new();
        let mut statsd_config = StatsdConfig::new();
        statsd_config.set_atom_id(12345);
        delivery_config.statsd_config = Some(statsd_config).into();
        inst_config.delivery_config = Some(delivery_config).into();
        inst_config
    }

    #[test]
    fn resolves_instrumentation_config() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters =
            vec!["int".to_string(), "long".to_string()];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        arg1.set_atom_field_index(1);
        let mut arg2 = ArgumentConfig::new();
        arg2.set_parameter_index(2);
        arg2.set_atom_field_index(2);
        inst_config.argument_configs = vec![arg1, arg2];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();

        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );

        let resolved_task = result.unwrap();
        let probe = &resolved_task.resolved_probes[0];
        assert_eq!(probe.resolved_arguments.len(), 2);
        let args = &probe.resolved_arguments;
        assert_eq!(args[0].bpf_instruction.value_type, ValueType::VALUE_TYPE_INT32);
        assert_eq!(args[0].bpf_instruction.slot_index, 0);
        assert_eq!(args[1].bpf_instruction.value_type, ValueType::VALUE_TYPE_INT64);
        assert_eq!(args[1].bpf_instruction.slot_index, 1);
        let arch = get_current_arch().unwrap();
        let expected_location_0 = match arch {
            Arch::Arm64 => ArgumentLocation::Register(2),
            Arch::X86_64 => ArgumentLocation::Register(2),
        };
        assert_eq!(args[0].bpf_instruction.location, expected_location_0);
    }

    #[test]

    fn rejects_nested_field_configs() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["int".to_string()];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        arg1.set_atom_field_index(1);
        let mut java_config = JavaObjectConfig::new();
        java_config.java_object_field_path = vec!["field".to_string()];
        arg1.java_object_config = Some(java_config).into();

        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert_err_contains(result, "Nested field extraction is not supported");
    }

    #[test]
    fn rejects_unsupported_signature_types() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["com.example.Foo".to_string()];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        arg1.set_atom_field_index(1);

        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert_err_contains(result, "Unsupported parameter type");
    }

    #[test]
    fn resolves_string_configs() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["java.lang.String".to_string()];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        arg1.set_atom_field_index(1);

        let mut java_config = JavaObjectConfig::new();
        java_config.set_value_type(ValueType::VALUE_TYPE_STRING);
        arg1.java_object_config = Some(java_config).into();

        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        let resolved_task = result.unwrap();
        let probe = &resolved_task.resolved_probes[0];
        assert!(!probe.resolved_arguments.is_empty());
        let inst = &probe.resolved_arguments[0].bpf_instruction;
        assert_eq!(inst.value_type, ValueType::VALUE_TYPE_STRING);
        assert_eq!(inst.slot_index, 0);
    }

    #[test]
    fn rejects_missing_delivery_target() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["int".to_string()];

        let mut inst_config = InstrumentationConfig::new();
        let delivery_config = DeliveryConfig::new();
        inst_config.delivery_config = Some(delivery_config).into();

        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert_err_contains(
            result,
            "InstrumentationConfig must configure at least one delivery target",
        );
    }

    #[test]
    fn rejects_too_many_arguments() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["int".to_string(); 7];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut configs = Vec::new();
        for i in 0..7 {
            let mut arg = ArgumentConfig::new();
            arg.set_parameter_index(i as i32 + 1);
            arg.set_atom_field_index(i + 1);
            configs.push(arg);
        }
        inst_config.argument_configs = configs;
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert_err_contains(
            result,
            &format!(
                "Too many total arguments configured across bytes and primitives (max {})",
                MAX_PRIMITIVE_SLOTS
            ),
        );
    }

    #[test]
    fn rejects_too_many_total_arguments_combined() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        let mut params = vec!["java.lang.String".to_string(); MAX_BYTES_SLOTS as usize];
        params
            .extend(vec!["int".to_string(); (MAX_PRIMITIVE_SLOTS - MAX_BYTES_SLOTS + 3) as usize]);
        task.probe_configs[0].fully_qualified_parameters = params;

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut configs = Vec::new();
        for i in 0..(MAX_PRIMITIVE_SLOTS + 1) {
            let mut arg = ArgumentConfig::new();
            arg.set_parameter_index(i as i32 + 1);
            arg.set_atom_field_index(i as i32 + 1);
            configs.push(arg);
        }
        inst_config.argument_configs = configs;
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert_err_contains(
            result,
            &format!(
                "Too many total arguments configured across bytes and primitives (max {})",
                MAX_PRIMITIVE_SLOTS
            ),
        );
    }

    #[test]
    fn resolves_stack_arguments() {
        uprobestats_flags_rust::set_generic_instrumentation(true);

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["int".to_string(); 10];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(9);
        arg1.set_atom_field_index(1);
        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );

        let resolved_task = result.unwrap();
        let probe = &resolved_task.resolved_probes[0];
        let arg = &probe.resolved_arguments[0];

        let arch = get_current_arch().unwrap();
        let expected_location = match arch {
            Arch::Arm64 => ArgumentLocation::StackOffset(44),
            Arch::X86_64 => ArgumentLocation::StackOffset(44),
        };
        assert_eq!(arg.bpf_instruction.location, expected_location);
    }

    #[test]
    fn resolves_stack_arguments_with_mixed_long_and_int_signature() {
        let arch = Arch::Arm64;
        let params = vec![
            "int".to_string(),
            "long".to_string(), // 8 bytes
            "int".to_string(),
            "long".to_string(), // 8 bytes
            "int".to_string(),
            "int".to_string(),
            "int".to_string(), // 7th parameter (index 6)
        ];
        let location = resolve_art_argument_location(arch, &params, false, 7).unwrap();
        assert_eq!(location, ArgumentLocation::StackOffset(44));
    }

    #[test]
    fn resolves_static_method_registers_and_stack_offsets() {
        let arch = Arch::Arm64;
        let params = vec![
            "int".to_string(),  // index 1 -> Register X1
            "long".to_string(), // index 2 -> Register X2
            "int".to_string(),  // index 3 -> Register X3
            "int".to_string(),  // index 4 -> Register X4
            "int".to_string(),  // index 5 -> Register X5
            "int".to_string(),  // index 6 -> Register X6
            "int".to_string(),  // index 7 -> Register X7
            "int".to_string(),  // index 8 -> 1st stack arg (StackOffset 36)
        ];
        assert_eq!(
            resolve_art_argument_location(arch, &params, true, 1).unwrap(),
            ArgumentLocation::Register(1)
        );
        assert_eq!(
            resolve_art_argument_location(arch, &params, true, 2).unwrap(),
            ArgumentLocation::Register(2)
        );
        assert_eq!(
            resolve_art_argument_location(arch, &params, true, 8).unwrap(),
            ArgumentLocation::StackOffset(40)
        );
    }

    #[test]
    fn resolves_stack_arguments_on_x86_64() {
        let arch = Arch::X86_64;
        let params = vec![
            "int".to_string(),  // index 0 -> reg 2 (RDX)
            "long".to_string(), // index 1 -> reg 3 (RCX)
            "int".to_string(),  // index 2 -> reg 4 (R8)
            "long".to_string(), // index 3 -> reg 5 (R9)
            "int".to_string(),  // index 4 -> 1st stack arg (StackOffset 28)
            "int".to_string(),  // index 5 -> 2nd stack arg (StackOffset 32)
            "long".to_string(), // index 6 -> 3rd stack arg (StackOffset 36)
            "int".to_string(),  // index 7 -> 4th stack arg (StackOffset 44)
            "int".to_string(),  // index 8 -> 5th stack arg (StackOffset 48)
        ];
        assert_eq!(
            resolve_art_argument_location(arch, &params, false, 5).unwrap(),
            ArgumentLocation::StackOffset(36)
        );
        assert_eq!(
            resolve_art_argument_location(arch, &params, false, 8).unwrap(),
            ArgumentLocation::StackOffset(52)
        );
        assert_eq!(
            resolve_art_argument_location(arch, &params, false, 9).unwrap(),
            ArgumentLocation::StackOffset(56)
        );
    }

    #[test]
    fn resolves_array_arguments() {
        if !uprobestats_flags_rust::generic_instrumentation() {
            return;
        }

        let mut task = make_task(10);
        task.probe_configs.push(make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        ));
        task.probe_configs[0].fully_qualified_parameters = vec!["[B".to_string()];

        let mut inst_config = make_instrumentation_config_with_statsd();
        let mut arg1 = ArgumentConfig::new();
        arg1.set_parameter_index(1);
        arg1.set_atom_field_index(1);
        inst_config.argument_configs = vec![arg1];
        task.probe_configs[0].instrumentation_config = Some(inst_config).into();
        task.bpf_maps = vec!["map_GenericInstrumentationV2_call_detail_buf".to_string()];

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap();
        assert_eq!(result.resolved_probes[0].resolved_arguments.len(), 1);
        let arg = &result.resolved_probes[0].resolved_arguments[0];
        assert_eq!(arg.bpf_instruction.value_type, ValueType::VALUE_TYPE_ARRAY);
    }

    #[test]
    fn test_error_variant_proto_unmarshal() {
        let err = resolve_config(
            &[0xff, 0xff],
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::ProtoUnmarshal { .. }),
            "Expected ProtoUnmarshal, got {:?}",
            err
        );
        assert_eq!(err.task_id(), None);
    }

    #[test]
    fn test_error_variant_validation_failed() {
        let err = resolve_task_simple(&Task::new()).unwrap_err();
        assert!(
            matches!(err, ConfigError::ValidationFailed { task_id: 0, .. }),
            "Expected ValidationFailed, got {:?}",
            err
        );
        assert_eq!(err.task_id(), Some(0));
    }

    #[test]
    fn test_error_variant_guardrail_disallowed() {
        let mut config = UprobestatsConfig::new();
        let mut task = make_task(10);
        task.probe_configs = vec![make_probe(
            "prog_GenericInstrumentation_uprobe_call_detail",
            "com.android.server.am.DisallowedClass",
            "doWork",
        )];
        config.tasks = vec![task];
        let err = resolve_config(
            &config.write_to_bytes().unwrap(),
            true,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::GuardrailDisallowed { task_id: 0, .. }),
            "Expected GuardrailDisallowed, got {:?}",
            err
        );
        assert_eq!(err.task_id(), Some(0));
    }

    #[test]
    fn test_error_variant_flag_disabled() {
        let was_enabled = uprobestats_flags_rust::generic_instrumentation();
        uprobestats_flags_rust::set_generic_instrumentation(false);
        let mut task = make_task(10);
        task.probe_configs.push(default_probe());
        task.probe_configs[0].instrumentation_config =
            Some(make_instrumentation_config_with_statsd()).into();
        let err = resolve_single_task(
            &task,
            5,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();
        uprobestats_flags_rust::set_generic_instrumentation(was_enabled);
        assert!(
            matches!(err, ConfigError::FlagDisabled { task_id: 5, .. }),
            "Expected FlagDisabled, got {:?}",
            err
        );
        assert_eq!(err.task_id(), Some(5));
    }

    #[test]
    fn test_error_variant_process_resolution() {
        struct FailingProcessResolver;
        impl ProcessResolver for FailingProcessResolver {
            fn resolve_process(
                &self,
                _process_name: Option<&str>,
                _target_process_selection: TargetProcessSelection,
                _timeout: Duration,
            ) -> Result<ResolvedProcess> {
                Err(anyhow!("simulated process resolution failure"))
            }
        }
        let err = resolve_single_task(
            &make_task(10),
            10,
            &FailingProcessResolver,
            &MockOffsetResolver::success(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::ProcessResolution { task_id: 10, .. }),
            "Expected ProcessResolution, got {:?}",
            err
        );
        assert_eq!(err.task_id(), Some(10));
    }

    #[test]
    fn test_error_variant_offset_resolution() {
        let err =
            resolve_probes_simple(vec![default_probe()], &MockOffsetResolver::none()).unwrap_err();
        assert!(
            matches!(err, ConfigError::OffsetResolution { task_id: 0, bpf_program: Some(_), .. }),
            "Expected OffsetResolution, got {:?}",
            err
        );
        assert_eq!(err.task_id(), Some(0));
    }

    #[test]
    fn test_aidl_method_mapping_success() {
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_binder_exec_transact_internal",
            "com.example.Test",
            "testMethod",
        );
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.example.IFoo".to_string());
        mapping.set_transaction_code(42);
        probe.aidl_method_mapping = Some(mapping).into();
        task.probe_configs.push(probe);

        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_aidl_method_mapping_on_non_v2_program_fails() {
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_Binder_uprobe_exec_transact_internal",
            "com.example.Test",
            "testMethod",
        );
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.example.IFoo".to_string());
        mapping.set_transaction_code(42);
        probe.aidl_method_mapping = Some(mapping).into();
        task.probe_configs.push(probe);

        let err = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();

        assert!(
            format!("{:?}", err).contains(
                "aidl_method_mapping is only supported for GenericInstrumentationV2 programs"
            ),
            "Unexpected error: {:?}",
            err
        );
    }

    #[test]
    fn test_aidl_method_mapping_empty_interface_descriptor_fails() {
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_binder_exec_transact_internal",
            "com.example.Test",
            "testMethod",
        );
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("".to_string());
        mapping.set_transaction_code(12);
        probe.aidl_method_mapping = Some(mapping).into();
        task.probe_configs.push(probe);

        let err = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();

        assert!(format!("{:?}", err).contains("must be non-empty"), "Unexpected error: {:?}", err);
    }

    #[test]
    fn test_aidl_method_mapping_zero_transaction_code_fails() {
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_binder_exec_transact_internal",
            "com.example.Test",
            "testMethod",
        );
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor(
            "android.accessibilityservice.IAccessibilityServiceConnection".to_string(),
        );
        mapping.set_transaction_code(0);
        probe.aidl_method_mapping = Some(mapping).into();
        task.probe_configs.push(probe);

        let err = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap_err();

        assert!(
            format!("{:?}", err).contains("positive non-zero integer"),
            "Unexpected error: {:?}",
            err
        );
    }

    #[test]
    fn test_calling_uid_atom_field_index_success() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        );
        probe.fully_qualified_parameters = vec!["int".to_string()];
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.app.IActivityManager".to_string());
        mapping.set_transaction_code(110);
        probe.aidl_method_mapping = Some(mapping).into();

        let mut inst_config = InstrumentationConfig::new();
        let mut arg_config = ArgumentConfig::new();
        arg_config.parameter_index = Some(1);
        arg_config.atom_field_index = Some(2);
        inst_config.argument_configs.push(arg_config);

        let mut delivery = DeliveryConfig::new();
        let mut statsd = StatsdConfig::new();
        statsd.atom_id = Some(915);
        statsd.calling_uid_atom_field_index = Some(1);
        delivery.statsd_config = Some(statsd).into();
        inst_config.delivery_config = Some(delivery).into();
        probe.instrumentation_config = Some(inst_config).into();

        task.probe_configs.push(probe);
        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_calling_uid_atom_field_index_missing_aidl_mapping_fails() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        );
        probe.fully_qualified_parameters = vec!["int".to_string()];

        let mut inst_config = InstrumentationConfig::new();
        let mut delivery = DeliveryConfig::new();
        let mut statsd = StatsdConfig::new();
        statsd.atom_id = Some(915);
        statsd.calling_uid_atom_field_index = Some(1);
        delivery.statsd_config = Some(statsd).into();
        inst_config.delivery_config = Some(delivery).into();
        probe.instrumentation_config = Some(inst_config).into();

        task.probe_configs.push(probe);
        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert!(result.is_err());
        assert_err_contains(result, "calling_uid_atom_field_index requires aidl_method_mapping");
    }

    #[test]
    fn test_calling_uid_atom_field_index_collision_fails() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        );
        probe.fully_qualified_parameters = vec!["int".to_string()];
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.app.IActivityManager".to_string());
        mapping.set_transaction_code(110);
        probe.aidl_method_mapping = Some(mapping).into();

        let mut inst_config = InstrumentationConfig::new();
        let mut arg_config = ArgumentConfig::new();
        arg_config.parameter_index = Some(1);
        arg_config.atom_field_index = Some(1);
        inst_config.argument_configs.push(arg_config);

        let mut delivery = DeliveryConfig::new();
        let mut statsd = StatsdConfig::new();
        statsd.atom_id = Some(915);
        statsd.calling_uid_atom_field_index = Some(1); // Collision with arg_config
        delivery.statsd_config = Some(statsd).into();
        inst_config.delivery_config = Some(delivery).into();
        probe.instrumentation_config = Some(inst_config).into();

        task.probe_configs.push(probe);
        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert!(result.is_err());
        assert_err_contains(result, "strictly contiguous");
    }

    #[test]
    fn test_calling_uid_atom_field_index_zero_fails() {
        uprobestats_flags_rust::set_generic_instrumentation(true);
        let mut task = make_task(10);
        let mut probe = make_probe(
            "prog_GenericInstrumentationV2_uprobe_call_detail",
            "com.example.Test",
            "testMethod",
        );
        probe.fully_qualified_parameters = vec!["int".to_string()];
        let mut mapping = AidlMethodMapping::new();
        mapping.set_interface_descriptor("android.app.IActivityManager".to_string());
        mapping.set_transaction_code(110);
        probe.aidl_method_mapping = Some(mapping).into();

        let mut inst_config = InstrumentationConfig::new();
        let mut delivery = DeliveryConfig::new();
        let mut statsd = StatsdConfig::new();
        statsd.atom_id = Some(915);
        statsd.calling_uid_atom_field_index = Some(0); // Zero index is invalid
        delivery.statsd_config = Some(statsd).into();
        inst_config.delivery_config = Some(delivery).into();
        probe.instrumentation_config = Some(inst_config).into();

        task.probe_configs.push(probe);
        let result = resolve_single_task(
            &task,
            1,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        );
        assert!(result.is_err());
        assert_err_contains(result, "strictly contiguous");
    }

    #[test]
    fn resolve_config_with_task_id_overrides_statsd_metadata() {
        let mut config = UprobestatsConfig::new();
        let mut task = make_task(10);
        task.task_id = Some(99);
        task.probe_configs.push(default_probe());
        config.tasks.push(task);

        let mut metadata = StatsdUprobeMetadata::new();
        metadata.subscription_id = Some(12345);
        config.statsd_metadata = Some(metadata).into();

        let resolved = resolve_config(
            &config.write_to_bytes().unwrap(),
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap();

        assert_eq!(resolved.id, 99);
    }

    #[test]
    fn resolve_config_without_task_id_uses_statsd_metadata() {
        let mut config = UprobestatsConfig::new();
        let mut task = make_task(10);
        task.probe_configs.push(default_probe());
        config.tasks.push(task);

        let mut metadata = StatsdUprobeMetadata::new();
        metadata.subscription_id = Some(12345);
        config.statsd_metadata = Some(metadata).into();

        let resolved = resolve_config(
            &config.write_to_bytes().unwrap(),
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap();

        assert_eq!(resolved.id, 12345);
    }

    #[test]
    fn resolve_config_without_task_id_and_without_statsd_metadata_defaults_to_zero() {
        let mut config = UprobestatsConfig::new();
        let mut task = make_task(10);
        task.probe_configs.push(default_probe());
        config.tasks.push(task);

        let resolved = resolve_config(
            &config.write_to_bytes().unwrap(),
            false,
            &MockProcessResolver::success(),
            &MockOffsetResolver::success(),
        )
        .unwrap();

        assert_eq!(resolved.id, 0);
    }
}
