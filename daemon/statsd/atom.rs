//! StatsD atom helpers.
use log::error;
use statslog_uprobestats::{
    android_graphics_bitmap_allocated, android_graphics_bitmap_allocation_snapshot,
    android_graphics_bitmap_scaled, bind_service_locked_with_bal_flags_reported,
    bind_service_locked_with_bal_flags_uids_reported, disabled_launcher_activity_uids_reported,
    nfc_transceive_select_aid_reported, set_component_enabled_setting_reported,
    suspicious_wakelock_behavior_reported, uprobe_stats_bpf_attached, uprobe_stats_bpf_map_polled,
    uprobe_stats_internal_error,
    uprobe_stats_internal_error::{BpfProgram as InternalErrorBpfProgram, MapPath},
    uprobe_stats_invocation,
};
use statssocket::{AStatsEvent, AnnotationIds_ASTATSLOG_ANNOTATION_ID_IS_UID};
use uprobestats_core::atom::{
    AtomWriter, CodegenAtom, Field, FieldAnnotation, UnstructuredAtom, Value,
};
use uprobestats_core::bpf_types::{BpfMap, BpfProgram};

/// Map BpfProgram enum to statsd BpfProgram enum for uprobe_stats_bpf_attached.
fn bpf_program_to_attached_enum(p: BpfProgram) -> uprobe_stats_bpf_attached::BpfProgram {
    use uprobe_stats_bpf_attached::BpfProgram::*;
    match p {
        BpfProgram::AccessibilityDispatchGesture => {
            ProgAccessibilityUprobeAccessibilityServiceConnection
        }
        BpfProgram::AccessibilityGrantRuntimePermission => {
            ProgAccessibilityUprobeGrantRuntimePermission
        }
        BpfProgram::BinderExecTransactInternal
        | BpfProgram::GenericInstrumentationV2BinderExecTransactInternal => {
            ProgBinderUprobeExecTransactInternal
        }
        BpfProgram::BitmapAllocationActivityPerformStart => {
            ProgBitmapAllocationUprobeActivityPerformStart
        }
        BpfProgram::BitmapAllocationApplyFreeFunction => {
            ProgBitmapAllocationUprobeApplyFreeFunction
        }
        BpfProgram::BitmapAllocationBitmapCreationForSnapshot => {
            ProgBitmapAllocationUprobeBitmapCreationForSnapshot
        }
        BpfProgram::BitmapAllocationCreateScaledBitmap => {
            ProgBitmapAllocationUprobeCreateScaledBitmap
        }
        BpfProgram::DisruptiveAppBindServiceLocked => ProgDisruptiveAppUprobeBindServiceLocked,
        BpfProgram::DisruptiveAppSetComponentEnabledSetting => {
            ProgDisruptiveAppUprobeSetComponentEnabledSetting
        }
        BpfProgram::GenericInstrumentationCallDetail => ProgGenericInstrumentationUprobeCallDetail,
        BpfProgram::GenericInstrumentationCallTimestamp => {
            ProgGenericInstrumentationUprobeCallTimestamp
        }
        BpfProgram::GenericInstrumentationV2CallDetail => {
            ProgGenericInstrumentationV2UprobeCallDetail
        }
        BpfProgram::KeepAliveAcquireWakeLockInternal => ProgKeepaliveUprobeAcquireWakeLockInternal,
        BpfProgram::KeepAliveReleaseWakeLockInternal => ProgKeepaliveUprobeReleaseWakeLockInternal,
        BpfProgram::AccessibilityPerformGlobalAction => ProgAccessibilityUprobePerformGlobalAction,
        // These two are still used in tests, but not actively used in production (thus, mapping to Unspecified).
        // Keep the compiler happy until we can delete them.
        BpfProgram::ProcessManagementSetUidTempAllowlistState
        | BpfProgram::ProcessManagementUpdateDeviceIdleTempAllowlist => {
            UprobeStatsBpfProgramUnspecified
        }
        BpfProgram::NfcTransceive => ProgNfcTransceive,
        BpfProgram::NfcTransceiveBinderExecTransactInternal => {
            ProgNfcTransceiveBinderExecTransactInternal
        }
    }
}

/// Map BpfMap enum to statsd MapPath enum for uprobe_stats_bpf_map_polled.
fn bpf_map_to_polled_enum(m: BpfMap) -> uprobe_stats_bpf_map_polled::MapPath {
    use uprobe_stats_bpf_map_polled::MapPath::*;
    match m {
        BpfMap::AccessibilityOutputBuf => BpfMapPathAccessibilityOutputBuf,
        BpfMap::BinderOutputBuf => BpfMapPathBinderOutputBuf,
        BpfMap::BitmapAllocationOutput => BpfMapPathBitmapAllocationOutput,
        BpfMap::DisruptiveAppBindServiceLockedOutputBuf => {
            BpfMapPathDisruptiveAppBindServiceLockedOutputBuf
        }
        BpfMap::DisruptiveAppComponentEnabledSettingOutputBuf => {
            BpfMapPathDisruptiveAppComponentEnabledSettingOutputBuf
        }
        BpfMap::GenericInstrumentationCallDetailBuf => {
            BpfMapPathGenericInstrumentationCallDetailBuf
        }
        BpfMap::GenericInstrumentationCallTimestampBuf => {
            BpfMapPathGenericInstrumentationCallTimestampBuf
        }
        BpfMap::GenericInstrumentationV2CallDetailBuf => {
            BpfMapPathGenericInstrumentationV2CallDetailBuf
        }
        BpfMap::KeepAliveOutputBuf => BpfMapPathKeepaliveOutputBuf,
        // These two are used in tests, but not actively used in production (thus, mapping to Unspecified).
        // Keep the compiler happy until we can delete them.
        BpfMap::ProcessManagementSetUidTempAllowlistStateRecords
        | BpfMap::ProcessManagementUpdateDeviceIdleTempAllowlistRecords => {
            UprobeStatsBpfMapPathUnspecified
        }
        BpfMap::NfcTransceiveOutputBuf => BpfMapPathNfcTransceiveOutputBuf,
    }
}

/// Map BpfProgram to statsd BpfProgram enum for uprobe_stats_internal_error.
fn bpf_program_to_internal_error_enum(p: BpfProgram) -> InternalErrorBpfProgram {
    use InternalErrorBpfProgram::*;
    match p {
        BpfProgram::AccessibilityDispatchGesture => {
            ProgAccessibilityUprobeAccessibilityServiceConnection
        }
        BpfProgram::AccessibilityGrantRuntimePermission => {
            ProgAccessibilityUprobeGrantRuntimePermission
        }
        BpfProgram::BinderExecTransactInternal
        | BpfProgram::GenericInstrumentationV2BinderExecTransactInternal => {
            ProgBinderUprobeExecTransactInternal
        }
        BpfProgram::BitmapAllocationActivityPerformStart => {
            ProgBitmapAllocationUprobeActivityPerformStart
        }
        BpfProgram::BitmapAllocationApplyFreeFunction => {
            ProgBitmapAllocationUprobeApplyFreeFunction
        }
        BpfProgram::BitmapAllocationBitmapCreationForSnapshot => {
            ProgBitmapAllocationUprobeBitmapCreationForSnapshot
        }
        BpfProgram::BitmapAllocationCreateScaledBitmap => {
            ProgBitmapAllocationUprobeCreateScaledBitmap
        }
        BpfProgram::DisruptiveAppBindServiceLocked => ProgDisruptiveAppUprobeBindServiceLocked,
        BpfProgram::DisruptiveAppSetComponentEnabledSetting => {
            ProgDisruptiveAppUprobeSetComponentEnabledSetting
        }
        BpfProgram::GenericInstrumentationCallDetail => ProgGenericInstrumentationUprobeCallDetail,
        BpfProgram::GenericInstrumentationCallTimestamp => {
            ProgGenericInstrumentationUprobeCallTimestamp
        }
        BpfProgram::GenericInstrumentationV2CallDetail => {
            ProgGenericInstrumentationV2UprobeCallDetail
        }
        BpfProgram::KeepAliveAcquireWakeLockInternal => ProgKeepaliveUprobeAcquireWakeLockInternal,
        BpfProgram::KeepAliveReleaseWakeLockInternal => ProgKeepaliveUprobeReleaseWakeLockInternal,
        BpfProgram::AccessibilityPerformGlobalAction => ProgAccessibilityUprobePerformGlobalAction,
        // These two are still used in tests, but not actively used in production (thus, mapping to Unspecified).
        // Keep the compiler happy until we can delete them.
        BpfProgram::ProcessManagementSetUidTempAllowlistState
        | BpfProgram::ProcessManagementUpdateDeviceIdleTempAllowlist => {
            UprobeStatsBpfProgramUnspecified
        }
        BpfProgram::NfcTransceive => ProgNfcTransceive,
        BpfProgram::NfcTransceiveBinderExecTransactInternal => {
            ProgNfcTransceiveBinderExecTransactInternal
        }
    }
}

/// Map BpfMap to statsd MapPath enum for uprobe_stats_internal_error.
fn bpf_map_to_internal_error_enum(m: BpfMap) -> MapPath {
    use MapPath::*;
    match m {
        BpfMap::AccessibilityOutputBuf => BpfMapPathAccessibilityOutputBuf,
        BpfMap::BinderOutputBuf => BpfMapPathBinderOutputBuf,
        BpfMap::BitmapAllocationOutput => BpfMapPathBitmapAllocationOutput,
        BpfMap::DisruptiveAppBindServiceLockedOutputBuf => {
            BpfMapPathDisruptiveAppBindServiceLockedOutputBuf
        }
        BpfMap::DisruptiveAppComponentEnabledSettingOutputBuf => {
            BpfMapPathDisruptiveAppComponentEnabledSettingOutputBuf
        }
        BpfMap::GenericInstrumentationCallDetailBuf => {
            BpfMapPathGenericInstrumentationCallDetailBuf
        }
        BpfMap::GenericInstrumentationCallTimestampBuf => {
            BpfMapPathGenericInstrumentationCallTimestampBuf
        }
        BpfMap::GenericInstrumentationV2CallDetailBuf => {
            BpfMapPathGenericInstrumentationV2CallDetailBuf
        }
        BpfMap::KeepAliveOutputBuf => BpfMapPathKeepaliveOutputBuf,
        // These two are still used in tests, but not actively used in production (thus, mapping to Unspecified).
        // Keep the compiler happy until we can delete them.
        BpfMap::ProcessManagementSetUidTempAllowlistStateRecords
        | BpfMap::ProcessManagementUpdateDeviceIdleTempAllowlistRecords => {
            UprobeStatsBpfMapPathUnspecified
        }
        BpfMap::NfcTransceiveOutputBuf => BpfMapPathNfcTransceiveOutputBuf,
    }
}

#[derive(Default, Clone, Copy)]
/// Production implementation of `AtomWriter` that writes to statsd.
pub struct CodegenAtomWriter {}
impl AtomWriter<CodegenAtom> for CodegenAtomWriter {
    fn write(&mut self, atom: CodegenAtom) {
        if let Err(e) = match atom {
            CodegenAtom::NfcTransceiveSelectAidReported { uid, aid } => {
                nfc_transceive_select_aid_reported::stats_write(uid, &aid)
            }
            CodegenAtom::SetComponentEnabledSettingReported {
                package_name,
                class_name,
                new_state,
                calling_package_name,
                is_launcher_activity,
            } => set_component_enabled_setting_reported::stats_write(
                &package_name,
                &class_name,
                new_state,
                &calling_package_name,
                is_launcher_activity,
            ),
            CodegenAtom::DisabledLauncherActivityUidsReported {
                calling_uid,
                disabled_activity_uid,
            } => disabled_launcher_activity_uids_reported::stats_write(
                calling_uid,
                disabled_activity_uid,
            ),
            CodegenAtom::BindServiceLockedWithBalFlagsReported {
                intent_package,
                flags,
                calling_package,
                intent_action,
                intent_component_name_package,
                intent_component_name_class,
            } => bind_service_locked_with_bal_flags_reported::stats_write(
                &intent_package,
                flags,
                &calling_package,
                &intent_action,
                &intent_component_name_package,
                &intent_component_name_class,
            ),
            CodegenAtom::BindServiceLockedWithBalFlagsUidsReported { binder_uid, bindee_uid } => {
                bind_service_locked_with_bal_flags_uids_reported::stats_write(
                    binder_uid, bindee_uid,
                )
            }
            CodegenAtom::AndroidGraphicsBitmapAllocated { uid, width, height } => {
                android_graphics_bitmap_allocated::stats_write(uid, width, height)
            }
            CodegenAtom::AndroidGraphicsBitmapScaled {
                uid,
                width,
                height,
                scaled_width,
                scaled_height,
                pixel_storage_type,
                activity_name,
            } => android_graphics_bitmap_scaled::stats_write(
                uid,
                width,
                height,
                scaled_width,
                scaled_height,
                convert_to_bitmap_scaled_pixel_storage_type_enum(pixel_storage_type),
                &activity_name,
            ),
            CodegenAtom::AndroidGraphicsBitmapAllocationSnapshot {
                uid,
                width,
                height,
                pixel_storage_type,
                snapshot_id,
                snapshot_type,
                activity_name,
            } => android_graphics_bitmap_allocation_snapshot::stats_write(
                uid,
                width,
                height,
                convert_to_pixel_storage_type_enum(pixel_storage_type),
                snapshot_id,
                convert_to_snapshot_type_enum(snapshot_type),
                &activity_name,
            ),
            CodegenAtom::SuspiciousWakelockBehaviorReported { behavior_type, uid, flags, tag } => {
                suspicious_wakelock_behavior_reported::stats_write(
                    convert_to_behavior_type_enum(behavior_type),
                    uid,
                    convert_to_wake_lock_level_enum(flags),
                    &tag,
                )
            }
            CodegenAtom::UprobeStatsInvocation { invocation_type } => {
                uprobe_stats_invocation::stats_write(convert_to_invocation_type_enum(
                    invocation_type,
                ))
            }
            CodegenAtom::UprobeStatsInternalError {
                error_type,
                task_id,
                bpf_program,
                bpf_map,
                failure_point,
            } => {
                let bpf_program_enum = match bpf_program {
                    Some(p) => bpf_program_to_internal_error_enum(p),
                    None => InternalErrorBpfProgram::UprobeStatsBpfProgramUnspecified,
                };
                let map_path_enum = match bpf_map {
                    Some(m) => bpf_map_to_internal_error_enum(m),
                    None => MapPath::UprobeStatsBpfMapPathUnspecified,
                };

                uprobe_stats_internal_error::stats_write(
                    convert_to_internal_error_type_enum(error_type),
                    task_id,
                    bpf_program_enum,
                    map_path_enum,
                    failure_point,
                )
            }
            CodegenAtom::UprobeStatsBpfMapPolled {
                bpf_map,
                duration_millis,
                total_events,
                task_id,
            } => uprobe_stats_bpf_map_polled::stats_write(
                bpf_map_to_polled_enum(bpf_map),
                duration_millis,
                total_events,
                task_id,
            ),
            CodegenAtom::UprobeStatsBpfAttached {
                bpf_program,
                fully_qualified_class_name,
                method_name,
                process_name,
                task_id,
            } => uprobe_stats_bpf_attached::stats_write(
                bpf_program_to_attached_enum(bpf_program),
                &fully_qualified_class_name,
                &method_name,
                &process_name,
                task_id,
            ),
        } {
            error!("Failed to write atom to statsd: {e}");
        }
    }
}

fn convert_to_internal_error_type_enum(
    error_type: uprobestats_core::atom::UprobeStatsInternalErrorType,
) -> statslog_uprobestats::uprobe_stats_internal_error::ErrorType {
    use statslog_uprobestats::uprobe_stats_internal_error::ErrorType as StatsdErrorType;
    use uprobestats_core::atom::UprobeStatsInternalErrorType::*;
    match error_type {
        BinderFilterCleanupFailed => StatsdErrorType::ErrorTypeBinderFilterCleanupFailed,
        BinderFilterSetupFailed => StatsdErrorType::ErrorTypeBinderFilterSetupFailed,
        BpfProgramAttachFailed => StatsdErrorType::ErrorTypeBpfProgramAttachFailed,
        BpfProgramError => StatsdErrorType::ErrorTypeBpfProgramError,
        BpfRingBufferCreateFailed => StatsdErrorType::ErrorTypeBpfRingBufferCreateFailed,
        BpfRingBufferDataInvalid => StatsdErrorType::ErrorTypeBpfRingBufferDataInvalid,
        BpfRingBufferPollFailed => StatsdErrorType::ErrorTypeBpfRingBufferPollFailed,
        ConfigParseFailed => StatsdErrorType::ErrorTypeConfigParseFailed,
        ConfigProtoUnmarshalFailed => StatsdErrorType::ErrorTypeConfigProtoUnmarshalFailed,
        ConfigValidationFailed => StatsdErrorType::ErrorTypeConfigValidationFailed,
        ConfigGuardrailDisallowed => StatsdErrorType::ErrorTypeConfigGuardrailDisallowed,
        ConfigOffsetResolutionFailed => StatsdErrorType::ErrorTypeConfigOffsetResolutionFailed,
        ConfigFlagDisabled => StatsdErrorType::ErrorTypeConfigFlagDisabled,
        ConfigProcessResolutionFailed => StatsdErrorType::ErrorTypeConfigProcessResolutionFailed,
        TaskConflict => StatsdErrorType::ErrorTypeTaskConflict,
        TaskExecutionFailed => StatsdErrorType::ErrorTypeTaskExecutionFailed,
    }
}

fn convert_to_invocation_type_enum(
    invocation_type: uprobestats_core::atom::UprobeStatsInvocationType,
) -> statslog_uprobestats::uprobe_stats_invocation::InvocationType {
    use statslog_uprobestats::uprobe_stats_invocation::InvocationType as StatsdInvocationType;
    use uprobestats_core::atom::UprobeStatsInvocationType::*;
    match invocation_type {
        ServiceStarted => StatsdInvocationType::InvocationTypeServiceStarted,
        StartTasksReceived => StatsdInvocationType::InvocationTypeStartTasksReceived,
    }
}

fn convert_to_wake_lock_level_enum(flags: i32) -> suspicious_wakelock_behavior_reported::Flags {
    // We only preserve the lowest 16 bits for the level since the upper 16 bits are flags.
    match flags & 0xFFFF {
        1 => suspicious_wakelock_behavior_reported::Flags::PartialWakeLock,
        6 => suspicious_wakelock_behavior_reported::Flags::ScreenDimWakeLock,
        10 => suspicious_wakelock_behavior_reported::Flags::ScreenBrightWakeLock,
        26 => suspicious_wakelock_behavior_reported::Flags::FullWakeLock,
        32 => suspicious_wakelock_behavior_reported::Flags::ProximityScreenOffWakeLock,
        64 => suspicious_wakelock_behavior_reported::Flags::DozeWakeLock,
        128 => suspicious_wakelock_behavior_reported::Flags::DrawWakeLock,
        256 => suspicious_wakelock_behavior_reported::Flags::ScreenTimeoutOverrideWakeLock,
        512 => suspicious_wakelock_behavior_reported::Flags::PartialSleepWakeLock,
        _ => suspicious_wakelock_behavior_reported::Flags::PartialWakeLock, // Default fallback
    }
}

fn convert_to_behavior_type_enum(
    behavior_type: i32,
) -> suspicious_wakelock_behavior_reported::BehaviorType {
    match behavior_type {
        1 => suspicious_wakelock_behavior_reported::BehaviorType::BehaviorTypeHighFrequencyAcquisition,
        2 => suspicious_wakelock_behavior_reported::BehaviorType::BehaviorTypeMultipleSimultaneousLocks,
        3 => suspicious_wakelock_behavior_reported::BehaviorType::BehaviorTypeLongHeldLock,
        4 => suspicious_wakelock_behavior_reported::BehaviorType::BehaviorTypeCyclingWakelocks,
        _ => suspicious_wakelock_behavior_reported::BehaviorType::BehaviorTypeUnspecified,
    }
}

fn convert_to_pixel_storage_type_enum(
    pixel_storage_type: i32,
) -> android_graphics_bitmap_allocation_snapshot::PixelStorageType {
    match pixel_storage_type {
        0 => android_graphics_bitmap_allocation_snapshot::PixelStorageType::PixelStorageTypeWrappedPixelRef,
        1 => android_graphics_bitmap_allocation_snapshot::PixelStorageType::PixelStorageTypeHeap,
        2 => android_graphics_bitmap_allocation_snapshot::PixelStorageType::PixelStorageTypeAshmem,
        3 => android_graphics_bitmap_allocation_snapshot::PixelStorageType::PixelStorageTypeHardware,
        _ => android_graphics_bitmap_allocation_snapshot::PixelStorageType::PixelStorageTypeUnspecified,
    }
}

fn convert_to_bitmap_scaled_pixel_storage_type_enum(
    pixel_storage_type: i32,
) -> android_graphics_bitmap_scaled::PixelStorageType {
    match pixel_storage_type {
        0 => android_graphics_bitmap_scaled::PixelStorageType::PixelStorageTypeWrappedPixelRef,
        1 => android_graphics_bitmap_scaled::PixelStorageType::PixelStorageTypeHeap,
        2 => android_graphics_bitmap_scaled::PixelStorageType::PixelStorageTypeAshmem,
        3 => android_graphics_bitmap_scaled::PixelStorageType::PixelStorageTypeHardware,
        _ => android_graphics_bitmap_scaled::PixelStorageType::PixelStorageTypeUnspecified,
    }
}

fn convert_to_snapshot_type_enum(
    snapshot_type: i32,
) -> android_graphics_bitmap_allocation_snapshot::SnapshotType {
    match snapshot_type {
        1 => {
            android_graphics_bitmap_allocation_snapshot::SnapshotType::SnapshotTypeMaxAllocationSize
        }
        2 => android_graphics_bitmap_allocation_snapshot::SnapshotType::SnapshotTypeRandomSample,
        _ => android_graphics_bitmap_allocation_snapshot::SnapshotType::SnapshotTypeUnspecified,
    }
}

/// Implementation of `AtomWriter` for `AStatsEvent`.
#[derive(Default, Clone, Copy)]
pub struct AStatsEventWriter {}
impl AtomWriter<UnstructuredAtom> for AStatsEventWriter {
    fn write(&mut self, atom: UnstructuredAtom) {
        let atom_id = atom.atom_id;
        let mut event = AStatsEvent::new(atom_id);
        for Field { value, annotations } in atom.fields {
            match value {
                Value::Bool(value) => {
                    event.write_bool(value);
                }
                Value::Int32(value) => {
                    event.write_int32(value);
                }
                Value::Int64(value) => {
                    event.write_int64(value);
                }
                Value::String(value) => {
                    if let Err(e) = event.write_string(&value) {
                        // AStatsEvent::write_string can fail. If it fails,
                        // the whole event is questionable, so we log
                        // the error and skip sending this atom.
                        log::error!(
                            "Failed to write string {value} to AStatsEvent for atom {atom_id}: {e}"
                        );
                        return;
                    }
                }
                Value::Int32Vec(value) => {
                    event.write_int32_slice(&value);
                }
                Value::Int64Vec(value) => {
                    event.write_int64_slice(&value);
                }
                Value::Bytes(value) => {
                    event.write_byte_array(&value);
                }
            }
            for annotation in annotations {
                match annotation {
                    FieldAnnotation::IsUid(value) => {
                        event.add_bool_annotation(
                            AnnotationIds_ASTATSLOG_ANNOTATION_ID_IS_UID,
                            value,
                        );
                    }
                }
            }
        }
        if let Err(e) = event.write() {
            log::error!("Failed to write AStatsEvent for atom {atom_id}: {e}");
        }
    }
}
