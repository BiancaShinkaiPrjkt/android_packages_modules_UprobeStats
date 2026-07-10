//! Core types for BPF programs and maps.
use anyhow::{Result, bail};

macro_rules! bpf_sysfs_file {
    ($(#[$attr:meta])* $filename:ident) => {
        paste::paste! {
            $(#[$attr])*
            const [<$filename:snake:upper _FILENAME>]: &str = stringify!($filename);
            $(#[$attr])*
            const [<$filename:snake:upper _PATH>]: &str = concat!("/sys/fs/bpf/uprobestats/", stringify!($filename));
        }
    };
    ($(#[$attr:meta])* $filename:ident, internal) => {
        paste::paste! {
            $(#[$attr])*
            const [<INTERNAL_ $filename:snake:upper _PATH>]: &str = concat!("/sys/fs/bpf/uprobestats/", stringify!($filename));
        }
    };
}

bpf_sysfs_file!(prog_Accessibility_uprobe_grant_runtime_permission);
bpf_sysfs_file!(prog_Accessibility_uprobe_dispatch_gesture);
bpf_sysfs_file!(prog_Accessibility_uprobe_perform_global_action);
#[cfg(feature = "art-test")]
bpf_sysfs_file!(prog_ArtTest_uprobe_update_device_idle_temp_allowlist);
#[cfg(feature = "art-test")]
bpf_sysfs_file!(prog_ArtTest_uprobe_start_activity_as_user);
bpf_sysfs_file!(prog_Binder_uprobe_exec_transact_internal);
bpf_sysfs_file!(prog_BitmapAllocation_uprobe_bitmap_creation_for_snapshot);
bpf_sysfs_file!(prog_BitmapAllocation_uprobe_apply_free_function);
bpf_sysfs_file!(prog_BitmapAllocation_uprobe_activity_perform_start);
bpf_sysfs_file!(prog_BitmapAllocation_uprobe_create_scaled_bitmap);
bpf_sysfs_file!(prog_DisruptiveApp_uprobe_bind_service_locked);
bpf_sysfs_file!(prog_DisruptiveApp_uprobe_set_component_enabled_setting);
bpf_sysfs_file!(prog_GenericInstrumentation_uprobe_call_detail);
bpf_sysfs_file!(prog_GenericInstrumentation_uprobe_call_timestamp);
bpf_sysfs_file!(prog_GenericInstrumentationV2_uprobe_call_detail);
bpf_sysfs_file!(prog_KeepAlive_uprobe_acquire_wake_lock_internal);
bpf_sysfs_file!(prog_KeepAlive_uprobe_release_wake_lock_internal);
bpf_sysfs_file!(prog_NfcTransceive_uprobe_binder_exec_transact_internal);
bpf_sysfs_file!(prog_NfcTransceive_uprobe_nfc_transceive);
bpf_sysfs_file!(prog_ProcessManagement_uprobe_set_uid_temp_allowlist_state);
bpf_sysfs_file!(prog_ProcessManagement_uprobe_update_device_idle_temp_allowlist);

bpf_sysfs_file!(map_Accessibility_output_buf);
#[cfg(feature = "art-test")]
bpf_sysfs_file!(map_ArtTest_output_buf_aot);
#[cfg(feature = "art-test")]
bpf_sysfs_file!(map_ArtTest_output_buf_jit);
bpf_sysfs_file!(map_Binder_output_buf);
bpf_sysfs_file!(map_BitmapAllocation_output);
bpf_sysfs_file!(map_DisruptiveApp_BindServiceLocked_output_buf);
bpf_sysfs_file!(map_DisruptiveApp_ComponentEnabledSetting_output_buf);
bpf_sysfs_file!(map_GenericInstrumentation_call_detail_buf);
bpf_sysfs_file!(map_GenericInstrumentation_call_timestamp_buf);
bpf_sysfs_file!(map_GenericInstrumentationV2_argument_configs, internal);
bpf_sysfs_file!(map_GenericInstrumentationV2_call_detail_buf);
bpf_sysfs_file!(map_KeepAlive_output_buf);
bpf_sysfs_file!(map_NfcTransceive_nfc_output_buf);
bpf_sysfs_file!(map_ProcessManagement_set_uid_temp_allowlist_state_records);
bpf_sysfs_file!(map_ProcessManagement_update_device_idle_temp_allowlist_records);

bpf_sysfs_file!(prog_ProcessManagement_uprobe_set_pid, internal);
bpf_sysfs_file!(prog_ProcessManagement_uprobe_make_active, internal);
bpf_sysfs_file!(prog_ProcessManagement_uprobe_on_process_active, internal);

bpf_sysfs_file!(map_Binder_interfaces, internal);
bpf_sysfs_file!(map_NfcTransceive_tid_to_uid, internal);
bpf_sysfs_file!(map_ProcessManagement_process_change_output_buf, internal);

/// An enumeration of all BPF programs known to the uprobestats daemon, that it will accept from configuration.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash, strum::EnumIter)]
pub enum BpfProgram {
    /// Accessibility.c
    /// Tracks runtime permission grants for accessibility.
    AccessibilityGrantRuntimePermission,
    /// Tracks dispatching gestures for accessibility.
    AccessibilityDispatchGesture,
    /// Tracks performing global actions for accessibility.
    AccessibilityPerformGlobalAction,
    /// ArtTest.c
    /// Art test for update device idle temp allowlist.
    #[cfg(feature = "art-test")]
    ArtTestUpdateDeviceIdleTempAllowlist,
    /// Art test for start activity as user.
    #[cfg(feature = "art-test")]
    ArtTestStartActivityAsUser,
    /// Binder.c
    /// Tracks internal binder transaction execution.
    BinderExecTransactInternal,
    /// BitmapAllocation.c
    /// Tracks bitmap creation for snapshots.
    BitmapAllocationBitmapCreationForSnapshot,
    /// Tracks the application of the bitmap free function.
    BitmapAllocationApplyFreeFunction,
    /// Tracks the start of an activity for bitmap allocation monitoring.
    BitmapAllocationActivityPerformStart,
    /// Tracks when a bitmap is scaled.
    BitmapAllocationCreateScaledBitmap,
    /// DisruptiveApp.c
    /// Tracks when a service is bound via BindServiceLocked.
    DisruptiveAppBindServiceLocked,
    /// Tracks when a component's enabled setting is changed.
    DisruptiveAppSetComponentEnabledSetting,
    /// GenericInstrumentation.c
    /// Tracks detailed call information for generic instrumentation.
    GenericInstrumentationCallDetail,
    /// Tracks call timestamps for generic instrumentation.
    GenericInstrumentationCallTimestamp,
    /// GenericInstrumentationV2.c
    /// Tracks detailed call information for generic instrumentation V2.
    GenericInstrumentationV2CallDetail,
    /// KeepAlive.c
    /// Tracks when a wake lock is acquired.
    KeepAliveAcquireWakeLockInternal,
    /// Tracks when a wake lock is released.
    KeepAliveReleaseWakeLockInternal,
    /// NfcTransceive.c
    /// Tracks NFC transceive calls.
    NfcTransceive,
    /// Tracks binder exec transact internal calls for NFC.
    NfcTransceiveBinderExecTransactInternal,
    /// ProcessManagement.c
    /// Tracks setting UID temp allowlist state.
    ProcessManagementSetUidTempAllowlistState,
    /// Tracks updating device idle temp allowlist.
    ProcessManagementUpdateDeviceIdleTempAllowlist,
}

impl BpfProgram {
    /// Returns the filesystem path for the BPF program.
    pub fn path(&self) -> &'static str {
        match self {
            Self::AccessibilityGrantRuntimePermission => {
                PROG_ACCESSIBILITY_UPROBE_GRANT_RUNTIME_PERMISSION_PATH
            }
            Self::AccessibilityDispatchGesture => PROG_ACCESSIBILITY_UPROBE_DISPATCH_GESTURE_PATH,
            Self::AccessibilityPerformGlobalAction => {
                PROG_ACCESSIBILITY_UPROBE_PERFORM_GLOBAL_ACTION_PATH
            }
            #[cfg(feature = "art-test")]
            Self::ArtTestStartActivityAsUser => PROG_ART_TEST_UPROBE_START_ACTIVITY_AS_USER_PATH,
            #[cfg(feature = "art-test")]
            Self::ArtTestUpdateDeviceIdleTempAllowlist => {
                PROG_ART_TEST_UPROBE_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_PATH
            }
            Self::BinderExecTransactInternal => PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL_PATH,
            Self::BitmapAllocationBitmapCreationForSnapshot => {
                PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT_PATH
            }
            Self::BitmapAllocationApplyFreeFunction => {
                PROG_BITMAP_ALLOCATION_UPROBE_APPLY_FREE_FUNCTION_PATH
            }
            Self::BitmapAllocationActivityPerformStart => {
                PROG_BITMAP_ALLOCATION_UPROBE_ACTIVITY_PERFORM_START_PATH
            }
            Self::BitmapAllocationCreateScaledBitmap => {
                PROG_BITMAP_ALLOCATION_UPROBE_CREATE_SCALED_BITMAP_PATH
            }
            Self::DisruptiveAppBindServiceLocked => {
                PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED_PATH
            }
            Self::DisruptiveAppSetComponentEnabledSetting => {
                PROG_DISRUPTIVE_APP_UPROBE_SET_COMPONENT_ENABLED_SETTING_PATH
            }
            Self::GenericInstrumentationCallDetail => {
                PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL_PATH
            }
            Self::GenericInstrumentationCallTimestamp => {
                PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP_PATH
            }
            Self::GenericInstrumentationV2CallDetail => {
                PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL_PATH
            }
            Self::KeepAliveAcquireWakeLockInternal => {
                PROG_KEEP_ALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL_PATH
            }
            Self::KeepAliveReleaseWakeLockInternal => {
                PROG_KEEP_ALIVE_UPROBE_RELEASE_WAKE_LOCK_INTERNAL_PATH
            }
            Self::NfcTransceive => PROG_NFC_TRANSCEIVE_UPROBE_NFC_TRANSCEIVE_PATH,
            Self::NfcTransceiveBinderExecTransactInternal => {
                PROG_NFC_TRANSCEIVE_UPROBE_BINDER_EXEC_TRANSACT_INTERNAL_PATH
            }
            Self::ProcessManagementSetUidTempAllowlistState => {
                PROG_PROCESS_MANAGEMENT_UPROBE_SET_UID_TEMP_ALLOWLIST_STATE_PATH
            }
            Self::ProcessManagementUpdateDeviceIdleTempAllowlist => {
                PROG_PROCESS_MANAGEMENT_UPROBE_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_PATH
            }
        }
    }

    /// Converts a filename string passed from configuration to a BPF program.
    pub fn from_filename(filename: &str) -> Result<Self> {
        Ok(match filename {
            PROG_ACCESSIBILITY_UPROBE_GRANT_RUNTIME_PERMISSION_FILENAME => {
                Self::AccessibilityGrantRuntimePermission
            }
            PROG_ACCESSIBILITY_UPROBE_DISPATCH_GESTURE_FILENAME => {
                Self::AccessibilityDispatchGesture
            }
            PROG_ACCESSIBILITY_UPROBE_PERFORM_GLOBAL_ACTION_FILENAME => {
                Self::AccessibilityPerformGlobalAction
            }
            #[cfg(feature = "art-test")]
            PROG_ART_TEST_UPROBE_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_FILENAME => {
                Self::ArtTestUpdateDeviceIdleTempAllowlist
            }
            #[cfg(feature = "art-test")]
            PROG_ART_TEST_UPROBE_START_ACTIVITY_AS_USER_FILENAME => {
                Self::ArtTestStartActivityAsUser
            }
            PROG_BINDER_UPROBE_EXEC_TRANSACT_INTERNAL_FILENAME => Self::BinderExecTransactInternal,
            PROG_BITMAP_ALLOCATION_UPROBE_BITMAP_CREATION_FOR_SNAPSHOT_FILENAME => {
                Self::BitmapAllocationBitmapCreationForSnapshot
            }
            PROG_BITMAP_ALLOCATION_UPROBE_APPLY_FREE_FUNCTION_FILENAME => {
                Self::BitmapAllocationApplyFreeFunction
            }
            PROG_BITMAP_ALLOCATION_UPROBE_ACTIVITY_PERFORM_START_FILENAME => {
                Self::BitmapAllocationActivityPerformStart
            }
            PROG_BITMAP_ALLOCATION_UPROBE_CREATE_SCALED_BITMAP_FILENAME => {
                Self::BitmapAllocationCreateScaledBitmap
            }
            PROG_DISRUPTIVE_APP_UPROBE_BIND_SERVICE_LOCKED_FILENAME => {
                Self::DisruptiveAppBindServiceLocked
            }
            PROG_DISRUPTIVE_APP_UPROBE_SET_COMPONENT_ENABLED_SETTING_FILENAME => {
                Self::DisruptiveAppSetComponentEnabledSetting
            }
            PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_DETAIL_FILENAME => {
                Self::GenericInstrumentationCallDetail
            }
            PROG_GENERIC_INSTRUMENTATION_UPROBE_CALL_TIMESTAMP_FILENAME => {
                Self::GenericInstrumentationCallTimestamp
            }
            PROG_GENERIC_INSTRUMENTATION_V2_UPROBE_CALL_DETAIL_FILENAME => {
                Self::GenericInstrumentationV2CallDetail
            }
            PROG_KEEP_ALIVE_UPROBE_ACQUIRE_WAKE_LOCK_INTERNAL_FILENAME => {
                Self::KeepAliveAcquireWakeLockInternal
            }
            PROG_KEEP_ALIVE_UPROBE_RELEASE_WAKE_LOCK_INTERNAL_FILENAME => {
                Self::KeepAliveReleaseWakeLockInternal
            }
            PROG_NFC_TRANSCEIVE_UPROBE_NFC_TRANSCEIVE_FILENAME => Self::NfcTransceive,
            PROG_NFC_TRANSCEIVE_UPROBE_BINDER_EXEC_TRANSACT_INTERNAL_FILENAME => {
                Self::NfcTransceiveBinderExecTransactInternal
            }
            PROG_PROCESS_MANAGEMENT_UPROBE_SET_UID_TEMP_ALLOWLIST_STATE_FILENAME => {
                Self::ProcessManagementSetUidTempAllowlistState
            }
            PROG_PROCESS_MANAGEMENT_UPROBE_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_FILENAME => {
                Self::ProcessManagementUpdateDeviceIdleTempAllowlist
            }
            _ => bail!("Unknown BPF program filename: {}", filename),
        })
    }
}

/// An enumeration of all BPF maps known to the uprobestats daemon, that it will accept from configuration.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash, strum::EnumIter)]
pub enum BpfMap {
    /// Ring buffer for accessibility events.
    AccessibilityOutputBuf,
    /// AOT-specific test map for ART.
    #[cfg(feature = "art-test")]
    ArtTestOutputBufAot,
    /// JIT-specific test map for ART.
    #[cfg(feature = "art-test")]
    ArtTestOutputBufJit,
    /// Ring buffer for binder transaction events.
    BinderOutputBuf,
    /// Ring buffer for bitmap allocation events.
    BitmapAllocationOutput,
    /// Ring buffer for DisruptiveApp BindServiceLocked events.
    DisruptiveAppBindServiceLockedOutputBuf,
    /// Ring buffer for DisruptiveApp ComponentEnabledSetting events.
    DisruptiveAppComponentEnabledSettingOutputBuf,
    /// Ring buffer for generic instrumentation call details.
    GenericInstrumentationCallDetailBuf,
    /// Ring buffer for generic instrumentation call timestamps.
    GenericInstrumentationCallTimestampBuf,

    /// Ring buffer for generic instrumentation V2 call details.
    GenericInstrumentationV2CallDetailBuf,
    /// Ring buffer for wake lock events.
    KeepAliveOutputBuf,
    /// Ring buffer for NFC transceive events.
    NfcTransceiveOutputBuf,
    /// Ring buffer for process management events.
    ProcessManagementSetUidTempAllowlistStateRecords,
    /// Ring buffer for device idle allowlist update events.
    ProcessManagementUpdateDeviceIdleTempAllowlistRecords,
}

impl BpfMap {
    /// Returns the filesystem path for the BPF map.
    pub fn path(&self) -> &'static str {
        match self {
            Self::AccessibilityOutputBuf => MAP_ACCESSIBILITY_OUTPUT_BUF_PATH,
            #[cfg(feature = "art-test")]
            Self::ArtTestOutputBufAot => MAP_ART_TEST_OUTPUT_BUF_AOT_PATH,
            #[cfg(feature = "art-test")]
            Self::ArtTestOutputBufJit => MAP_ART_TEST_OUTPUT_BUF_JIT_PATH,
            Self::BinderOutputBuf => MAP_BINDER_OUTPUT_BUF_PATH,
            Self::BitmapAllocationOutput => MAP_BITMAP_ALLOCATION_OUTPUT_PATH,
            Self::DisruptiveAppBindServiceLockedOutputBuf => {
                MAP_DISRUPTIVE_APP_BIND_SERVICE_LOCKED_OUTPUT_BUF_PATH
            }
            Self::DisruptiveAppComponentEnabledSettingOutputBuf => {
                MAP_DISRUPTIVE_APP_COMPONENT_ENABLED_SETTING_OUTPUT_BUF_PATH
            }
            Self::GenericInstrumentationCallDetailBuf => {
                MAP_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF_PATH
            }
            Self::GenericInstrumentationCallTimestampBuf => {
                MAP_GENERIC_INSTRUMENTATION_CALL_TIMESTAMP_BUF_PATH
            }

            Self::GenericInstrumentationV2CallDetailBuf => {
                MAP_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF_PATH
            }
            Self::KeepAliveOutputBuf => MAP_KEEP_ALIVE_OUTPUT_BUF_PATH,
            Self::NfcTransceiveOutputBuf => MAP_NFC_TRANSCEIVE_NFC_OUTPUT_BUF_PATH,
            Self::ProcessManagementSetUidTempAllowlistStateRecords => {
                MAP_PROCESS_MANAGEMENT_SET_UID_TEMP_ALLOWLIST_STATE_RECORDS_PATH
            }
            Self::ProcessManagementUpdateDeviceIdleTempAllowlistRecords => {
                MAP_PROCESS_MANAGEMENT_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_RECORDS_PATH
            }
        }
    }

    /// Converts a filename string passed from configuration to a BPF map.
    pub fn from_filename(filename: &str) -> Result<Self> {
        Ok(match filename {
            MAP_ACCESSIBILITY_OUTPUT_BUF_FILENAME => Self::AccessibilityOutputBuf,
            #[cfg(feature = "art-test")]
            MAP_ART_TEST_OUTPUT_BUF_AOT_FILENAME => Self::ArtTestOutputBufAot,
            #[cfg(feature = "art-test")]
            MAP_ART_TEST_OUTPUT_BUF_JIT_FILENAME => Self::ArtTestOutputBufJit,
            MAP_BINDER_OUTPUT_BUF_FILENAME => Self::BinderOutputBuf,
            MAP_BITMAP_ALLOCATION_OUTPUT_FILENAME => Self::BitmapAllocationOutput,
            MAP_DISRUPTIVE_APP_BIND_SERVICE_LOCKED_OUTPUT_BUF_FILENAME => {
                Self::DisruptiveAppBindServiceLockedOutputBuf
            }
            MAP_DISRUPTIVE_APP_COMPONENT_ENABLED_SETTING_OUTPUT_BUF_FILENAME => {
                Self::DisruptiveAppComponentEnabledSettingOutputBuf
            }
            MAP_GENERIC_INSTRUMENTATION_CALL_DETAIL_BUF_FILENAME => {
                Self::GenericInstrumentationCallDetailBuf
            }
            MAP_GENERIC_INSTRUMENTATION_CALL_TIMESTAMP_BUF_FILENAME => {
                Self::GenericInstrumentationCallTimestampBuf
            }

            MAP_GENERIC_INSTRUMENTATION_V2_CALL_DETAIL_BUF_FILENAME => {
                Self::GenericInstrumentationV2CallDetailBuf
            }
            MAP_KEEP_ALIVE_OUTPUT_BUF_FILENAME => Self::KeepAliveOutputBuf,
            MAP_NFC_TRANSCEIVE_NFC_OUTPUT_BUF_FILENAME => Self::NfcTransceiveOutputBuf,
            MAP_PROCESS_MANAGEMENT_SET_UID_TEMP_ALLOWLIST_STATE_RECORDS_FILENAME => {
                Self::ProcessManagementSetUidTempAllowlistStateRecords
            }
            MAP_PROCESS_MANAGEMENT_UPDATE_DEVICE_IDLE_TEMP_ALLOWLIST_RECORDS_FILENAME => {
                Self::ProcessManagementUpdateDeviceIdleTempAllowlistRecords
            }
            _ => bail!("Unknown BPF map filename: {}", filename),
        })
    }
}

/// An enumeration of BPF programs that used internally by the uprobestats daemon, and are not valid in configuration.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash, strum::EnumIter)]
pub enum InternalBpfProgram {
    /// Internal program for process management handler
    ProcessManagementSetPid,
    /// Internal program for process management handler
    ProcessManagementMakeActive,
    /// Internal program for process management handler
    ProcessManagementOnProcessActive,
}

impl InternalBpfProgram {
    /// Returns the filesystem path for the BPF program.
    pub fn path(&self) -> &'static str {
        match self {
            Self::ProcessManagementSetPid => INTERNAL_PROG_PROCESS_MANAGEMENT_UPROBE_SET_PID_PATH,
            Self::ProcessManagementMakeActive => {
                INTERNAL_PROG_PROCESS_MANAGEMENT_UPROBE_MAKE_ACTIVE_PATH
            }
            Self::ProcessManagementOnProcessActive => {
                INTERNAL_PROG_PROCESS_MANAGEMENT_UPROBE_ON_PROCESS_ACTIVE_PATH
            }
        }
    }
}

/// An enumeration of BPF maps that used internally by the uprobestats daemon, and are not valid in configuration.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash, strum::EnumIter)]
pub enum InternalBpfMap {
    /// Internal bookkeeping map for the binder transaction handler
    BinderInterfaces,
    /// Internal bookkeeping map for the NFC handler
    NfcTransceiveTidToUid,
    /// Internal bookkeeping map for the process management handler
    ProcessManagementProcessChangeOutputBuf,
    /// Internal hash map for generic instrumentation V2 argument configs.
    GenericInstrumentationV2ArgumentConfigs,
}

impl InternalBpfMap {
    /// Returns the filesystem path for the BPF map.
    pub fn path(&self) -> &'static str {
        match self {
            Self::BinderInterfaces => INTERNAL_MAP_BINDER_INTERFACES_PATH,
            Self::NfcTransceiveTidToUid => INTERNAL_MAP_NFC_TRANSCEIVE_TID_TO_UID_PATH,
            Self::ProcessManagementProcessChangeOutputBuf => {
                INTERNAL_MAP_PROCESS_MANAGEMENT_PROCESS_CHANGE_OUTPUT_BUF_PATH
            }
            Self::GenericInstrumentationV2ArgumentConfigs => {
                INTERNAL_MAP_GENERIC_INSTRUMENTATION_V2_ARGUMENT_CONFIGS_PATH
            }
        }
    }
}

/// Returns a vector of all expected BPF sysfs paths.
#[cfg(any(test, uprobestats_test))]
pub fn all_bpf_sysfs_paths() -> Vec<&'static str> {
    use strum::IntoEnumIterator;
    let mut paths = Vec::new();
    for prog in BpfProgram::iter() {
        if prog == BpfProgram::GenericInstrumentationV2CallDetail
            && !uprobestats_flags_rust::generic_instrumentation()
        {
            continue;
        }
        paths.push(prog.path());
    }
    for map in BpfMap::iter() {
        if map == BpfMap::GenericInstrumentationV2CallDetailBuf
            && !uprobestats_flags_rust::generic_instrumentation()
        {
            continue;
        }
        paths.push(map.path());
    }
    for prog in InternalBpfProgram::iter() {
        paths.push(prog.path());
    }
    for map in InternalBpfMap::iter() {
        if map == InternalBpfMap::GenericInstrumentationV2ArgumentConfigs
            && !uprobestats_flags_rust::generic_instrumentation()
        {
            continue;
        }
        paths.push(map.path());
    }
    paths
}
