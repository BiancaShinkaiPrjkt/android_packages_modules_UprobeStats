//! Abstraction for dealing with statsd atoms.
use crate::bpf_types::{BpfMap, BpfProgram};

/// Trait for something that can write atoms. Implemented by statsd libraries, abstracted for tests.
pub trait AtomWriter<A> {
    /// Write the atom to its destination.
    fn write(&mut self, atom: A);
}

/// An unstructured atom is one that doesn't have a compile-time defined structure, and is
/// described by an atom id and a sequence of values.
#[derive(Debug, PartialEq, Clone)]
pub struct UnstructuredAtom {
    /// The atom id.
    pub atom_id: u32,
    /// Data instide the atom, *in the order it should be written*.
    pub fields: Vec<Field>,
}

/// A field in an atom.
#[derive(Debug, PartialEq, Clone)]
pub struct Field {
    /// The actual data.
    pub value: Value,
    /// Any annotations on the field.
    pub annotations: Vec<FieldAnnotation>,
}

impl Field {
    /// Helper to create a field with no annotations.
    pub fn new(value: Value) -> Self {
        Self { value, annotations: vec![] }
    }

    /// Helper to create a field with a single annotation.
    pub fn new_with_annotation(value: Value, annotation: FieldAnnotation) -> Self {
        Self { value, annotations: vec![annotation] }
    }
}

/// A value in a field.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone)]
pub enum Value {
    Bool(bool),
    Int32(i32),
    Int64(i64),
    String(String),
    Int32Vec(Vec<i32>),
    Int64Vec(Vec<i64>),
    Bytes(Vec<u8>),
}

/// An annotation on a field.
#[derive(Debug, PartialEq, Clone)]
pub enum FieldAnnotation {
    /// Whether the field is a uid.
    IsUid(bool),
}

/// Mirrors the same atoms in uprobestats_extesion_atoms.proto
/// Note: these are the atoms that are supported by statsd codegen.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone)]
pub enum CodegenAtom {
    NfcTransceiveSelectAidReported {
        uid: i32,
        aid: String,
    },
    SetComponentEnabledSettingReported {
        package_name: String,
        class_name: String,
        new_state: i32,
        calling_package_name: String,
        is_launcher_activity: bool,
    },
    DisabledLauncherActivityUidsReported {
        calling_uid: i32,
        disabled_activity_uid: i32,
    },
    BindServiceLockedWithBalFlagsReported {
        intent_package: String,
        flags: i64,
        calling_package: String,
        intent_action: String,
        intent_component_name_package: String,
        intent_component_name_class: String,
    },
    BindServiceLockedWithBalFlagsUidsReported {
        binder_uid: i32,
        bindee_uid: i32,
    },
    AndroidGraphicsBitmapAllocated {
        uid: i32,
        width: i32,
        height: i32,
    },
    AndroidGraphicsBitmapScaled {
        uid: i32,
        width: i32,
        height: i32,
        scaled_width: i32,
        scaled_height: i32,
        pixel_storage_type: i32,
        activity_name: String,
    },
    AndroidGraphicsBitmapAllocationSnapshot {
        uid: i32,
        width: i32,
        height: i32,
        pixel_storage_type: i32,
        snapshot_id: i64,
        snapshot_type: i32,
        activity_name: String,
    },
    SuspiciousWakelockBehaviorReported {
        behavior_type: i32,
        uid: i32,
        flags: i32,
        tag: String,
    },
    UprobeStatsInvocation {
        invocation_type: UprobeStatsInvocationType,
    },
    UprobeStatsInternalError {
        error_type: UprobeStatsInternalErrorType,
        task_id: i64,
        bpf_program: Option<BpfProgram>,
        bpf_map: Option<BpfMap>,
        failure_point: i64,
    },
    UprobeStatsBpfMapPolled {
        bpf_map: BpfMap,
        duration_millis: i64,
        total_events: i64,
        task_id: i64,
    },
    UprobeStatsBpfAttached {
        bpf_program: BpfProgram,
        fully_qualified_class_name: String,
        method_name: String,
        process_name: String,
        task_id: i64,
    },
}

/// Mirrors the same enum in uprobestats_extension_atoms.proto
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone)]
pub enum UprobeStatsInvocationType {
    ServiceStarted,
    StartTasksReceived,
}

// mirrors the same enum in uprobestats_extension_atoms.proto
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum UprobeStatsInternalErrorType {
    BinderFilterCleanupFailed,
    BinderFilterSetupFailed,
    BpfProgramAttachFailed,
    BpfProgramError,
    BpfRingBufferCreateFailed,
    BpfRingBufferDataInvalid,
    BpfRingBufferPollFailed,
    ConfigParseFailed,
    ConfigProtoUnmarshalFailed,
    ConfigValidationFailed,
    ConfigGuardrailDisallowed,
    ConfigOffsetResolutionFailed,
    ConfigFlagDisabled,
    ConfigProcessResolutionFailed,
    TaskConflict,
    TaskExecutionFailed,
}

/// Builder for `CodegenAtom::UprobeStatsInternalError`.
pub struct InternalErrorBuilder {
    error_type: UprobeStatsInternalErrorType,
    task_id: i64,
    bpf_program: Option<BpfProgram>,
    bpf_map: Option<BpfMap>,
    failure_point: i64,
}

impl InternalErrorBuilder {
    /// Create a new builder with the required fields.
    pub fn new(error_type: UprobeStatsInternalErrorType, task_id: i64) -> Self {
        Self { error_type, task_id, bpf_program: None, bpf_map: None, failure_point: 0 }
    }

    /// Set the BPF program associated with the error.
    pub fn with_bpf_program(mut self, bpf_program: BpfProgram) -> Self {
        self.bpf_program = Some(bpf_program);
        self
    }

    /// Set the BPF map associated with the error.
    pub fn with_bpf_map(mut self, bpf_map: BpfMap) -> Self {
        self.bpf_map = Some(bpf_map);
        self
    }

    /// Set the failure point offset for the error.
    pub fn with_failure_point(mut self, failure_point: i64) -> Self {
        self.failure_point = failure_point;
        self
    }

    /// Build the `CodegenAtom`.
    pub fn build(self) -> CodegenAtom {
        CodegenAtom::UprobeStatsInternalError {
            error_type: self.error_type,
            task_id: self.task_id,
            bpf_program: self.bpf_program,
            bpf_map: self.bpf_map,
            failure_point: self.failure_point,
        }
    }
}

#[cfg(test)]
pub mod test {
    use super::*;
    pub(crate) struct TestAtomWriter<A> {
        pub(crate) written: Vec<A>,
    }

    impl<A> Default for TestAtomWriter<A> {
        fn default() -> Self {
            Self { written: vec![] }
        }
    }

    impl<A> AtomWriter<A> for TestAtomWriter<A> {
        fn write(&mut self, atom: A) {
            self.written.push(atom);
        }
    }
}
