//! Abstraction for userspace to access the BPF map that stores generic argument configs.
use protobuf::Enum;
use uprobestats_bpf_structs::ArgumentRecordingInstruction;
use uprobestats_core::bpf_map::BpfMap;
use uprobestats_core::config_resolver::{ArgumentLocation, ResolvedInstruction};
use uprobestats_proto::config::uprobestats_config::task::ValueType;

/// A handle to the BPF map that stores generic argument configs.
#[derive(Default)]
pub struct GenericArgumentConfigsBpfMap {}

// SAFETY:
// - `GenericArgumentConfigsBpfMap` is a struct defined in the given `MAP_PATH`.
// - `MAP_PATH` is guaranteed to hold keys of type `u64` and values
//   of type `[ArgumentRecordingInstruction; 6]`.
unsafe impl BpfMap for GenericArgumentConfigsBpfMap {
    const MAP_PATH: &'static str =
        "/sys/fs/bpf/uprobestats/map_GenericInstrumentationV2_argument_configs";
    type K = u64;
    type V = [ResolvedInstruction; 6];
    type CKey = u64;
    type CValue = [ArgumentRecordingInstruction; 6];

    fn to_c_key(key: &u64) -> u64 {
        *key
    }

    fn to_c_value(value: &[ResolvedInstruction; 6]) -> [ArgumentRecordingInstruction; 6] {
        value.map(|val| ArgumentRecordingInstruction {
            on_stack: val.location.on_stack(),
            source_offset: val.location.source_offset(),
            value_type: val
                .value_type
                .value()
                .try_into()
                .expect("ValueType enum value must fit in u8"),
            slot_index: val.slot_index,
            element_size: 0,
            path_length: val.path_length,
            field_offsets: val.field_offsets,
            _padding: 0,
        })
    }

    fn from_c_value(value: &[ArgumentRecordingInstruction; 6]) -> [ResolvedInstruction; 6] {
        value.map(|val| ResolvedInstruction {
            location: if val.on_stack {
                ArgumentLocation::StackOffset(val.source_offset)
            } else {
                ArgumentLocation::Register(
                    val.source_offset.try_into().expect("Register index must fit in u8"),
                )
            },
            value_type: ValueType::from_i32(i32::from(val.value_type))
                .expect("Invalid ValueType value read from BPF map"),
            slot_index: val.slot_index,
            path_length: val.path_length,
            field_offsets: val.field_offsets,
        })
    }

    fn from_c_key(key: &u64) -> u64 {
        *key
    }
}
