//! Abstraction for userspace to access the BPF map that stores NFC thread ID to UID mappings.

use uprobestats_core::{bpf_map::BpfMap, bpf_types::InternalBpfMap};

/// A handle to the BPF map that stores NFC thread ID to UID mappings.
///
/// This is a zero-sized type used to implement `BpfMap` for this specific map.
#[derive(Default)]
pub struct NfcTransceiveTidToUidBpfMap {}

// SAFETY:
// - `NfcTransceiveTidToUidBpfMap` is a struct defined in the map represented by `MAP`.
// - The map is guaranteed to hold keys of type `u32` and values of type `i32`.
unsafe impl BpfMap for NfcTransceiveTidToUidBpfMap {
    const MAP: InternalBpfMap = InternalBpfMap::NfcTransceiveTidToUid;
    type K = u32;
    type V = i32;
    type CKey = u32;
    type CValue = i32;

    fn to_c_key(key: &u32) -> u32 {
        *key
    }

    fn to_c_value(value: &i32) -> i32 {
        *value
    }

    fn from_c_value(value: &i32) -> i32 {
        *value
    }

    fn from_c_key(key: &u32) -> u32 {
        *key
    }
}
