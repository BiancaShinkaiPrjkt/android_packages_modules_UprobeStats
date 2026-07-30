//! Abstraction for userspace to access binder transaction maps.

use std::ffi::{c_char, c_ulong};
use uprobestats_bpf_bindgen::{
    BinderCodesBpfMapValue, BinderInterfaceBpfMapKey, MAX_BINDER_CODES_PER_INTERFACE,
};
use uprobestats_core::{bpf_map::BpfMap, bpf_types::InternalBpfMap, string::bytes_as_str};
use zerocopy::transmute_ref;

/// A handle to the BPF map that stores binder transaction filters for V1.
///
/// This is a zero-sized type used to implement `BpfMap` for this specific map.
#[derive(Default)]
pub struct BinderInterfaceBpfMap {}

// SAFETY:
// - `BinderInterfaceBpfMap` is a struct defined in the map represented by `MAP`.
// - The map is guaranteed to hold keys of type `BinderInterfaceBpfMapKey` and values
//   of type `BinderCodesBpfMapValue`.
unsafe impl BpfMap for BinderInterfaceBpfMap {
    const MAP: InternalBpfMap = InternalBpfMap::BinderInterfaces;
    type K = String;
    type V = Vec<c_ulong>;
    type CKey = BinderInterfaceBpfMapKey;
    type CValue = BinderCodesBpfMapValue;

    fn to_c_key(key: &Self::K) -> Self::CKey {
        BinderInterfaceMapConverter::to_c_key(key)
    }

    fn to_c_value(value: &Self::V) -> Self::CValue {
        BinderInterfaceMapConverter::to_c_value(value)
    }

    fn from_c_value(value: &Self::CValue) -> Self::V {
        BinderInterfaceMapConverter::from_c_value(value)
    }

    fn from_c_key(key: &Self::CKey) -> Self::K {
        BinderInterfaceMapConverter::from_c_key(key)
    }
}

/// A handle to the BPF map that stores GenericInstrumentationV2 binder transaction filters.
///
/// This is a zero-sized type used to implement `BpfMap` for this specific map.
#[derive(Default)]
pub struct GenericInstrumentationV2BinderInterfaceBpfMap {}

// SAFETY:
// - `GenericInstrumentationV2BinderInterfaceBpfMap` is a struct defined in the map represented by `MAP`.
// - The map is guaranteed to hold keys of type `BinderInterfaceBpfMapKey` and values
//   of type `BinderCodesBpfMapValue`.
unsafe impl BpfMap for GenericInstrumentationV2BinderInterfaceBpfMap {
    const MAP: InternalBpfMap = InternalBpfMap::GenericInstrumentationV2BinderInterfaces;
    type K = String;
    type V = Vec<c_ulong>;
    type CKey = BinderInterfaceBpfMapKey;
    type CValue = BinderCodesBpfMapValue;

    fn to_c_key(key: &Self::K) -> Self::CKey {
        BinderInterfaceMapConverter::to_c_key(key)
    }

    fn to_c_value(value: &Self::V) -> Self::CValue {
        BinderInterfaceMapConverter::to_c_value(value)
    }

    fn from_c_value(value: &Self::CValue) -> Self::V {
        BinderInterfaceMapConverter::from_c_value(value)
    }

    fn from_c_key(key: &Self::CKey) -> Self::K {
        BinderInterfaceMapConverter::from_c_key(key)
    }
}

struct BinderInterfaceMapConverter;

impl BinderInterfaceMapConverter {
    fn to_c_key(key: &String) -> BinderInterfaceBpfMapKey {
        let mut interface_descriptor: [c_char; 128] = [0; 128];
        let bytes: &[c_char] = transmute_ref!(key.as_bytes());
        let len = std::cmp::min(bytes.len(), interface_descriptor.len());
        interface_descriptor[..len].copy_from_slice(&bytes[..len]);
        BinderInterfaceBpfMapKey { interface_descriptor }
    }

    fn to_c_value(value: &[c_ulong]) -> BinderCodesBpfMapValue {
        let mut codes: [c_ulong; MAX_BINDER_CODES_PER_INTERFACE as usize] =
            [0; MAX_BINDER_CODES_PER_INTERFACE as usize];
        let len = std::cmp::min(value.len(), codes.len());
        codes[..len].copy_from_slice(&value[..len]);
        BinderCodesBpfMapValue { codes }
    }

    fn from_c_value(value: &BinderCodesBpfMapValue) -> Vec<c_ulong> {
        value.codes.into_iter().collect::<Vec<c_ulong>>()
    }

    fn from_c_key(key: &BinderInterfaceBpfMapKey) -> String {
        bytes_as_str(&key.interface_descriptor).unwrap_or_default().to_string()
    }
}
