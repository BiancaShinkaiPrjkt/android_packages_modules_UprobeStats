use crate::{
    atom::{AtomWriter, Field, UnstructuredAtom, Value},
    bpf_handler::{
        Handler,
        dynamic_instrumentation_payload::{DynamicInstrumentationPayload, GenericMethodArgumentV1},
        get_current_timestamp_millis,
    },
    bpf_types::{BpfMap, BpfProgram},
    bridge_service::UprobeStatsBridgeService,
    config_resolver::{ResolvedProbe, ResolvedTask},
    string::{captured_bytes_as_string, captured_bytes_as_vec},
};
use anyhow::{Result, anyhow, bail};
use log::{debug, error, trace};
use uprobestats_bpf_structs::{CallResult, CallTimestamp, GenericCallResult};
use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::{
    Event::Event, Value::Value as AidlValue,
};
use uprobestats_proto::config::uprobestats_config::task::{StatsdConfig, ValueType};

const JAVA_ARGUMENT_REGISTER_OFFSET: i32 = 2;

/// Handler for generic timestamp events.
#[derive(Default)]
pub struct CallTimestampHandler<A> {
    writer: A,
}

// SAFETY: `CallTimestamp` is a struct defined in the given `MAP.path()`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A: AtomWriter<UnstructuredAtom>> Handler for CallTimestampHandler<A> {
    const MAP: BpfMap = BpfMap::GenericInstrumentationCallTimestampBuf;
    const PROG: Option<BpfProgram> = Some(BpfProgram::GenericInstrumentationCallTimestamp);
    type T = CallTimestamp;
    fn on_item(&mut self, task: &ResolvedTask, data: &CallTimestamp) -> Result<()> {
        debug!("CallTimestamp - event: {}, timestamp_ns: {}", data.event, data.timestampNs,);

        let Some(ref statsd_logging_config) = task.statsd_logging_config else {
            return Ok(());
        };

        trace!("has logging config");
        let atom_id = statsd_logging_config
            .atom_id
            .ok_or(anyhow!("atom_id required if statsd_logging_config provided"))?;

        trace!("attempting to write atom id: {atom_id}");
        let atom = UnstructuredAtom {
            atom_id: atom_id.try_into()?,
            fields: vec![
                Field::new(Value::Int32(data.event as i32)),
                Field::new(Value::Int64(data.timestampNs as i64)),
            ],
        };
        self.writer.write(atom);
        debug!("successfully wrote atom id: {atom_id}");
        Ok(())
    }
}

/// Handler for generic call result events, capturing register values.
#[derive(Default)]
pub struct CallResultHandler<A> {
    writer: A,
}

// SAFETY: `CallResult` is a struct defined in the given `MAP.path()`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A: AtomWriter<UnstructuredAtom>> Handler for CallResultHandler<A> {
    const MAP: BpfMap = BpfMap::GenericInstrumentationCallDetailBuf;
    const PROG: Option<BpfProgram> = Some(BpfProgram::GenericInstrumentationCallDetail);
    type T = CallResult;
    fn on_item(&mut self, task: &ResolvedTask, data: &CallResult) -> Result<()> {
        debug!("CallResult - register: pc = {}", data.pc,);
        for i in 0..10 {
            debug!("CallResult - register: {} = {}", i, data.regs[i],);
        }

        let Some(ref statsd_logging_config) = task.statsd_logging_config else {
            return Ok(());
        };

        trace!("has logging config");
        let atom_id = statsd_logging_config
            .atom_id
            .ok_or(anyhow!("atom_id required if statsd_logging_config provided"))?;

        trace!("attempting to write atom id: {atom_id}");

        let mut fields = Vec::new();
        for primitive_argument_position in &statsd_logging_config.primitive_argument_positions {
            let register_index: usize =
                (JAVA_ARGUMENT_REGISTER_OFFSET + primitive_argument_position).try_into()?;
            let raw_value = data.regs[register_index] as i64;

            debug!(
                "writing register value: {:?} from position: {primitive_argument_position}",
                raw_value
            );
            fields.push(Field::new(Value::Int64(raw_value)));
        }

        let atom = UnstructuredAtom { atom_id: atom_id.try_into()?, fields };
        self.writer.write(atom);
        debug!("successfully wrote atom id: {atom_id}");

        Ok(())
    }
}

/// Handler for generic call result V2 events, capturing configurable arguments.
#[derive(Default)]
pub struct GenericCallResultHandler<A, B> {
    atom_writer: A,
    bridge_service: B,
}

// SAFETY: `GenericCallResult` is a struct defined in the given `MAP.path()`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A, B> Handler for GenericCallResultHandler<A, B>
where
    A: AtomWriter<UnstructuredAtom>,
    B: UprobeStatsBridgeService,
{
    const MAP: BpfMap = BpfMap::GenericInstrumentationV2CallDetailBuf;
    const PROG: Option<BpfProgram> = Some(BpfProgram::GenericInstrumentationV2CallDetail);
    type T = GenericCallResult;
    fn on_item(&mut self, task: &ResolvedTask, data: &GenericCallResult) -> Result<()> {
        debug!("GenericCallResult - pc = {}, error_code = {}", data.pc, data.error_code);
        if data.error_code < 0 {
            error!(
                "GenericCallResult error: {}, context: {:#x}",
                data.error_code, data.error_context
            );
        }

        let Some(probe) =
            task.resolved_probes.iter().find(|p| p.offsets.method_identifier() == data.method_id)
        else {
            return Err(anyhow!("No matching probe found for method_id {}", data.method_id));
        };

        let Some(ref delivery_config) = probe.generic_delivery_config else {
            return Ok(());
        };

        if let Some(statsd_config) = delivery_config.statsd_config.as_ref() {
            if let Some(atom) = build_statsd_atom(probe, statsd_config, data)? {
                let atom_id = atom.atom_id;
                self.atom_writer.write(atom);
                debug!("successfully wrote atom id: {atom_id}");
            }
        }

        if let Some(event_service_config) = delivery_config.event_service_config.as_ref() {
            let flush = event_service_config.flush.unwrap_or(false);
            let payload = build_bridge_event_payload(probe, data)?;
            let (payload_id, entries) = payload.into_wire_format();
            let service = self.bridge_service.get()?;
            service.enqueueEvent(
                &Event {
                    uid: data.calling_uid as i32,
                    timestampMs: get_current_timestamp_millis(),
                    payloadId: payload_id,
                    payload: entries,
                },
                flush,
            )?;
            debug!("successfully enqueued generic event to bridge service");
        }

        Ok(())
    }
}

fn extract_argument_value(
    value_type: ValueType,
    slot: usize,
    data: &GenericCallResult,
) -> Result<Value> {
    if value_type == ValueType::VALUE_TYPE_STRING || value_type == ValueType::VALUE_TYPE_ARRAY {
        let bytes = data
            .bytes_slots
            .get(slot)
            .ok_or_else(|| anyhow!("Invalid bytes slot index in mapping: {}", slot))?;
        if value_type == ValueType::VALUE_TYPE_STRING {
            let s = captured_bytes_as_string(bytes)?;
            Ok(Value::String(s))
        } else {
            let b = captured_bytes_as_vec(bytes)?;
            Ok(Value::Bytes(b))
        }
    } else {
        let raw_value = *data
            .primitive_slots
            .get(slot)
            .ok_or_else(|| anyhow!("Invalid slot index: {}", slot))?;
        match value_type {
            ValueType::VALUE_TYPE_BOOL => Ok(Value::Bool(raw_value != 0)),
            ValueType::VALUE_TYPE_INT32
            | ValueType::VALUE_TYPE_BYTE
            | ValueType::VALUE_TYPE_SHORT
            | ValueType::VALUE_TYPE_CHAR => Ok(Value::Int32(
                raw_value.try_into().expect("raw_value for Int32 mapping does not fit in i32"),
            )),
            ValueType::VALUE_TYPE_INT64 => Ok(Value::Int64(
                raw_value.try_into().expect("raw_value for Int64 mapping does not fit in i64"),
            )),
            _ => bail!("Unsupported value type in mapping: {:?}", value_type),
        }
    }
}

fn convert_to_aidl_value(val: Value) -> AidlValue {
    match val {
        Value::Bool(b) => AidlValue::BoolValue(b),
        Value::Int32(i) => AidlValue::IntValue(i),
        Value::Int64(i) => AidlValue::LongValue(i),
        Value::String(s) => AidlValue::StringValue(s),
        Value::Bytes(b) => AidlValue::BytesValue(b),
        _ => unreachable!("Values extracted from generic bpf payload are not vectors"),
    }
}

fn build_statsd_atom(
    probe: &ResolvedProbe,
    statsd_config: &StatsdConfig,
    data: &GenericCallResult,
) -> Result<Option<UnstructuredAtom>> {
    let Some(atom_id) = statsd_config.atom_id else {
        return Ok(None);
    };

    let mut field_map: Vec<(usize, Value)> = Vec::new();
    if let Some(calling_uid_idx) = statsd_config.calling_uid_atom_field_index {
        let uid = i32::try_from(data.calling_uid)?;
        field_map.push((
            calling_uid_idx.try_into().expect("calling_uid atom field index must fit in usize"),
            Value::Int32(uid),
        ));
    }

    for mapping in &probe.resolved_arguments {
        if let Some(target_index) = mapping.delivery.atom_field_index {
            let value_type = mapping.bpf_instruction.value_type;
            let slot: usize = mapping
                .bpf_instruction
                .slot_index
                .try_into()
                .expect("slot_index must fit in usize");
            let statsd_val = extract_argument_value(value_type, slot, data)?;
            field_map.push((
                target_index.try_into().expect("atom_field_index must fit in usize"),
                statsd_val,
            ));
        }
    }

    field_map.sort_by_key(|(idx, _)| *idx);
    let fields = field_map.into_iter().map(|(_, val)| Field::new(val)).collect();

    Ok(Some(UnstructuredAtom { atom_id: atom_id.try_into()?, fields }))
}

fn build_bridge_event_payload(
    probe: &ResolvedProbe,
    data: &GenericCallResult,
) -> Result<DynamicInstrumentationPayload> {
    let mut arguments = Vec::new();
    for mapping in &probe.resolved_arguments {
        let value_type = mapping.bpf_instruction.value_type;
        let slot: usize =
            mapping.bpf_instruction.slot_index.try_into().expect("slot_index must fit in usize");
        let statsd_val = extract_argument_value(value_type, slot, data)?;
        let aidl_val = convert_to_aidl_value(statsd_val);
        arguments.push(GenericMethodArgumentV1 {
            position: mapping.delivery.parameter_index as i32,
            value: aidl_val,
        });
    }

    Ok(DynamicInstrumentationPayload::GenericMethodCallV1 {
        class_name: probe.method_descriptor.fully_qualified_class_name.clone(),
        method_name: probe.method_descriptor.method_name.clone(),
        arguments,
    })
}

#[cfg(test)]
mod test {
    use super::*;
    use uprobestats_bpf_structs::CapturedBytes;
    use crate::{
        atom::{Field, UnstructuredAtom, Value, test::TestAtomWriter},
        config_resolver::{
            ArgumentDeliveryConfig, ArgumentLocation, ResolvedProbe, ResolvedProcess,
            ResolvedTask,
        },
        bridge_service::test::TestUprobeStatsBridgeService,
    };
    use std::sync::{Arc, Mutex};
    use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::IUprobeStatsBridgeService::MockIUprobeStatsBridgeService;
    use anyhow::Result;
    use std::collections::HashSet;
    use std::time::Duration;
    use uprobestats_proto::config::uprobestats_config::task::StatsdLoggingConfig;

    fn empty_bytes_slots() -> [CapturedBytes; 4] {
        [CapturedBytes {
            variant: 0,
            encoding: 0,
            length_bytes: 0,
            element_count: 0,
            data: [0; 128],
        }; 4]
    }

    fn create_task_with_atom_id(atom_id: i32) -> ResolvedTask {
        let mut statsd_logging_config = StatsdLoggingConfig::new();
        statsd_logging_config.set_atom_id(atom_id.into());

        ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![],
            bpf_maps: HashSet::new(),
            statsd_logging_config: Some(statsd_logging_config),
        }
    }

    fn create_task_without_logging_config() -> ResolvedTask {
        ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        }
    }

    #[test]
    fn call_timestamp_handler_writes_atom() -> Result<()> {
        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut handler = CallTimestampHandler { writer: atom_writer };
        let task = create_task_with_atom_id(123);
        let data = CallTimestamp { event: 456, timestampNs: 789 };

        handler.on_item(&task, &data)?;

        assert_eq!(handler.writer.written.len(), 1);
        let atom = &handler.writer.written[0];
        assert_eq!(atom.atom_id, 123);
        assert_eq!(
            atom.fields,
            vec![Field::new(Value::Int32(456)), Field::new(Value::Int64(789)),]
        );
        Ok(())
    }

    #[test]
    fn call_result_handler_writes_atom() -> Result<()> {
        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut handler = CallResultHandler { writer: atom_writer };
        let mut task = create_task_with_atom_id(123);
        task.statsd_logging_config.as_mut().unwrap().primitive_argument_positions.push(1);
        task.statsd_logging_config.as_mut().unwrap().primitive_argument_positions.push(3);

        let mut data = CallResult { pc: 0, regs: [0; 10] };
        data.regs[JAVA_ARGUMENT_REGISTER_OFFSET as usize + 1] = 101;
        data.regs[JAVA_ARGUMENT_REGISTER_OFFSET as usize + 3] = 103;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.writer.written.len(), 1);
        let atom = &handler.writer.written[0];
        assert_eq!(atom.atom_id, 123);
        assert_eq!(
            atom.fields,
            vec![Field::new(Value::Int64(101)), Field::new(Value::Int64(103)),]
        );
        Ok(())
    }

    #[test]
    fn call_timestamp_handler_no_logging_config_does_not_write_atom() -> Result<()> {
        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut handler = CallTimestampHandler { writer: atom_writer };
        let task = create_task_without_logging_config();
        let data = CallTimestamp { event: 456, timestampNs: 789 };

        handler.on_item(&task, &data)?;

        assert!(handler.writer.written.is_empty());
        Ok(())
    }

    #[test]
    fn call_result_handler_no_logging_config_does_not_write_atom() -> Result<()> {
        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut handler = CallResultHandler { writer: atom_writer };
        let task = create_task_without_logging_config();
        let data = CallResult { pc: 0, regs: [0; 10] };

        handler.on_item(&task, &data)?;

        assert!(handler.writer.written.is_empty());
        Ok(())
    }

    #[test]
    fn generic_call_result_handler_writes_atom() -> Result<()> {
        use crate::config_resolver::{
            ArgumentDeliveryConfig, ArgumentLocation, ExecutableMethodFileOffsets,
            MethodDescriptor, ResolvedArgumentConfig, ResolvedInstruction,
        };
        use uprobestats_proto::config::uprobestats_config::task::{DeliveryConfig, StatsdConfig};

        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mock_bridge = MockIUprobeStatsBridgeService::new();
        let test_bridge = TestUprobeStatsBridgeService { mock: Arc::new(Mutex::new(mock_bridge)) };
        let mut handler = GenericCallResultHandler { atom_writer, bridge_service: test_bridge };

        let mut statsd_config = StatsdConfig::new();
        statsd_config.set_atom_id(123);
        let mut delivery_config = DeliveryConfig::new();
        delivery_config.statsd_config = protobuf::MessageField::some(statsd_config);

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
                binder_transaction_filters: std::collections::HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: vec![
                    ResolvedArgumentConfig {
                        delivery: ArgumentDeliveryConfig {
                            parameter_index: 0,
                            bundle_key: None,
                            atom_field_index: Some(2),
                        },
                        bpf_instruction: ResolvedInstruction {
                            location: ArgumentLocation::Register(0),
                            value_type: ValueType::VALUE_TYPE_INT32,
                            slot_index: 0,
                            path_length: 0,
                            field_offsets: [0; 3],
                        },
                    },
                    ResolvedArgumentConfig {
                        delivery: ArgumentDeliveryConfig {
                            parameter_index: 1,
                            bundle_key: None,
                            atom_field_index: Some(1),
                        },
                        bpf_instruction: ResolvedInstruction {
                            location: ArgumentLocation::Register(0),
                            value_type: ValueType::VALUE_TYPE_INT64,
                            slot_index: 1,
                            path_length: 0,
                            field_offsets: [0; 3],
                        },
                    },
                ],
                generic_delivery_config: Some(delivery_config),
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 0,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };
        data.primitive_slots[0] = 100;
        data.primitive_slots[1] = 200;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.atom_writer.written.len(), 1);
        let atom = &handler.atom_writer.written[0];
        assert_eq!(atom.atom_id, 123);
        assert_eq!(
            atom.fields,
            vec![Field::new(Value::Int64(200)), Field::new(Value::Int32(100)),]
        );
        Ok(())
    }

    #[test]
    fn generic_call_result_handler_writes_atom_with_calling_uid() -> Result<()> {
        use crate::config_resolver::{
            ArgumentDeliveryConfig, ArgumentLocation, ExecutableMethodFileOffsets,
            MethodDescriptor, ResolvedArgumentConfig, ResolvedInstruction,
        };
        use uprobestats_proto::config::uprobestats_config::task::{DeliveryConfig, StatsdConfig};

        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mock_bridge = MockIUprobeStatsBridgeService::new();
        let test_bridge = TestUprobeStatsBridgeService { mock: Arc::new(Mutex::new(mock_bridge)) };
        let mut handler = GenericCallResultHandler { atom_writer, bridge_service: test_bridge };

        let mut statsd_config = StatsdConfig::new();
        statsd_config.set_atom_id(915);
        statsd_config.set_calling_uid_atom_field_index(1);
        let mut delivery_config = DeliveryConfig::new();
        delivery_config.statsd_config = protobuf::MessageField::some(statsd_config);

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
                binder_transaction_filters: std::collections::HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: vec![ResolvedArgumentConfig {
                    delivery: ArgumentDeliveryConfig {
                        parameter_index: 2,
                        bundle_key: None,
                        atom_field_index: Some(2),
                    },
                    bpf_instruction: ResolvedInstruction {
                        location: ArgumentLocation::Register(0),
                        value_type: ValueType::VALUE_TYPE_INT32,
                        slot_index: 0,
                        path_length: 0,
                        field_offsets: [0; 3],
                    },
                }],
                generic_delivery_config: Some(delivery_config),
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 10363,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };
        data.primitive_slots[0] = 42; // userId

        handler.on_item(&task, &data)?;

        assert_eq!(handler.atom_writer.written.len(), 1);
        let atom = &handler.atom_writer.written[0];
        assert_eq!(atom.atom_id, 915);
        assert_eq!(
            atom.fields,
            vec![Field::new(Value::Int32(10363)), Field::new(Value::Int32(42))]
        );
        Ok(())
    }

    #[test]
    fn generic_handler_routes_to_bridge_service() -> Result<()> {
        use crate::bpf_handler::dynamic_instrumentation_payload::DynamicInstrumentationPayloadId;
        use crate::config_resolver::{
            ExecutableMethodFileOffsets, MethodDescriptor, ResolvedArgumentConfig,
            ResolvedInstruction,
        };
        use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Value::Value as AidlValue;
        use uprobestats_proto::config::uprobestats_config::task::{
            DeliveryConfig, EventServiceConfig,
        };

        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut mock_bridge = MockIUprobeStatsBridgeService::new();

        mock_bridge
            .expect_enqueueEvent()
            .withf(move |event, flush| {
                if !*flush {
                    return false;
                }
                if event.uid != 1000 {
                    return false;
                }
                if event.payloadId != DynamicInstrumentationPayloadId::GenericMethodCallV1 as i32 {
                    return false;
                }
                if event.payload.len() != 6 {
                    return false;
                }

                let check_str = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: &str| {
                    entry.key == key && matches!(&entry.value, AidlValue::StringValue(s) if s == val)
                };
                let check_int = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: i32| {
                    entry.key == key && matches!(&entry.value, AidlValue::IntValue(v) if *v == val)
                };
                let check_long = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: i64| {
                    entry.key == key && matches!(&entry.value, AidlValue::LongValue(v) if *v == val)
                };

                check_str(&event.payload[0], "CLASS_NAME", "class")
                    && check_str(&event.payload[1], "METHOD_NAME", "method")
                    && check_int(&event.payload[2], "POSITION", 3)
                    && check_int(&event.payload[3], "VALUE", 100)
                    && check_int(&event.payload[4], "POSITION", 5)
                    && check_long(&event.payload[5], "VALUE", 200)
            })
            .returning(|_, _| Ok(()))
            .once();

        let test_bridge = TestUprobeStatsBridgeService { mock: Arc::new(Mutex::new(mock_bridge)) };
        let mut handler = GenericCallResultHandler { atom_writer, bridge_service: test_bridge };

        let mut event_service_config = EventServiceConfig::new();
        event_service_config.set_flush(true);
        let mut delivery_config = DeliveryConfig::new();
        delivery_config.event_service_config = protobuf::MessageField::some(event_service_config);

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
                binder_transaction_filters: std::collections::HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: vec![
                    ResolvedArgumentConfig {
                        delivery: ArgumentDeliveryConfig {
                            parameter_index: 3,
                            bundle_key: None,
                            atom_field_index: Some(1),
                        },
                        bpf_instruction: ResolvedInstruction {
                            location: ArgumentLocation::Register(0),
                            value_type: ValueType::VALUE_TYPE_INT32,
                            slot_index: 0,
                            path_length: 0,
                            field_offsets: [0; 3],
                        },
                    },
                    ResolvedArgumentConfig {
                        delivery: ArgumentDeliveryConfig {
                            parameter_index: 5,
                            bundle_key: None,
                            atom_field_index: Some(2),
                        },
                        bpf_instruction: ResolvedInstruction {
                            location: ArgumentLocation::Register(0),
                            value_type: ValueType::VALUE_TYPE_INT64,
                            slot_index: 1,
                            path_length: 0,
                            field_offsets: [0; 3],
                        },
                    },
                ],
                generic_delivery_config: Some(delivery_config),
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 1000,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };
        data.primitive_slots[0] = 100;
        data.primitive_slots[1] = 200;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.atom_writer.written.len(), 0);
        Ok(())
    }

    #[test]
    fn generic_handler_routes_string_to_bridge_service() -> Result<()> {
        use crate::bpf_handler::dynamic_instrumentation_payload::DynamicInstrumentationPayloadId;
        use crate::config_resolver::{
            ExecutableMethodFileOffsets, MethodDescriptor, ResolvedArgumentConfig,
            ResolvedInstruction,
        };
        use uprobestats_bpf_structs::CapturedBytes;
        use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Value::Value as AidlValue;
        use uprobestats_proto::config::uprobestats_config::task::{
            DeliveryConfig, EventServiceConfig, ValueType,
        };

        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut mock_bridge = MockIUprobeStatsBridgeService::new();

        mock_bridge
            .expect_enqueueEvent()
            .withf(move |event, flush| {
                if !*flush {
                    return false;
                }
                if event.uid != 1000 {
                    return false;
                }
                if event.payloadId != DynamicInstrumentationPayloadId::GenericMethodCallV1 as i32 {
                    return false;
                }
                if event.payload.len() != 4 {
                    return false;
                }

                let check_str = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: &str| {
                    entry.key == key && matches!(&entry.value, AidlValue::StringValue(s) if s == val)
                };
                let check_int = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: i32| {
                    entry.key == key && matches!(&entry.value, AidlValue::IntValue(v) if *v == val)
                };

                check_str(&event.payload[0], "CLASS_NAME", "class")
                    && check_str(&event.payload[1], "METHOD_NAME", "method")
                    && check_int(&event.payload[2], "POSITION", 2)
                    && check_str(&event.payload[3], "VALUE", "hello")
            })
            .returning(|_, _| Ok(()))
            .once();

        let test_bridge = TestUprobeStatsBridgeService { mock: Arc::new(Mutex::new(mock_bridge)) };
        let mut handler = GenericCallResultHandler { atom_writer, bridge_service: test_bridge };

        let mut event_service_config = EventServiceConfig::new();
        event_service_config.set_flush(true);
        let mut delivery_config = DeliveryConfig::new();
        delivery_config.event_service_config = protobuf::MessageField::some(event_service_config);

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
                binder_transaction_filters: std::collections::HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: vec![ResolvedArgumentConfig {
                    delivery: ArgumentDeliveryConfig {
                        parameter_index: 2,
                        bundle_key: None,
                        atom_field_index: Some(1),
                    },
                    bpf_instruction: ResolvedInstruction {
                        location: ArgumentLocation::Register(0),
                        value_type: ValueType::VALUE_TYPE_STRING,
                        slot_index: 0,
                        path_length: 0,
                        field_offsets: [0; 3],
                    },
                }],
                generic_delivery_config: Some(delivery_config),
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 1000,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };

        let mut bytes_slot = CapturedBytes {
            variant: 1,
            encoding: 0,
            length_bytes: 5,
            element_count: 5,
            data: [0; 128],
        };
        let s = "hello";
        for (i, b) in s.bytes().enumerate() {
            bytes_slot.data[i] = b as _;
        }
        data.bytes_slots[0] = bytes_slot;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.atom_writer.written.len(), 0);
        Ok(())
    }

    #[test]
    fn generic_handler_routes_array_to_bridge_service() -> Result<()> {
        use crate::bpf_handler::dynamic_instrumentation_payload::DynamicInstrumentationPayloadId;
        use crate::config_resolver::{
            ExecutableMethodFileOffsets, MethodDescriptor, ResolvedArgumentConfig,
            ResolvedInstruction,
        };
        use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Value::Value as AidlValue;
        use uprobestats_proto::config::uprobestats_config::task::{
            DeliveryConfig, EventServiceConfig,
        };

        let atom_writer = TestAtomWriter::<UnstructuredAtom>::default();
        let mut mock_bridge = MockIUprobeStatsBridgeService::new();

        let expected_bytes = vec![1, 2, 3, 4, 5];
        let expected_bytes_clone = expected_bytes.clone();

        mock_bridge
            .expect_enqueueEvent()
            .withf(move |event, flush| {
                if !*flush {
                    return false;
                }
                if event.uid != 1000 {
                    return false;
                }
                if event.payloadId != DynamicInstrumentationPayloadId::GenericMethodCallV1 as i32 {
                    return false;
                }
                if event.payload.len() != 4 {
                    return false;
                }

                let check_str = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: &str| {
                    entry.key == key && matches!(&entry.value, AidlValue::StringValue(s) if s == val)
                };
                let check_int = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: i32| {
                    entry.key == key && matches!(&entry.value, AidlValue::IntValue(v) if *v == val)
                };
                let check_bytes = |entry: &uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::Entry::Entry, key: &str, val: &[u8]| {
                    entry.key == key && matches!(&entry.value, AidlValue::BytesValue(b) if b == val)
                };

                check_str(&event.payload[0], "CLASS_NAME", "class")
                    && check_str(&event.payload[1], "METHOD_NAME", "method")
                    && check_int(&event.payload[2], "POSITION", 2)
                    && check_bytes(&event.payload[3], "VALUE", &expected_bytes_clone)
            })
            .returning(|_, _| Ok(()))
            .once();

        let test_bridge = TestUprobeStatsBridgeService { mock: Arc::new(Mutex::new(mock_bridge)) };
        let mut handler = GenericCallResultHandler { atom_writer, bridge_service: test_bridge };

        let mut event_service_config = EventServiceConfig::new();
        event_service_config.set_flush(true);
        let mut delivery_config = DeliveryConfig::new();
        delivery_config.event_service_config = protobuf::MessageField::some(event_service_config);

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(0),
            resolved_process: ResolvedProcess { pid: 0, uid: 0, name: "".to_string() },
            resolved_probes: vec![ResolvedProbe {
                method_descriptor: MethodDescriptor {
                    fully_qualified_class_name: "class".to_string(),
                    method_name: "method".to_string(),
                    fully_qualified_parameters: vec![],
                },
                offsets: ExecutableMethodFileOffsets::default(),
                bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
                binder_transaction_filters: std::collections::HashMap::new(),
                aidl_method_mapping: None,
                resolved_arguments: vec![ResolvedArgumentConfig {
                    delivery: ArgumentDeliveryConfig {
                        parameter_index: 2,
                        bundle_key: None,
                        atom_field_index: Some(1),
                    },
                    bpf_instruction: ResolvedInstruction {
                        location: ArgumentLocation::Register(0),
                        value_type: ValueType::VALUE_TYPE_ARRAY,
                        slot_index: 0,
                        path_length: 0,
                        field_offsets: [0; 3],
                    },
                }],
                generic_delivery_config: Some(delivery_config),
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 1000,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };

        let mut bytes_slot = CapturedBytes {
            variant: 2, // 2 = Java Array
            encoding: 0,
            length_bytes: 5,
            element_count: 5,
            data: [0; 128],
        };
        for (i, &b) in expected_bytes.iter().enumerate() {
            bytes_slot.data[i] = b as _;
        }
        data.bytes_slots[0] = bytes_slot;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.atom_writer.written.len(), 0);
        Ok(())
    }

    #[test]
    fn build_statsd_atom_orders_calling_uid_and_arguments() -> Result<()> {
        use crate::config_resolver::{
            ArgumentDeliveryConfig, ArgumentLocation, ExecutableMethodFileOffsets,
            MethodDescriptor, ResolvedArgumentConfig, ResolvedInstruction,
        };
        use uprobestats_proto::config::uprobestats_config::task::StatsdConfig;

        let mut statsd_config = StatsdConfig::new();
        statsd_config.set_atom_id(999);
        statsd_config.set_calling_uid_atom_field_index(1);

        let probe = ResolvedProbe {
            method_descriptor: MethodDescriptor {
                fully_qualified_class_name: "TestClass".to_string(),
                method_name: "testMethod".to_string(),
                fully_qualified_parameters: vec![],
            },
            offsets: ExecutableMethodFileOffsets::default(),
            bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
            binder_transaction_filters: std::collections::HashMap::new(),
            aidl_method_mapping: None,
            resolved_arguments: vec![
                ResolvedArgumentConfig {
                    delivery: ArgumentDeliveryConfig {
                        parameter_index: 1,
                        bundle_key: None,
                        atom_field_index: Some(2),
                    },
                    bpf_instruction: ResolvedInstruction {
                        location: ArgumentLocation::Register(0),
                        value_type: ValueType::VALUE_TYPE_INT32,
                        slot_index: 0,
                        path_length: 0,
                        field_offsets: [0; 3],
                    },
                },
                ResolvedArgumentConfig {
                    delivery: ArgumentDeliveryConfig {
                        parameter_index: 2,
                        bundle_key: None,
                        atom_field_index: Some(3),
                    },
                    bpf_instruction: ResolvedInstruction {
                        location: ArgumentLocation::Register(1),
                        value_type: ValueType::VALUE_TYPE_STRING,
                        slot_index: 0,
                        path_length: 0,
                        field_offsets: [0; 3],
                    },
                },
            ],
            generic_delivery_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 1000,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };
        data.primitive_slots[0] = 42;

        let mut bytes_slot = CapturedBytes {
            variant: 1,
            encoding: 0,
            length_bytes: 4,
            element_count: 4,
            data: [0; 128],
        };
        for (i, &b) in b"test".iter().enumerate() {
            bytes_slot.data[i] = b as i8;
        }
        data.bytes_slots[0] = bytes_slot;

        let atom = build_statsd_atom(&probe, &statsd_config, &data)?.expect("atom should be built");
        assert_eq!(atom.atom_id, 999);
        assert_eq!(
            atom.fields,
            vec![
                Field::new(Value::Int32(1000)),
                Field::new(Value::Int32(42)),
                Field::new(Value::String("test".to_string())),
            ]
        );
        Ok(())
    }

    #[test]
    fn build_bridge_event_payload_constructs_generic_payload() -> Result<()> {
        use crate::config_resolver::{
            ArgumentDeliveryConfig, ArgumentLocation, ExecutableMethodFileOffsets,
            MethodDescriptor, ResolvedArgumentConfig, ResolvedInstruction,
        };

        let probe = ResolvedProbe {
            method_descriptor: MethodDescriptor {
                fully_qualified_class_name: "com.example.Service".to_string(),
                method_name: "doAction".to_string(),
                fully_qualified_parameters: vec![],
            },
            offsets: ExecutableMethodFileOffsets::default(),
            bpf_program: BpfProgram::GenericInstrumentationV2CallDetail,
            binder_transaction_filters: std::collections::HashMap::new(),
            aidl_method_mapping: None,
            resolved_arguments: vec![ResolvedArgumentConfig {
                delivery: ArgumentDeliveryConfig {
                    parameter_index: 1,
                    bundle_key: None,
                    atom_field_index: None,
                },
                bpf_instruction: ResolvedInstruction {
                    location: ArgumentLocation::Register(0),
                    value_type: ValueType::VALUE_TYPE_BOOL,
                    slot_index: 0,
                    path_length: 0,
                    field_offsets: [0; 3],
                },
            }],
            generic_delivery_config: None,
        };

        let mut data = GenericCallResult {
            pc: 0,
            method_id: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 2000,
            _padding: 0,
            primitive_slots: [0; 6],
            bytes_slots: empty_bytes_slots(),
        };
        data.primitive_slots[0] = 1; // true

        let payload = build_bridge_event_payload(&probe, &data)?;
        match payload {
            DynamicInstrumentationPayload::GenericMethodCallV1 {
                class_name,
                method_name,
                arguments,
            } => {
                assert_eq!(class_name, "com.example.Service");
                assert_eq!(method_name, "doAction");
                assert_eq!(arguments.len(), 1);
                assert_eq!(arguments[0].position, 1);
                assert!(matches!(arguments[0].value, AidlValue::BoolValue(true)));
            }
            _ => panic!("Expected GenericMethodCallV1 payload"),
        }
        Ok(())
    }
}
