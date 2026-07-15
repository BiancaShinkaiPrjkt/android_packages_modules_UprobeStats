use crate::{
    atom::{AtomWriter, Field, UnstructuredAtom, Value},
    bpf_handler::Handler,
    bpf_types::{BpfMap, BpfProgram},
    config_resolver::ResolvedTask,
};
use anyhow::{Result, anyhow, bail};
use log::{debug, error, trace};
use uprobestats_bpf_structs::{CallResult, CallTimestamp, GenericCallResult};
use uprobestats_proto::config::uprobestats_config::task::ValueType;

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
pub struct GenericCallResultHandler<A> {
    writer: A,
}

// SAFETY: `GenericCallResult` is a struct defined in the given `MAP.path()`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A: AtomWriter<UnstructuredAtom>> Handler for GenericCallResultHandler<A> {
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

        let Some(ref delivery_config) = task.generic_delivery_config else {
            return Ok(());
        };
        let Some(statsd_config) = delivery_config.statsd_config.as_ref() else {
            return Ok(());
        };
        let Some(atom_id) = statsd_config.atom_id else {
            return Ok(());
        };

        // TODO(b/534332656): This unconditionally grabs `task.resolved_probes.first()`, causing argument
        // slot misdecoding or invalid telemetry if a task has multiple probes attached and any probe other
        // than the first one triggers. Once `method_id` is added to `GenericCallResult` and
        // `generic_delivery_config` is moved to `ResolvedProbe`, replace `.first()` with exact method ID
        // correlation:
        // `let Some(probe) = task.resolved_probes.iter().find(|p| p.offsets.method_identifier() == data.method_id)`
        let Some(probe) = task.resolved_probes.first() else {
            return Ok(());
        };

        let mut fields = Vec::new();
        let mut sorted_mappings: Vec<_> = probe
            .resolved_arguments
            .iter()
            .filter(|m| m.delivery.atom_field_index.is_some())
            .cloned()
            .collect();
        sorted_mappings.sort_by_key(|m| m.delivery.atom_field_index.unwrap());

        for mapping in sorted_mappings {
            let slot = mapping.bpf_instruction.slot_index as usize;
            let raw_value = *data
                .primitive_slots
                .get(slot)
                .ok_or_else(|| anyhow!("Invalid slot index: {}", slot))?;

            let field_value = match mapping.bpf_instruction.value_type {
                ValueType::VALUE_TYPE_BOOL => Value::Bool(raw_value != 0),
                ValueType::VALUE_TYPE_INT32
                | ValueType::VALUE_TYPE_BYTE
                | ValueType::VALUE_TYPE_SHORT
                | ValueType::VALUE_TYPE_CHAR => Value::Int32(
                    raw_value.try_into().expect("raw_value for Int32 mapping does not fit in i32"),
                ),
                ValueType::VALUE_TYPE_INT64 => Value::Int64(
                    raw_value.try_into().expect("raw_value for Int64 mapping does not fit in i64"),
                ),
                _ => {
                    bail!(
                        "Unsupported value type in mapping: {:?}",
                        mapping.bpf_instruction.value_type
                    );
                }
            };
            fields.push(Field::new(field_value));
        }

        let atom = UnstructuredAtom { atom_id: atom_id.try_into()?, fields };
        self.writer.write(atom);
        debug!("successfully wrote atom id: {atom_id}");

        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        atom::{Field, UnstructuredAtom, Value, test::TestAtomWriter},
        config_resolver::{ResolvedProbe, ResolvedProcess, ResolvedTask},
    };
    use anyhow::Result;
    use std::collections::HashSet;
    use std::time::Duration;
    use uprobestats_proto::config::uprobestats_config::task::StatsdLoggingConfig;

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
            generic_delivery_config: None,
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
            generic_delivery_config: None,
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
        let mut handler = GenericCallResultHandler { writer: atom_writer };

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
            }],
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
            generic_delivery_config: Some(delivery_config),
        };

        let mut data = GenericCallResult {
            pc: 0,
            error_code: 0,
            error_context: 0,
            calling_uid: 0,
            _padding: 0,
            primitive_slots: [0; 6],
            // SAFETY: In this unit test, we use zeroed() as a concise shorthand to zero-initialize
            // solely the `bytes_slots` field. CapturedBytes contains only plain numeric primitives
            // and char arrays (POD) with no references or non-zero invariants.
            bytes_slots: unsafe { std::mem::zeroed() },
        };
        data.primitive_slots[0] = 100;
        data.primitive_slots[1] = 200;

        handler.on_item(&task, &data)?;

        assert_eq!(handler.writer.written.len(), 1);
        let atom = &handler.writer.written[0];
        assert_eq!(atom.atom_id, 123);
        assert_eq!(
            atom.fields,
            vec![Field::new(Value::Int64(200)), Field::new(Value::Int32(100)),]
        );
        Ok(())
    }
}
