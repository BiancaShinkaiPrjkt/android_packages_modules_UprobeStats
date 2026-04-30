/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::bpf_handler::Handler;
use crate::bpf_types::{BpfMap, BpfProgram};
use crate::config_resolver::ResolvedTask;
use anyhow::Result;
use log::debug;
use uprobestats_bpf_structs::NfcTransceiveData;

/// Handler for Nfc transceive events.
#[derive(Default)]
pub struct NfcTransceiveHandler<A> {
    writer: A,
}

/// Extracts the AID from a SELECT AID command APDU.
/// Returns Some(aid_bytes) if it's a valid SELECT AID command, None otherwise.
///
/// Note: This implementation supports both short Lc fields (up to 255 bytes)
/// and extended Lc fields (up to 65535 bytes) as defined in the ISO 7816-4 standard.
fn extract_aid(apdu: &[u8]) -> Option<&[u8]> {
    // A standard SELECT by AID command must be at least 5 bytes: CLA, INS, P1, P2, Lc
    if apdu.len() < 5 {
        return None;
    }

    // CLA = 0x00, INS = 0xA4, P1 = 0x04
    if apdu[0] != 0x00 || apdu[1] != 0xA4 || apdu[2] != 0x04 {
        return None;
    }

    if apdu[4] == 0x00 {
        // Extended Lc field
        if apdu.len() < 7 {
            return None; // Need at least 7 bytes to read extended length
        }
        let lc = ((apdu[5] as usize) << 8) | (apdu[6] as usize);
        if apdu.len() < 7 + lc {
            return None;
        }
        Some(&apdu[7..7 + lc])
    } else {
        // Short Lc field
        let lc = apdu[4] as usize;
        if apdu.len() < 5 + lc {
            return None;
        }
        Some(&apdu[5..5 + lc])
    }
}

// SAFETY: `NfcTransceiveData` is a struct defined in the given `MAP_PATH`, and is guaranteed to match the
// layout of the corresponding C struct.
unsafe impl<A> Handler for NfcTransceiveHandler<A>
where
    A: crate::atom::AtomWriter<crate::atom::CodegenAtom>,
{
    const MAP: BpfMap = BpfMap::NfcTransceiveOutputBuf;
    const PROG: Option<BpfProgram> = Some(BpfProgram::NfcTransceive);
    type T = NfcTransceiveData;

    fn on_item(&mut self, _task: &ResolvedTask, item: &NfcTransceiveData) -> Result<()> {
        let payload_len = (item.payload_len as usize).min(item.payload.len());
        let payload = &item.payload[..payload_len];

        let Some(aid) = extract_aid(payload) else {
            return Ok(());
        };

        let aid_str = aid.iter().map(|b| format!("{:02X}", b)).collect::<String>();
        debug!(
            "NfcTransceiveHandler: reporting AID: {} for UID: {}",
            aid_str.clone(),
            item.calling_uid
        );
        self.writer.write(crate::atom::CodegenAtom::NfcTransceiveSelectAidReported {
            uid: item.calling_uid,
            aid: aid_str,
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_resolver::ResolvedProcess;
    use std::collections::HashSet;
    use std::time::Duration;
    use uprobestats_bpf_structs::K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN;

    #[test]
    fn test_extract_aid_valid() {
        let visa_aid = vec![0xA0, 0x00, 0x00, 0x00, 0x03];
        let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        apdu.extend(&visa_aid);

        assert_eq!(extract_aid(&apdu), Some(visa_aid.as_slice()));
    }

    #[test]
    fn test_extract_aid_too_short() {
        let apdu = vec![0x00, 0xA4, 0x04, 0x00];
        assert_eq!(extract_aid(&apdu), None);
    }

    #[test]
    fn test_extract_aid_wrong_header() {
        let apdu = vec![0x00, 0xA4, 0x00, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x00, 0x03];
        assert_eq!(extract_aid(&apdu), None);
    }

    #[test]
    fn test_extract_aid_truncated_payload() {
        let apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00];
        assert_eq!(extract_aid(&apdu), None);
    }

    #[test]
    fn test_extract_aid_extended_lc_valid() {
        let visa_aid = vec![0xA0, 0x00, 0x00, 0x00, 0x03];
        let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x05];
        apdu.extend(&visa_aid);

        assert_eq!(extract_aid(&apdu), Some(visa_aid.as_slice()));
    }

    #[test]
    fn test_extract_aid_extended_lc_too_short() {
        let apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x00, 0x00];
        assert_eq!(extract_aid(&apdu), None);
    }

    #[test]
    fn test_extract_aid_extended_lc_truncated_payload() {
        let apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x05, 0xA0, 0x00];
        assert_eq!(extract_aid(&apdu), None);
    }

    #[test]
    fn test_handler_on_item_match() {
        let mut handler: NfcTransceiveHandler<
            crate::atom::test::TestAtomWriter<crate::atom::CodegenAtom>,
        > = NfcTransceiveHandler::default();
        let visa_aid = vec![0xA0, 0x00, 0x00, 0x00, 0x03];
        let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        apdu.extend(&visa_aid);

        let mut payload = [0u8; K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN as usize];
        payload[..apdu.len()].copy_from_slice(&apdu);

        let item = NfcTransceiveData {
            calling_uid: 10001,
            native_handle: 1,
            raw: false,
            payload_len: apdu.len() as u32,
            payload,
        };

        let task = ResolvedTask {
            id: 1,
            duration: Duration::from_secs(10),
            resolved_process: ResolvedProcess { pid: 123, uid: 456, name: "test".to_string() },
            bpf_maps: HashSet::new(),
            statsd_logging_config: None,
            resolved_probes: Vec::new(),
        };
        assert!(handler.on_item(&task, &item).is_ok());
    }
}
