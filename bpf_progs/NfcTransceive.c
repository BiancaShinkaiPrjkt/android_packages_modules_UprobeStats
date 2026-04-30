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

#include <bpf_helpers.h>
#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <uprobestats_bpf_fns.h>
#include <uprobestats_bpf_structs.h>

const int kBinderDescriptorOffset = 8;
const char kNfcTagInterfaceDescriptor[MAX_STRING_LENGTH] = "android.nfc.INfcTag";
const int kTransceiveTransactionCode = 6;

DEFINE_BPF_MAP_EXT(tid_to_uid, HASH, uint32_t, int, 1024, AID_UPROBESTATS,
                   AID_UPROBESTATS, 0600, "", "", PRIVATE, BPFLOADER_MIN_VER,
                   BPFLOADER_MAX_VER, LOAD_ON_ENG, LOAD_ON_USER,
                   LOAD_ON_USERDEBUG);

DEFINE_BPF_RINGBUF_EXT(nfc_output_buf, struct NfcTransceiveData, 16 * 1024,
                       AID_UPROBESTATS, AID_UPROBESTATS, 0600, "", "", PRIVATE,
                       BPFLOADER_MIN_VER, BPFLOADER_MAX_VER, LOAD_ON_ENG,
                       LOAD_ON_USER, LOAD_ON_USERDEBUG);

// Instrumenting Binder.execTransactInternal
DEFINE_BPF_PROG("uprobe/binder_exec_transact_internal", AID_UPROBESTATS,
                AID_UPROBESTATS, BPF_KPROBE11)
(struct pt_regs *ctx) {
  if (ctx->regs[2] != kTransceiveTransactionCode)
    return 0;

  void *this_binder_ptr = (void *)ctx->regs[1];
  void *descriptor_ptr = NULL;
  bpf_probe_read_user(&descriptor_ptr, 4,
                      this_binder_ptr + kBinderDescriptorOffset);
  char interface_descriptor[MAX_STRING_LENGTH] = {0};
  recordString(descriptor_ptr, MAX_STRING_LENGTH, interface_descriptor);

  if (strcmp(interface_descriptor, kNfcTagInterfaceDescriptor) != 0)
    return 0;

  uint32_t tid = bpf_get_current_pid_tgid();
  int uid = ctx->regs[6];
  bpf_tid_to_uid_update_elem(&tid, &uid, BPF_ANY);

  return 0;
}

// Instrumenting NfcService$TagService.transceive
DEFINE_BPF_PROG("uprobe/nfc_transceive", AID_UPROBESTATS, AID_UPROBESTATS,
                BPF_KPROBE4)
(struct pt_regs *ctx) {
  uint32_t tid = bpf_get_current_pid_tgid();
  int *uid_ptr = bpf_tid_to_uid_lookup_elem(&tid);
  if (uid_ptr == NULL)
    return 0;
  // Delete the entry immediately, since any new call to transceive will
  // re-add an entry for this tid, and we don't want to retain some old entry
  // in case something goes wrong after this point.
  bpf_tid_to_uid_delete_elem(&tid);

  struct NfcTransceiveData* output = bpf_nfc_output_buf_reserve();
  if (output == NULL) {
    return 1;
  }

  output->calling_uid = *uid_ptr;

  // byte[] data is the 2nd argument (regs[3])
  uint8_t *data_array_ptr = (uint8_t *)ctx->regs[3];
  if (data_array_ptr != NULL) {
    uint32_t len;
    // Offset 8 in PrimitiveArray is length
    bpf_probe_read_user(&len, sizeof(len), data_array_ptr + 8);
    output->payload_len = len > K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN
                              ? K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN
                              : len;
    // Data starts at offset 12
    bpf_probe_read_user(output->payload, output->payload_len, data_array_ptr + 12);
  } else {
    output->payload_len = 0;
  }

  bpf_nfc_output_buf_submit(output);

  return 0;
}

LICENSE("GPL");
