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

#include <uprobestats_java_helpers.h>

const int kBinderDescriptorOffset = 8;
const char kNfcTagInterfaceDescriptor[] = "android.nfc.INfcTag";
const int kTransceiveTransactionCode = 6;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, uint32_t);
  __type(value, int);
} tid_to_uid SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 16384);
} nfc_output_buf SEC(".maps");

// Instrumenting:
// boolean android.os.Binder.execTransactInternal(int code, long dataObj, long replyObj, int flags)
SEC("uprobe/binder_exec_transact_internal")
int uprobe_binder_exec_transact_internal(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  u64Result codeRes = getArg64(ctx, 2);
  if (codeRes.error < 0 || codeRes.val != kTransceiveTransactionCode) return 0;

  ptrResult thisBinderRes = getArgCompressedRef(ctx, 1);
  if (thisBinderRes.error < 0 || thisBinderRes.ptr == NULL) return 0;

  // Perform arithmetic addition explicitly on the integer scalar value to bypass
  // potential compiler pointer-aliasing ambiguities before resolving the final address pointer.
  void* descriptorAddr =
      (void*)((uintptr_t)thisBinderRes.ptr + kBinderDescriptorOffset);
  ptrResult descriptorRes = readCompressedRef(descriptorAddr);
  if (descriptorRes.error < 0) return 0;
  void* descriptorPtr = descriptorRes.ptr;

  char interfaceDescriptor[MAX_STRING_LENGTH] = {0};
  readString(descriptorPtr, MAX_STRING_LENGTH, interfaceDescriptor);

  if (strcmp(interfaceDescriptor, kNfcTagInterfaceDescriptor) != 0) return 0;

  uint32_t tid = bpf_get_current_pid_tgid();
  u64Result uidRes = getArg64(ctx, 6);
  if (uidRes.error < 0) return 0;
  int uid = (int)uidRes.val;
  bpf_map_update_elem(&tid_to_uid, &tid, &uid, BPF_ANY);

  return 0;
}

// Instrumenting:
// byte[] com.android.nfc.NfcService$TagService.transceive(
//     int nativeHandle, byte[] data, boolean raw)
SEC("uprobe/nfc_transceive")
int uprobe_nfc_transceive(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  uint32_t tid = bpf_get_current_pid_tgid();
  int* uidPtr = bpf_map_lookup_elem(&tid_to_uid, &tid);
  if (uidPtr == NULL) return 0;
  bpf_map_delete_elem(&tid_to_uid, &tid);

  struct NfcTransceiveData* output =
      bpf_ringbuf_reserve(&nfc_output_buf, sizeof(struct NfcTransceiveData), 0);
  if (output == NULL) {
    bpf_map_delete_elem(&tid_to_uid, &tid);
    return 1;
  }

  output->calling_uid = *uidPtr;

  ptrResult arrayRes = getArgCompressedRef(ctx, 3);
  if (arrayRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  // The target byte[] data payload resides at register position 3.
  int readRet = readByteArray(arrayRes.ptr, output->payload,
                              K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN,
                              &output->payload_len);
  if (readRet < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  bpf_ringbuf_submit(output, 0);

  return 0;
}

char _license[] SEC("license") = "GPL";
