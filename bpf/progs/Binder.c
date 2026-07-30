/*
 * Copyright 2025 The Android Open Source Project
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

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 5000);
  __type(key, struct BinderInterfaceBpfMapKey);
  __type(value, struct BinderCodesBpfMapValue);
} interfaces SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} output_buf SEC(".maps");

SEC("uprobe/exec_transact_internal")
int uprobe_exec_transact_internal(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  ptrResult thisBinderRes = getArgCompressedRef(ctx, 1);
  if (thisBinderRes.error < 0 || thisBinderRes.ptr == NULL) return 0;
  void* thisBinderPtr = thisBinderRes.ptr;

  ptrResult descriptorRes = readCompressedRef(
      (void*)((uintptr_t)thisBinderPtr + kBinderDescriptorOffset));
  if (descriptorRes.error < 0) return 0;
  void* descriptorPtr = descriptorRes.ptr;
  struct BinderInterfaceBpfMapKey key = {};
  readString(descriptorPtr, MAX_STRING_LENGTH, key.interface_descriptor);

  struct BinderCodesBpfMapValue* value = bpf_map_lookup_elem(&interfaces, &key);
  if (value == NULL) return 0;

  u64Result codeRes = getArg64(ctx, 2);
  if (codeRes.error < 0) return 0;
  unsigned long code = codeRes.val;

  for (int i = 0; i < MAX_BINDER_CODES_PER_INTERFACE; ++i) {
    if (value->codes[i] == 0) break;
    if (value->codes[i] != code) continue;

    struct BinderTransaction* output =
        bpf_ringbuf_reserve(&output_buf, sizeof(*output), 0);
    if (output == NULL) return 1;

    memcpy(output->interface_descriptor, key.interface_descriptor,
           sizeof(key.interface_descriptor));
    u64Result uidRes = getArg64(ctx, 6);
    if (uidRes.error < 0) {
      bpf_ringbuf_discard(output, 0);
      return 0;
    }
    output->calling_uid = (int)uidRes.val;
    output->code = code;
    output->timestamp_ns = bpf_ktime_get_ns();
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  return 0;
}

char _license[] SEC("license") = "GPL";
