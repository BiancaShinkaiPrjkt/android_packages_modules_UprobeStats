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

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} set_uid_temp_allowlist_state_records SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} update_device_idle_temp_allowlist_records SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096 * 16);
} process_change_output_buf SEC(".maps");

SEC("uprobe/set_uid_temp_allowlist_state")
int uprobe_set_uid_temp_allowlist_state(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct SetUidTempAllowlistStateRecord* output = bpf_ringbuf_reserve(
      &set_uid_temp_allowlist_state_records, sizeof(*output), 0);
  if (output == NULL) return 1;

  u64Result uidRes = getArg64(ctx, 2);
  u64Result allowlistRes = getArg64(ctx, 3);

  if (uidRes.error < 0 || allowlistRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  output->uid = uidRes.val;
  output->onAllowlist = allowlistRes.val;

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/update_device_idle_temp_allowlist")
int uprobe_update_device_idle_temp_allowlist(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  uint64_t cookie = bpf_get_attach_cookie(ctx);
  bool is_jit = is_jit_probe(cookie);
  uint32_t stub_size = is_jit ? getArg64(ctx, 0).val : 0;

  struct UpdateDeviceIdleTempAllowlistRecord* output = bpf_ringbuf_reserve(
      &update_device_idle_temp_allowlist_records, sizeof(*output), 0);
  if (output == NULL) return 1;

  u64Result targetRes = getArg64(ctx, 3);
  u64Result addingRes = getArg64(ctx, 4);
  u64Result durationRes = getArg64(ctx, 5);

  if (targetRes.error < 0 || addingRes.error < 0 || durationRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  output->changing_uid = (int)targetRes.val;
  output->adding = addingRes.val;
  output->duration_ms = durationRes.val;

  // CONTAINER DIVERGENCE RATIONALE (u64Result vs i32Result):
  // When extracting 32-bit primitives (like int or boolean), the return type diverges
  // between getArg64 on ARM64 (u64Result) and readArtStack32 on x86_64 (i32Result).
  // This is necessary for memory safety: getArg64 grabs a full 64-bit CPU register,
  // whereas readArtStack32 must strictly read only the 4-byte stack slot allocated
  // by ART to prevent consuming adjacent stack garbage or triggering -EFAULT boundary violations.
#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), arg 4 (type) fits in register 6, arg 5
  // (reasonCode) in register 7.
  u64Result typeRes = getArg64(ctx, 6);
  u64Result reasonRes = getArg64(ctx, 7);
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), arg 4 (type) and arg 5 (reasonCode) spill
  // to the stack. Preceding 4 arguments (including 'this') take 4 bytes each,
  // except durationMs which takes 8 bytes (4 * 4 + 8 = 24 bytes). ART frame
  // offset for type: 8 (Method*) + 24 = 32. ART frame offset for reasonCode: 8
  // (Method*) + 24 + 4 (type) = 36.
  i32Result typeRes = readArtStack32(ctx, 32);
  i32Result reasonRes = readArtStack32(ctx, 36);
#else
  i32Result typeRes = {.error = -1};
  i32Result reasonRes = {.error = -1};
#endif

  // On both ARM64 and x86_64, callingUid (arg 7) spills to the stack.
  // Preceding 7 arguments take 4 bytes each, except durationMs which takes 8
  // bytes (6 * 4 + 8 = 32 bytes). ART frame offset for callingUid: 8 (Method*)
  // + 32 + 4 (reason) = 44.
  i32Result callingUidRes = readArtStack32(ctx, 44 + stub_size);

  if (typeRes.error < 0 || reasonRes.error < 0 || callingUidRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  output->type = typeRes.val;
  output->reason_code = reasonRes.val;
  output->calling_uid = callingUidRes.val;

  // On both ARM64 and x86_64, reason (arg 6) spills to the stack.
  // Preceding 6 arguments take 4 bytes each, except durationMs which takes 8
  // bytes (5 * 4 + 8 = 28 bytes). ART frame offset for reason: 8 (Method*) + 28
  // + 4 (reasonCode) = 40.
  readStringFromArtStack(ctx, MAX_STRING_LENGTH, 40 + stub_size, output->reason);

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/set_pid")
int uprobe_set_pid(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct ProcessChange* output =
      bpf_ringbuf_reserve(&process_change_output_buf, sizeof(*output), 0);
  if (output == NULL) return 1;

  u64Result pidRes = getArg64(ctx, 2);
  ptrResult thisRes = getArgCompressedRef(ctx, 1);

  if (pidRes.error < 0 || thisRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  output->pid = (int)pidRes.val;
  void* thisPtr = thisRes.ptr;

  int uidRet =
      bpf_probe_read_user(&output->uid, 4, (void*)((char*)thisPtr + 0xf4));
  if (uidRet < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  ptrResult nameRes = readCompressedRef((void*)((char*)thisPtr + 0xa0));
  if (nameRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  readString(nameRes.ptr, 256, output->process_name);

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/make_active")
int uprobe_make_active(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct ProcessChange* output =
      bpf_ringbuf_reserve(&process_change_output_buf, sizeof(*output), 0);
  if (output == NULL) return 1;

  ptrResult thisRes = getArgCompressedRef(ctx, 1);
  if (thisRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  void* thisPtr = thisRes.ptr;

  int pidRet =
      bpf_probe_read_user(&output->pid, 4, (void*)((char*)thisPtr + 0xe4));
  int uidRet =
      bpf_probe_read_user(&output->uid, 4, (void*)((char*)thisPtr + 0xf0));

  if (pidRet < 0 || uidRet < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  ptrResult nameRes = readCompressedRef((void*)((char*)thisPtr + 0xa0));
  if (nameRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  readString(nameRes.ptr, 256, output->process_name);

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/on_process_active")
int uprobe_on_process_active(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct ProcessChange* output =
      bpf_ringbuf_reserve(&process_change_output_buf, sizeof(*output), 0);
  if (output == NULL) return 1;

  ptrResult thisRes = getArgCompressedRef(ctx, 1);
  if (thisRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  void* thisPtr = thisRes.ptr;

  ptrResult recRes = readCompressedRef((void*)((char*)thisPtr + 0x8));
  if (recRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  void* processRecordPtr = recRes.ptr;

  int pidRet = bpf_probe_read_user(&output->pid, 4,
                                   (void*)((char*)processRecordPtr + 524));
  int uidRet = bpf_probe_read_user(&output->uid, 4,
                                   (void*)((char*)processRecordPtr + 532));

  if (pidRet < 0 || uidRet < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  ptrResult nameRes = readCompressedRef((void*)((char*)processRecordPtr + 52));
  if (nameRes.error < 0) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }
  readString(nameRes.ptr, 256, output->process_name);

  bpf_ringbuf_submit(output, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";
