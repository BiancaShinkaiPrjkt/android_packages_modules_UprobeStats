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

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} output_buf_aot SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} output_buf_jit SEC(".maps");

SEC("uprobe/update_device_idle_temp_allowlist")
int uprobe_update_device_idle_temp_allowlist(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) {
    bpf_printk("JETS_INVESTIGATE: Filtered JIT cross-talk in AOT BPF!");
    return 0;
  }
  bpf_printk("JETS_INVESTIGATE: Passed cookie filter in AOT BPF (ALLOW)");

  uint64_t cookie = bpf_get_attach_cookie(ctx);
  bool is_jit = is_jit_probe(cookie);
  uint32_t stub_size = is_jit ? getArg64(ctx, 0).val : 0;

  struct UpdateDeviceIdleTempAllowlistRecord* output =
      bpf_ringbuf_reserve(&output_buf_aot, sizeof(*output), 0);
  if (output == NULL) return 1;

  if (is_jit) {
    output->method_identifier = readArtStack64(ctx, 0).val;
  } else {
    output->method_identifier = PT_REGS_IP(ctx);
  }

  // Registers 3, 4, 5 always hold basic numerical args across x86 and Arm64 for
  // virtual calls
  output->changing_uid = getArg64(ctx, 3).val;
  output->adding = getArg64(ctx, 4).val;
  output->duration_ms = getArg64(ctx, 5).val;

  // CONTAINER DIVERGENCE RATIONALE (u64Result vs i32Result):
  // When extracting 32-bit primitives (like int or boolean), the return type diverges
  // between getArg64 on ARM64 (u64Result) and readArtStack32 on x86_64 (i32Result).
  // This is necessary for memory safety: getArg64 grabs a full 64-bit CPU register,
  // whereas readArtStack32 must strictly read only the 4-byte stack slot allocated
  // by ART to prevent consuming adjacent stack garbage or triggering -EFAULT boundary violations.
#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), arg 4 (type) fits in register 6, arg 5 (reasonCode) in register 7.
  output->type = getArg64(ctx, 6).val;
  output->reason_code = getArg64(ctx, 7).val;
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), arg 4 (type) and arg 5 (reasonCode) spill to the stack.
  // Preceding 4 arguments (including 'this') take 4 bytes each, except durationMs which takes 8 bytes (4 * 4 + 8 = 24 bytes).
  // ART frame offset for type: 8 (Method*) + 24 = 32.
  // ART frame offset for reasonCode: 8 (Method*) + 24 + 4 (type) = 36.
  output->type = readArtStack32(ctx, 32).val;
  output->reason_code = readArtStack32(ctx, 36).val;
#else
  output->type = 0;
  output->reason_code = 0;
#endif

  // On both ARM64 and x86_64, reason (arg 6) spills to the stack.
  // Preceding 6 arguments take 4 bytes each, except durationMs which takes 8 bytes (5 * 4 + 8 = 28 bytes).
  // ART frame offset for reason: 8 (Method*) + 28 + 4 (reasonCode) = 40.
  readStringFromArtStack(ctx, MAX_STRING_LENGTH, 40 + stub_size, output->reason);

  // On both ARM64 and x86_64, callingUid (arg 7) spills to the stack.
  // Preceding 7 arguments take 4 bytes each, except durationMs which takes 8 bytes (6 * 4 + 8 = 32 bytes).
  // ART frame offset for callingUid: 8 (Method*) + 32 + 4 (reason) = 44.
  output->calling_uid = readArtStack32(ctx, 44 + stub_size).val;

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/start_activity_as_user")
int uprobe_start_activity_as_user(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) {
    bpf_printk("JETS_DEBUG: Filtered multiplexed JIT trigger!");
    return 0;
  }
  bpf_printk("JETS_DEBUG: Passed uprobe cookie filter (ALLOW)");

  struct StartActivityAsUser* output =
      bpf_ringbuf_reserve(&output_buf_jit, sizeof(*output), 0);
  if (output == NULL) return 1;

  // The first entry in the stack frame is the method identifier.
  // On ARM64, getArtStackBias() is 0 w/ no return address pushed. On x86_64, bias +8 jumps over return address.
  output->method_identifier = readArtStack64(ctx, 0).val;

  // Fetch test payload from Arg 0
  u64Result arg0 = getArg64(ctx, 0);
  bpf_probe_read_user(&output->x0, sizeof(output->x0), (void*)arg0.val);

  // Calling package is the 2nd argument (aligned to register index 3 in JIT frames).
  readString(getArgCompressedRef(ctx, 3).ptr, MAX_STRING_LENGTH,
             output->calling_package);

  // JIT frame traversal is arch-independent once calculated.
  uint8_t* sf = getJitMethodStackFrame(ctx);
  if (sf != NULL) {
    bpf_probe_read_user(&output->request_code, sizeof(output->request_code),
                        sf + 40);
    bpf_probe_read_user(&output->start_flags, sizeof(output->start_flags),
                        sf + 44);
    bpf_probe_read_user(&output->user_id, sizeof(output->user_id), sf + 56);
    bpf_probe_read_user(&output->validate_incoming_user,
                        sizeof(output->validate_incoming_user), sf + 60);
  }

  bpf_ringbuf_submit(output, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";