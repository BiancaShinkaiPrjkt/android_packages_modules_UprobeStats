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
} output_buf SEC(".maps");

SEC("uprobe/acquire_wake_lock_internal")
int uprobe_acquire_wake_lock_internal(struct pt_regs *ctx) {
  if (should_filter_probe(ctx)) return 0;
  uint64_t cookie = bpf_get_attach_cookie(ctx);
  bool is_jit = is_jit_probe(cookie);
  uint32_t stub_size = is_jit ? getArg64(ctx, 0).val : 0;

  struct KeepAliveEvent *output =
      bpf_ringbuf_reserve(&output_buf, sizeof(*output), 0);
  if (output == NULL) {
    return 1;
  }

  output->variant = 1;
  output->timestamp_ns = bpf_ktime_get_ns();

  output->flags = (int32_t)getArg64(ctx, 4).val;

  int ret = 0;
  ret = readJavaStringArgAsBytes(ctx, MAX_STRING_LENGTH, 5, &output->tag);
  if (ret < 0)
    goto out;

#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), package_name (Index 6) fits in register X5 (PARM7).
  ret = readJavaStringArgAsBytes(ctx, MAX_STRING_LENGTH, 6, &output->package_name);
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), package_name (Index 6) spills to the stack.
  // Preceding it are: Method* (8 bytes) + 5 Java args (this, lock, displayId, flags, tag)
  // each taking a 4-byte slot in the packed ART frame (5 * 4 = 20 bytes).
  // ART frame offset: 8 + 20 = 28 bytes.
  ret = readJavaStringFromArtStackAsBytes(ctx, MAX_STRING_LENGTH, 28, &output->package_name);
#endif
  if (ret < 0)
    goto out;

  // TODO(b/496184391): Handle WorkSource to get the correct delegated uid.
  //
  // The <uid> argument is located at offset=40 in stack frame.
  // Calculated as: 8 (Method*) + 8 (preceding Java args) * 4 (each 4 bytes) = 40.
  // Since the offset is identical on both architectures due to packed 4-byte slots,
  // readArtStack32(ctx, 40) is portable (applying x86_64 return address bias automatically).
  output->uid = (int32_t)readArtStack32(ctx, 40 + stub_size).val;

  output->lock_address = (uint64_t)getArg64(ctx, 2).val;

out:
  output->error_code = ret;
  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/release_wake_lock_internal")
int uprobe_release_wake_lock_internal(struct pt_regs *ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct KeepAliveEvent *output =
      bpf_ringbuf_reserve(&output_buf, sizeof(*output), 0);
  if (output == NULL) {
    return 1;
  }

  output->variant = 2;
  output->timestamp_ns = bpf_ktime_get_ns();

  output->flags = (int32_t)getArg64(ctx, 3).val;

  // Other fields are not available in releaseWakeLockInternal args
  output->uid = 0;
  output->tag.encoding = 0;
  output->tag.length_bytes = 0;
  output->tag.original_char_count = 0;
  output->tag.data[0] = '\0';
  output->package_name.encoding = 0;
  output->package_name.length_bytes = 0;
  output->package_name.original_char_count = 0;
  output->package_name.data[0] = '\0';

  output->lock_address = (uint64_t)getArg64(ctx, 2).val;
  output->error_code = 0;

  bpf_ringbuf_submit(output, 0);

  return 0;
}

char _license[] SEC("license") = "GPL";