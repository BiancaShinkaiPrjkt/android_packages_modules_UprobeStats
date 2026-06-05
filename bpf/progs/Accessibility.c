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

#include <errno.h>
#include <uprobestats_java_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} output_buf SEC(".maps");

SEC("uprobe/grant_runtime_permission")
int uprobe_grant_runtime_permission(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct AccessibilityEvent* output =
      bpf_ringbuf_reserve(&output_buf, sizeof(struct AccessibilityEvent), 0);
  if (output == NULL) return 1;

  output->error_code = 0;
  output->variant = 1;
  output->timestamp_ns = bpf_ktime_get_ns();

  int ret = readJavaStringArgAsBytes(ctx, 64, 2, &output->package_name);
  if (ret >= 0) {
    ret = readJavaStringArgAsBytes(ctx, 64, 3, &output->permission_name);
  }
  output->error_code = ret;

  bpf_ringbuf_submit(output, 0);
  return 0;
}

const int kBinderDescriptorOffset = 8;
const char kTargetInterfaceDescriptor[] =
    "android.accessibilityservice.IAccessibilityServiceConnection";

SEC("uprobe/dispatch_gesture")
int uprobe_dispatch_gesture(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  void* thisBinderPtr = getArgCompressedRef(ctx, 1).ptr;
  if (thisBinderPtr == NULL) return 0;

  ptrResult descriptorRes = readCompressedRef(
      (void*)((uintptr_t)thisBinderPtr + kBinderDescriptorOffset));
  if (descriptorRes.error < 0) return 0;
  void* descriptorPtr = descriptorRes.ptr;

  char interfaceDescriptor[64] = {0};
  readString(descriptorPtr, 64, interfaceDescriptor);

  if (bpf_strncmp(interfaceDescriptor, 64, kTargetInterfaceDescriptor) != 0) {
    return 0;
  }

  struct AccessibilityEvent* output =
      bpf_ringbuf_reserve(&output_buf, sizeof(struct AccessibilityEvent), 0);
  if (output == NULL) return 1;

  output->error_code = 0;
  output->variant = 2;
  output->timestamp_ns = bpf_ktime_get_ns();
  output->code = getArg64(ctx, 2).val;

  // CONTAINER DIVERGENCE RATIONALE (u64Result vs i32Result):
  // When extracting 32-bit primitives (like int or boolean), the return type diverges
  // between getArg64 on ARM64 (u64Result) and readArtStack32 on x86_64 (i32Result).
  // This is necessary for memory safety: getArg64 grabs a full 64-bit CPU register,
  // whereas readArtStack32 must strictly read only the 4-byte stack slot allocated
  // by ART to prevent consuming adjacent stack garbage or triggering -EFAULT boundary violations.
#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), arg 4 (callingUid) fits in register 6.
  output->uid = getArg64(ctx, 6).val;
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), arg 4 (callingUid) spills to the stack.
  // Preceding 5 arguments (including 'this') take 4 bytes each (5 * 4 = 20 bytes).
  // ART frame offset: 8 (Method*) + 20 = 28.
  output->uid = readArtStack32(ctx, 28).val;
#endif

  bpf_ringbuf_submit(output, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";
