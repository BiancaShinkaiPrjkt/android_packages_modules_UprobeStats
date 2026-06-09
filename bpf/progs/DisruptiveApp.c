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

#include <errno.h>
#include <uprobestats_framework_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} BindServiceLocked_output_buf SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} ComponentEnabledSetting_output_buf SEC(".maps");

const long kBindAllowBackgroundActivityStartsFlag = 0x100000;

SEC("uprobe/bind_service_locked")
int uprobe_bind_service_locked(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  uint64_t cookie = bpf_get_attach_cookie(ctx);
  bool is_jit = is_jit_probe(cookie);
  uint32_t stub_size = is_jit ? getArg64(ctx, 0).val : 0;

  struct BindServiceLocked* output = bpf_ringbuf_reserve(
      &BindServiceLocked_output_buf, sizeof(struct BindServiceLocked), 0);
  if (output == NULL) return 1;
  __builtin_memset(output, 0, sizeof(*output));

  ptrResult intentRes = getArgCompressedRef(ctx, 4);
  if (intentRes.error < 0) {
    output->error_code = intentRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), arg 7 (flags) fits in register 7.
  u64Result bindFlagsRes = getArg64(ctx, 7);
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), arg 7 (flags) spills to the stack.
  // Preceding 6 arguments (including 'this') take 4 bytes each (6 * 4 = 24
  // bytes). ART frame offset: 8 (Method*) + 24 = 32.
  u64Result bindFlagsRes = readArtStack64(ctx, 32);
#else
  u64Result bindFlagsRes = {.error = -1};
#endif

  if (bindFlagsRes.error < 0) {
    output->error_code = bindFlagsRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  // On both ARM64 and x86_64, callingPackage (arg 11) spills to the stack.
  // Preceding 12 arguments (including 'this') take 4 bytes each, except flags
  // which takes 8 bytes (11 * 4 + 8 = 52 bytes). ART frame offset: 8 (Method*)
  // + 52 = 60.
  ptrResult callingPkgRes = readArtStackCompressedRef(ctx, 60 + stub_size);
  if (callingPkgRes.error < 0) {
    output->error_code = callingPkgRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  void* intentPtr = intentRes.ptr;
  long bindFlags = bindFlagsRes.val;
  void* callingPkgPtr = callingPkgRes.ptr;

  bool hasBalFlag = (bindFlags & kBindAllowBackgroundActivityStartsFlag) != 0;

  if (!hasBalFlag) {
    bpf_ringbuf_discard(output, 0);
    return 0;
  }

  output->error_code = 0;
  output->bind_flags = bindFlags;

  ptrResult compRes = readIntentComponent(intentPtr);
  if (compRes.error < 0) {
    output->error_code = compRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }
  void* compPtr = compRes.ptr;

  int ret =
      readComponentPackage(compPtr, 64, &output->intent_component_name_package);
  if (ret < 0) {
    output->error_code = ret;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  ret = readComponentClass(compPtr, 64, &output->intent_component_name_class);
  if (ret < 0) {
    output->error_code = ret;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  ret = readJavaStringAsBytes(callingPkgPtr, 64, &output->calling_package);
  if (ret < 0) {
    output->error_code = ret;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  int retPkg = readIntentPackageAsBytes(intentPtr, MAX_STRING_LENGTH, &output->intent_package);
  if (retPkg < 0 && retPkg != -EFAULT) {
    output->error_code = retPkg;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  int retAction = readIntentActionAsBytes(intentPtr, MAX_STRING_LENGTH, &output->intent_action);
  if (retAction < 0 && retAction != -EFAULT) {
    output->error_code = retAction;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/set_component_enabled_setting")
int uprobe_set_component_enabled_setting(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  (void)ctx;
  struct ComponentEnabledSetting* output =
      bpf_ringbuf_reserve(&ComponentEnabledSetting_output_buf,
                          sizeof(struct ComponentEnabledSetting), 0);
  if (output == NULL) return 1;
  __builtin_memset(output, 0, sizeof(*output));

  u64Result stateRes = getArg64(ctx, 3);
  if (stateRes.error < 0) {
    output->error_code = stateRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  ptrResult componentNameRes = getArgCompressedRef(ctx, 2);
  if (componentNameRes.error < 0) {
    output->error_code = componentNameRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

#if defined(__TARGET_ARCH_arm64)
  // On ARM64 (8 argument registers), arg 4 (callingPackage) fits in register 6.
  ptrResult callingPkgRes = getArgCompressedRef(ctx, 6);
#elif defined(__TARGET_ARCH_x86)
  // On x86_64 (6 argument registers), arg 4 (callingPackage) spills to the
  // stack. Preceding 5 arguments (including 'this') take 4 bytes each (5 * 4 =
  // 20 bytes). ART frame offset: 8 (Method*) + 20 = 28.
  ptrResult callingPkgRes = readArtStackCompressedRef(ctx, 28);
#else
  ptrResult callingPkgRes = {.error = -1};
#endif

  if (callingPkgRes.error < 0) {
    output->error_code = callingPkgRes.error;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  output->new_state = (int)stateRes.val;
  void* componentNamePtr = componentNameRes.ptr;
  void* callingPkgPtr = callingPkgRes.ptr;

  int retSet = readComponentPackage(componentNamePtr, 64, &output->package_name);
  if (retSet < 0) {
    output->error_code = retSet;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  retSet = readComponentClass(componentNamePtr, 64, &output->class_name);
  if (retSet < 0) {
    output->error_code = retSet;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  retSet = readJavaStringAsBytes(callingPkgPtr, 64, &output->calling_package_name);
  if (retSet < 0) {
    output->error_code = retSet;
    bpf_ringbuf_submit(output, 0);
    return 0;
  }

  bpf_ringbuf_submit(output, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";
