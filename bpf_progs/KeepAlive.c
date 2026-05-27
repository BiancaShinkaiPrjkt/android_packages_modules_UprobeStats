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

#include <bpf_helpers.h>
#include <linux/bpf.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <uprobestats_bpf_fns.h>
#include <uprobestats_bpf_structs.h>
#include <uprobestats_string_helpers.h>

DEFINE_BPF_RINGBUF_EXT(output_buf, struct KeepAliveEvent, 4096, AID_UPROBESTATS,
                       AID_UPROBESTATS, 0600, "", "", PRIVATE,
                       BPFLOADER_MIN_VER, BPFLOADER_MAX_VER, LOAD_ON_ENG,
                       LOAD_ON_USER, LOAD_ON_USERDEBUG);

DEFINE_BPF_PROG("uprobe/acquire_wake_lock_internal", AID_UPROBESTATS,
                AID_UPROBESTATS, BPF_KPROBE)
(struct pt_regs* ctx) {
  struct KeepAliveEvent* output = bpf_output_buf_reserve();
  if (output == NULL) {
    return 1;
  }

  output->variant = 1;
  output->timestamp_ns = bpf_ktime_get_ns();

  int32_t flags = (int32_t)ctx->regs[4];
  output->flags = flags;

  void* tag_ptr = (void*)ctx->regs[2 + 3]; // position 3 -> regs[5]
  int ret = readJavaStringAsBytes(tag_ptr, MAX_STRING_LENGTH, &output->tag);
  if (ret < 0)
    goto out;

  void* package_ptr = (void*)ctx->regs[2 + 4]; // position 4 -> regs[6]
  ret = readJavaStringAsBytes(package_ptr, MAX_STRING_LENGTH, &output->package_name);
  if (ret < 0)
    goto out;

  // TODO(b/496184391): Handle WorkSource to get the correct delegated uid.
  //
  // The <uid> argument is located at offset=40 in stack frame. This is
  // calculated as 12 + sizeof(previous arguments). There are 7 preceding
  // arguments all of which are 4 bytes each. Therefore the offset is
  // 12 + 7 * 4 = 40.
  int32_t uid;
  ret = bpf_probe_read_user(&uid, sizeof(uid), (void*)(ctx->sp + 40));
  if (ret < 0)
    goto out;
  output->uid = uid;

  output->lock_address = (uint64_t)ctx->regs[2];

out:
  output->error_code = ret;
  bpf_output_buf_submit(output);
  return 0;
}

DEFINE_BPF_PROG("uprobe/release_wake_lock_internal", AID_UPROBESTATS,
                AID_UPROBESTATS, BPF_KPROBE2)
(struct pt_regs* ctx) {
  struct KeepAliveEvent* output = bpf_output_buf_reserve();
  if (output == NULL) {
    return 1;
  }

  output->variant = 2;
  output->timestamp_ns = bpf_ktime_get_ns();

  int32_t flags = (int32_t)ctx->regs[3];
  output->flags = flags;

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

  output->lock_address = (uint64_t)ctx->regs[2];
  output->error_code = 0;

  bpf_output_buf_submit(output);

  return 0;
}

LICENSE("GPL");
