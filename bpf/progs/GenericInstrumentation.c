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
} call_detail_buf SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096);
} call_timestamp_buf SEC(".maps");

SEC("uprobe/call_detail")
int uprobe_call_detail(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  (void)ctx;
  struct CallResult* output =
      bpf_ringbuf_reserve(&call_detail_buf, sizeof(struct CallResult), 0);
  if (output == NULL) return 1;

  // We only copy up to 7 arguments as a best effort across architectures.
  output->regs[0] = getArg64(ctx, 0).val;
  output->regs[1] = getArg64(ctx, 1).val;
  output->regs[2] = getArg64(ctx, 2).val;
  output->regs[3] = getArg64(ctx, 3).val;
  output->regs[4] = getArg64(ctx, 4).val;
  output->regs[5] = getArg64(ctx, 5).val;
  output->regs[6] = getArg64(ctx, 6).val;
  output->regs[7] = 0;
  output->regs[8] = 0;
  output->regs[9] = 0;

  output->pc = PT_REGS_IP(ctx);

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/call_timestamp")
int uprobe_call_timestamp(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  (void)ctx;
  struct CallTimestamp* output =
      bpf_ringbuf_reserve(&call_timestamp_buf, sizeof(struct CallTimestamp), 0);
  if (output == NULL) {
    return 1;
  }
  output->event = 0;
  output->timestampNs = bpf_ktime_get_ns();
  bpf_ringbuf_submit(output, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";
