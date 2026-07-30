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

#ifndef barrier
#define barrier() __asm__ volatile("" : : : "memory")
#endif

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, uint64_t);
  __type(value, struct ArgumentConfigsValue);
  __uint(max_entries, 1024);
} argument_configs SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 4096 * 16);
} call_detail_buf SEC(".maps");

const int kBinderDescriptorOffset = 8;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 5000);
  __type(key, struct BinderInterfaceBpfMapKey);
  __type(value, struct BinderCodesBpfMapValue);
} binder_interfaces SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, uint32_t);
} thread_to_calling_uid SEC(".maps");

#define BPF_READ_CTX_FIELD(ctx, field) ({ \
    uint64_t val; \
    asm volatile("%0 = *(u64 *)(%1 + %2)" \
                 : "=r"(val) \
                 : "r"(ctx), \
                   "i"(__builtin_offsetof( \
                       typeof(*__PT_REGS_CAST(ctx)), field))); \
    val; \
})

#if defined(__TARGET_ARCH_arm64)
#define READ_CTX_REG(ctx, idx) ({ \
    uint64_t val = 0; \
    switch(idx) { \
        case 0: val = BPF_READ_CTX_FIELD(ctx, regs[0]); break; \
        case 1: val = BPF_READ_CTX_FIELD(ctx, regs[1]); break; \
        case 2: val = BPF_READ_CTX_FIELD(ctx, regs[2]); break; \
        case 3: val = BPF_READ_CTX_FIELD(ctx, regs[3]); break; \
        case 4: val = BPF_READ_CTX_FIELD(ctx, regs[4]); break; \
        case 5: val = BPF_READ_CTX_FIELD(ctx, regs[5]); break; \
        case 6: val = BPF_READ_CTX_FIELD(ctx, regs[6]); break; \
        case 7: val = BPF_READ_CTX_FIELD(ctx, regs[7]); break; \
    } \
    val; \
})
#elif defined(__TARGET_ARCH_x86)
#define READ_CTX_REG(ctx, idx) ({ \
    uint64_t val = 0; \
    switch(idx) { \
        case 0: val = BPF_READ_CTX_FIELD(ctx, rdi); break; \
        case 1: val = BPF_READ_CTX_FIELD(ctx, rsi); break; \
        case 2: val = BPF_READ_CTX_FIELD(ctx, rdx); break; \
        case 3: val = BPF_READ_CTX_FIELD(ctx, rcx); break; \
        case 4: val = BPF_READ_CTX_FIELD(ctx, r8); break; \
        case 5: val = BPF_READ_CTX_FIELD(ctx, r9); break; \
    } \
    val; \
})
#else
#define READ_CTX_REG(ctx, idx) 0
#endif

SEC("uprobe/call_detail")
int uprobe_call_detail(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;

  uint64_t cookie = bpf_get_attach_cookie(ctx);
  uint64_t method_id = get_method_identifier(cookie);
  if (method_id == 0) return 0;

  bool is_jit = is_jit_probe(cookie);
  uint32_t stub_size = is_jit ? getArg64(ctx, 0).val : 0;

  struct ArgumentConfigsValue* configs =
      bpf_map_lookup_elem(&argument_configs, &method_id);
  if (!configs) {
    return 0;
  }

  struct GenericCallResult* output = bpf_ringbuf_reserve(
      &call_detail_buf, sizeof(struct GenericCallResult), 0);
  if (output == NULL) return 1;

  output->pc = PT_REGS_IP(ctx);
  output->method_id = method_id;
  output->error_code = 0;
  output->error_context = 0;
  output->calling_uid = INVALID_UID;
  output->_padding = 0;

  #pragma unroll
  for (int i = 0; i < MAX_PRIMITIVE_SLOTS; ++i) {
    output->primitive_slots[i] = 0;
  }

  #pragma unroll
  for (int i = 0; i < MAX_BYTES_SLOTS; ++i) {
    output->bytes_slots[i].variant = 0;
    output->bytes_slots[i].encoding = 0;
    output->bytes_slots[i].length_bytes = 0;
    output->bytes_slots[i].element_count = 0;
    output->bytes_slots[i].data[0] = '\0';
  }

  if (configs->requires_calling_uid) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    uint32_t* calling_uid =
        bpf_task_storage_get(&thread_to_calling_uid, task, NULL, 0);
    if (calling_uid == NULL) {
      output->error_code = UPROBESTATS_ERR_AIDL_UID_MISSING;
    } else {
      output->calling_uid = (int32_t)*calling_uid;
      bpf_task_storage_delete(&thread_to_calling_uid, task);
    }
  }

  #pragma unroll
  for (int i = 0; i < MAX_PRIMITIVE_SLOTS; ++i) {
    struct ArgumentRecordingInstruction inst = configs->instructions[i];
    if (inst.value_type == VALUE_TYPE_UNKNOWN) {
      continue;
    }

    uint64_t val = 0;
    int err = 0;
    if (!inst.on_stack) {
      val = READ_CTX_REG(ctx, inst.source_offset);
#if defined(__TARGET_ARCH_arm64)
      if (inst.source_offset > 7) {
        err = -EOPNOTSUPP;
      }
#elif defined(__TARGET_ARCH_x86)
      if (inst.source_offset > 5) {
        err = -EOPNOTSUPP;
      }
#else
      err = -EOPNOTSUPP;
#endif
    } else {
      int offset = inst.source_offset + getArtStackBias() + stub_size;
      void* addr = (char*)PT_REGS_SP(ctx) + offset;
      if (inst.value_type == VALUE_TYPE_INT64) {
        err = bpf_probe_read_user(&val, sizeof(uint64_t), addr);
      } else {
        uint32_t val32 = 0;
        err = bpf_probe_read_user(&val32, sizeof(uint32_t), addr);
        if (err == 0) {
          val = val32;
        }
      }
    }

    if (err < 0) {
      output->error_code = err;
      output->error_context = (inst.slot_index << 16) | i;
      break;
    }

    if (inst.value_type == VALUE_TYPE_STRING || inst.value_type == VALUE_TYPE_ARRAY) {
      if (inst.slot_index < MAX_BYTES_SLOTS) {
        if (inst.value_type == VALUE_TYPE_STRING) {
          struct JavaStringBytes tmp_str;
          tmp_str.encoding = 0;
          tmp_str.length_bytes = 0;
          tmp_str.original_char_count = 0;
          #pragma unroll
          for (int j = 0; j < MAX_STRING_LENGTH; ++j) {
            tmp_str.data[j] = 0;
          }

          int read_bytes = readJavaStringAsBytes((void*)val, MAX_STRING_LENGTH, &tmp_str);
          if (read_bytes < 0) {
            output->error_code = read_bytes;
            output->error_context = (inst.slot_index << 16) | i;
            break;
          }

          output->bytes_slots[inst.slot_index].variant = 1; // 1 = Java String
          output->bytes_slots[inst.slot_index].encoding = tmp_str.encoding;
          output->bytes_slots[inst.slot_index].length_bytes = tmp_str.length_bytes;
          output->bytes_slots[inst.slot_index].element_count = tmp_str.original_char_count;
          err = bpf_probe_read_kernel(
            output->bytes_slots[inst.slot_index].data, MAX_STRING_LENGTH, tmp_str.data);
          if (err < 0) {
            output->error_code = err;
            output->error_context = (inst.slot_index << 16) | i;
            break;
          }
        } else {
          // VALUE_TYPE_ARRAY
          output->bytes_slots[inst.slot_index].variant = 2; // 2 = Java Array (byte[])
          output->bytes_slots[inst.slot_index].encoding = 0;
          uint32_t read_len = 0;
          int read_ret = readByteArray(
            (void*)val, output->bytes_slots[inst.slot_index].data, MAX_STRING_LENGTH, &read_len);
          if (read_ret < 0) {
            output->error_code = read_ret;
            output->error_context = (inst.slot_index << 16) | i;
            break;
          }
          output->bytes_slots[inst.slot_index].length_bytes = read_len;
          output->bytes_slots[inst.slot_index].element_count = read_len;
        }
      } else {
        output->error_code = -EINVAL;
        output->error_context = (inst.slot_index << 16) | i;
        break;
      }
    } else {
      if (inst.slot_index < MAX_PRIMITIVE_SLOTS) {
        output->primitive_slots[inst.slot_index] = val;
      } else {
        output->error_code = -EINVAL;
        output->error_context = (inst.slot_index << 16) | i;
        break;
      }
    }

    barrier();
  }

  bpf_ringbuf_submit(output, 0);
  return 0;
}

SEC("uprobe/binder_exec_transact_internal")
int uprobe_binder_exec_transact_internal(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;

  struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
  bpf_task_storage_delete(&thread_to_calling_uid, task);

  ptrResult thisBinderRes = getArgCompressedRef(ctx, 1);
  if (thisBinderRes.error < 0 || thisBinderRes.ptr == NULL) return 0;
  void* thisBinderPtr = thisBinderRes.ptr;

  ptrResult descriptorRes = readCompressedRef(
      (void*)((uintptr_t)thisBinderPtr + kBinderDescriptorOffset));
  if (descriptorRes.error < 0) return 0;
  void* descriptorPtr = descriptorRes.ptr;
  struct BinderInterfaceBpfMapKey key = {};
  readString(descriptorPtr, MAX_STRING_LENGTH, key.interface_descriptor);

  struct BinderCodesBpfMapValue* value = bpf_map_lookup_elem(&binder_interfaces, &key);
  if (value == NULL) return 0;

  u64Result codeRes = getArg64(ctx, 2);
  if (codeRes.error < 0) return 0;
  unsigned long code = codeRes.val;

  for (int i = 0; i < MAX_BINDER_CODES_PER_INTERFACE; ++i) {
    if (value->codes[i] == 0) break;
    if (value->codes[i] != code) continue;

    u64Result uidRes = getArg64(ctx, 6);
    if (uidRes.error < 0) {
      return 0;
    }
    uint32_t *calling_uid = bpf_task_storage_get(
        &thread_to_calling_uid, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (calling_uid) {
      *calling_uid = (uint32_t)uidRes.val;
    }
    return 0;
  }

  return 0;
}

char _license[] SEC("license") = "GPL";
