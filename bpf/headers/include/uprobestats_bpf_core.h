/*
 * Copyright (C) 2026 The Android Open Source Project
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
#pragma once

// clang-format off
// Linux types must be loaded first to define __u64 before bpf_helpers can consume them.
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
// clang-format on

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "uprobestats_bpf_structs.h"

// Fixed-width types ensure layout consistency on 32-bit & 64-bit hosts,
// as the eBPF ISA is natively 64-bit.
// Ref:
// https://www.kernel.org/doc/html/latest/bpf/standardization/instruction-set.html

/**
 * Used for 64-bit values like memory addresses and registers.
 * Must be unsigned to ensure safe pointer arithmetic and comparisons.
 */
typedef struct {
  uint64_t val;
  int error;
} u64Result;

/**
 * Used for 32-bit primitives. Intentionally signed to match target types,
 * which are exclusively Java signed types at time of writing, and permit
 * direct struct population without explicit casting.
 */
typedef struct {
  int32_t val;
  int error;
} i32Result;

// Preserved for semantic address container integrity
typedef struct {
  void* ptr;
  int error;
} ptrResult;

/**
 * getSystemStackArgOffset - Returns the raw stack offset for a spilled
 * argument.
 *
 * @position: The 0-based index of the function argument.
 */
static __always_inline __attribute__((unused)) int getSystemStackArgOffset(
    unsigned int position) {
#if defined(__TARGET_ARCH_arm64)
  // ARM64 provides 8 physical registers (X0-X7). Arguments at index 8 and
  // beyond spill onto the stack and are calculated via (position - 8) * 8.
  // On function entry, the stack pointer points directly to the first stack
  // spilled argument. Assumes each argument consumes 8 bytes (standard
  // alignment); may fail for packed smaller arguments or large composite types.
  return (position - 8) * 8;
#elif defined(__TARGET_ARCH_x86)
  // x86-64 provides 6 physical registers. The hardware 'CALL' instruction
  // pushes an 8-byte Return Address onto the stack before starting execution.
  // We must add an '8' byte bias to jump over that return address and reach
  // the actual spilled argument list, mapping into 8 + (position - 6) * 8.
  // Assumes each argument consumes 8 bytes (standard alignment); may fail
  // for packed smaller arguments or large composite types.
  return 8 + (position - 6) * 8;
#else
  (void)position;
  return 0;
#endif
}

/**
 * getArg64 - Retrieves a function argument by its 0-based position.
 *
 * @ctx: The pt_regs pointer passed to the BPF program.
 * @position: The 0-based index of the argument to retrieve.
 *
 * Purpose:
 *   To provide a uniform, architecture-independent way to access function
 *   arguments in uprobes, handling both register-passed arguments and
 *   stack-passed arguments.
 *
 * Why we need it:
 *   - Architectures have different calling conventions (e.g., x86-64 passes
 *     up to 6 args in registers, while ARM64 passes up to 8).
 *   - Standard BPF macros (PT_REGS_PARM1, etc.) only handle register-passed
 *     arguments.
 *   - This helper falls back to reading from the stack for arguments that
 *     do not fit in registers for the target architecture.
 *
 * Note on ART (Android Runtime):
 *   The ART "Quick" Compiler ABI explicitly adopts the host architecture's
 *   native calling convention (e.g., System V AMD64 or ARM64 AAPCS) for
 *   passing arguments to managed methods, with some modifications for managed
 *   code. Any object references or primitive scalars spilling over available
 *   registers are deposited sequentially on the program stack.
 *
 *   CRITICAL NOTE ON SPILLED ARGUMENT ALIGNMENT:
 *   This helper function **only works for stack arguments if all arguments are
 *   8 bytes**. If there are any 4-byte arguments, the stack offset will be
 *   incorrect, and a different helper function is required.
 *
 *   Unlike standard native conventions that might always align stack arguments
 *   to 8 bytes, ART's managed runtime calling convention packs arguments in
 *   32-bit (4-byte) slots on the stack for types smaller than 8 bytes.
 *   - Primitives smaller than 4 bytes (boolean, byte, char, short) are
 *     promoted to take 4 bytes (1 slot).
 *   - int, float, and compressed object references take 4 bytes (1 slot).
 *   - long and double take 8 bytes (2 slots).
 *   Therefore, arguments on the stack are always either 4 or 8 bytes. A 4-byte
 *   argument followed by an 8-byte argument can cause the latter to be at an
 *   offset that is not a multiple of 8.
 *
 *   Ref:
 *   - art/compiler/jni/quick/calling_convention.h (for slot management)
 *   - art/compiler/jni/quick/arm64/calling_convention_arm64.cc (specifically
 *     Arm64ManagedRuntimeCallingConvention::CurrentParamStackOffset using
 *     itr_slots_ * sizeof(uint32_t))
 *
 * Failure Modes:
 *   - Returns a u64Result with `.error = -ENOTSUP` if the architecture is
 *     unsupported (neither x86 nor ARM64).
 *   - If `bpf_probe_read_user` fails to read the argument from the stack (e.g.,
 *     due to an invalid stack pointer), the specific error code is returned in
 *     the `error` field of the `u64Result`.
 */
static __always_inline u64Result getArg64(struct pt_regs* ctx,
                                          unsigned int position) {
  u64Result res = {.val = 0, .error = 0};
  switch (position) {
    case 0:
      res.val = PT_REGS_PARM1(ctx);
      return res;
    case 1:
      res.val = PT_REGS_PARM2(ctx);
      return res;
    case 2:
      res.val = PT_REGS_PARM3(ctx);
      return res;
    case 3:
      res.val = PT_REGS_PARM4(ctx);
      return res;
    case 4:
      res.val = PT_REGS_PARM5(ctx);
      return res;
    case 5:
      res.val = PT_REGS_PARM6(ctx);
      return res;
#if defined(__TARGET_ARCH_arm64)
    case 6:
      res.val = PT_REGS_PARM7(ctx);
      return res;
    case 7:
      res.val = PT_REGS_PARM8(ctx);
      return res;
#endif
    default:
#if !defined(__TARGET_ARCH_arm64) && !defined(__TARGET_ARCH_x86)
      res.error = -EOPNOTSUPP;
      return res;
#else
      res.error = bpf_probe_read_user(
          &res.val, sizeof(res.val),
          (char*)PT_REGS_SP(ctx) + getSystemStackArgOffset(position));
      return res;
#endif
  }
}

/**
 * getArtStackBias - Gets the architecture offset bias for ART managed frames.
 *
 * Virtual machine frames also accumulate the +8 byte return address discrepancy
 * seen on x86-64 platforms relative to the ARM base computation.
 */
static __always_inline int getArtStackBias() {
#if defined(__TARGET_ARCH_x86)
  return 8;
#else
  return 0;
#endif
}

/**
 * readArtStack64 - Reads a 64-bit value from the stack for ART managed frames.
 *
 * @ctx: The pt_regs pointer passed to the BPF program.
 * @precedingArgsFrameOffset: The byte offset within the ART managed frame,
 *   calculated by summing the size of the Method* reference (8 bytes) and
 *   all preceding arguments (4 bytes or 8 bytes each).
 *
 * Intention & Calculation Methodology:
 *   In ART managed calling conventions, arguments that spill to the stack are
 *   packed into 32-bit (4-byte) slots. 64-bit primitive types (longs and
 *   doubles) consume two consecutive 32-bit slots (8 bytes), while all other
 *   types consume a single 32-bit slot (4 bytes). (Ref:
 *   art/compiler/jni/quick/calling_convention.h and calling_convention.cc,
 *   specifically ManagedRuntimeCallingConvention::Next() slot management).
 *
 *   This helper abstracts away architecture-specific stack biases—specifically
 *   the +8 byte return address pushed by CALL on x86_64—by taking the canonical
 *   ART frame offset and automatically applying the necessary runtime stack
 *   bias. (Ref: art/compiler/jni/quick/x86_64/calling_convention_x86_64.cc,
 *   specifically
 *   X86_64ManagedRuntimeCallingConvention::CurrentParamStackOffset()).
 */
static __always_inline __attribute__((unused)) u64Result
readArtStack64(struct pt_regs* ctx, int precedingArgsFrameOffset) {
  u64Result res = {.val = 0, .error = 0};
  int offset = precedingArgsFrameOffset + getArtStackBias();
  res.error = bpf_probe_read_user(&res.val, sizeof(res.val),
                                  (char*)PT_REGS_SP(ctx) + offset);
  return res;
}

/**
 * readArtStack32 - Reads a 32-bit value from the stack for ART managed frames.
 *
 * @ctx: The pt_regs pointer passed to the BPF program.
 * @precedingArgsFrameOffset: The byte offset within the ART managed frame,
 *   calculated by summing the size of the Method* reference (8 bytes) and
 *   all preceding arguments (4 bytes or 8 bytes each).
 *
 * Intention & Calculation Methodology:
 *   In ART managed calling conventions, arguments that spill to the stack are
 *   packed into 32-bit (4-byte) slots. 64-bit primitive types (longs and
 *   doubles) consume two consecutive 32-bit slots (8 bytes), while all other
 *   types consume a single 32-bit slot (4 bytes). (Ref:
 *   art/compiler/jni/quick/calling_convention.h and calling_convention.cc,
 *   specifically ManagedRuntimeCallingConvention::Next() slot management).
 *
 *   This helper abstracts away architecture-specific stack biases—specifically
 *   the +8 byte return address pushed by CALL on x86_64—by taking the canonical
 *   ART frame offset and automatically applying the necessary runtime stack
 *   bias. (Ref: art/compiler/jni/quick/x86_64/calling_convention_x86_64.cc,
 *   specifically
 *   X86_64ManagedRuntimeCallingConvention::CurrentParamStackOffset()).
 */
static __always_inline __attribute__((unused)) i32Result
readArtStack32(struct pt_regs* ctx, int precedingArgsFrameOffset) {
  i32Result res = {.val = 0, .error = 0};
  int offset = precedingArgsFrameOffset + getArtStackBias();
  res.error = bpf_probe_read_user(&res.val, sizeof(res.val),
                                  (char*)PT_REGS_SP(ctx) + offset);
  return res;
}

/**
 * canonicalizeAddress - Strips top-byte tags from 64-bit pointers to yield a
 * valid kernel virtual address compatible with BPF probe readers.
 *
 * Modern Android on ARM64 utilizes the Top-Byte-Ignore (TBI) hardware feature
 * to embed memory tags (MTE) within the upper 8 bits (56-63) of pointer
 * variables for security and verification auditing. While the CPU hardware
 * implicitly ignores these tags during execution, the Linux Kernel BPF
 * subsystem enforces strict canonical pointer boundaries and explicitly faults
 * when fed tagged address scalars. We must explicitly mask out these tags to
 * guarantee safe kernel-to-user boundary crossing.
 *
 * Ref: https://source.android.com/docs/security/test/tagged-pointers
 */
static __always_inline __attribute__((unused)) void* canonicalizeAddress(
    void* addr) {
#if defined(__TARGET_ARCH_arm64)
  return (void*)((uint64_t)addr & 0x00FFFFFFFFFFFFFFULL);
#else
  return addr;
#endif
}
