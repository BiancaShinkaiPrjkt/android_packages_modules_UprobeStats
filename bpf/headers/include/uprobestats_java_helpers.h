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

#include "uprobestats_bpf_core.h"
#include "uprobestats_string_helpers.h"
#include "uprobestats_bpf_structs.h"


/**
 * Android Runtime (ART) memory layout constants used universally across
 * instrumented Java classes.
 */
static const int kJavaStringCountOffset = 8;
static const int kJavaStringValueOffset = 16;
static const int kJavaArrayLengthOffset = 8;
static const int kJavaArrayDataOffset = 12;

/**
 * readCompressedRef - Reads a 32-bit compressed Java reference and zero-extends
 * it.
 *
 * NOTE ON ART COMPRESSED REFERENCES:
 * On 64-bit architectures, ART (Android Runtime) forces Java object heap
 * allocation strictly within the lower 4GB of virtual memory space to allow
 * pointer compression (Ref: `art/runtime/gc/heap.cc`, which invokes
 * `MemMap::MapAnonymous(..., low_4gb=true)` when reserving spaces).
 *
 * Consequently, a 32-bit "Compressed Oops" reference directly aligns with the
 * lower 32-bits of the canonical 64-bit virtual address. Internally, ART uses
 * compact 32-bit fields to physically store these pointers in object structures
 * (Ref: `art/runtime/mirror/object_reference.h` defining `HeapReference` via
 * `Atomic<uint32_t>`).
 *
 * USAGE GUIDANCE:
 * 1. MEMORY FIELDS: Use `readCompressedRef()`. Object pointers packed inside
 *    heap structures are physically stored as 32-bit slots. Reading 64-bits
 *    would consume adjacent memory garbage.
 * 2. REGISTERS / ARGUMENTS: Use `getArgCompressedRef()`. The compiler/ABI
 *    implicitly zero-extends them when feeding registers, but this helper
 *    explicitly guarantees upper bit sanitation.
 */
static __always_inline __attribute__((unused)) ptrResult
readCompressedRef(void* addr) {
  uint32_t ref = 0;
  ptrResult res = {.ptr = NULL, .error = 0};
  res.error = bpf_probe_read_user(&ref, sizeof(ref), addr);
  if (res.error == 0) {
    // Promotion logic: Upcasting a 32-bit unsigned variable to a 64-bit
    // container naturally triggers compiler-driven zero-extension to initialize
    // upper bits.
    res.ptr = (void*)(uintptr_t)ref;
  }
  return res;
}

/**
 * getArgCompressedRef - Retrieves a compressed Java reference argument from
 * registers.
 *
 * NOTE ON ARM64 DEFENSIVE MASKING:
 * Per the official "Procedure Call Standard for the Arm 64-bit Architecture"
 * (AAPCS64), when arguments narrower than the register width are passed, the
 * state of the remaining higher-order bits is officially "Unspecified."
 * While current ART builds effectively zero-extend by default, we apply this
 * explicit `& 0xFFFFFFFF` mask as mandatory defensive architecture to guarantee
 * absolute isolation from ABI-permitted register garbage.
 *
 * Ref:
 * https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing
 */
static __always_inline __attribute__((unused)) ptrResult
getArgCompressedRef(struct pt_regs* ctx, unsigned int position) {
  u64Result raw = getArg64(ctx, position);
  ptrResult res = {.ptr = NULL, .error = raw.error};
  if (raw.error == 0) {
    // Truncation logic: The input is ALREADY 64-bit from the register file.
    // We explicitly apply a mask here to ensure any garbage bits preserved in
    // the top 32-bits are cleared, guaranteeing a canonical pointer consistent
    // with ART heap constraints across varying ABI implementations.
    res.ptr = (void*)(raw.val & 0xFFFFFFFF);
  }
  return res;
}

/**
 * readArtStackCompressedRef - Reads a 32-bit compressed reference from the
 * stack for ART managed frames and zero-extends it.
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
static __always_inline __attribute__((unused)) ptrResult
readArtStackCompressedRef(struct pt_regs* ctx, int precedingArgsFrameOffset) {
  return readCompressedRef((char*)PT_REGS_SP(ctx) + precedingArgsFrameOffset +
                           getArtStackBias());
}

/**
 * readString - Copies content of Java String object into destination buffer.
 *
 * Memory layout verified in `art/runtime/mirror/string.h`:
 * - count_ field (in `art/runtime/mirror/string.h`): holds length and
 *   compression flag.
 * - value_ union (in `art/runtime/mirror/string.h`): holds the actual character
 *   data.
 * - byte offset kJavaStringCountOffset (8): count_
 * - byte offset kJavaStringValueOffset (16): value_ content
 *
 * Bit 0 contains the compression flag (Ref: `GetCompressionFlagFromCount` in
 * `art/runtime/mirror/string.h`):
 * - 0 = kCompressed (Latin-1 payload)
 * - 1 = kUncompressed (UTF-16 payload)
 *
 * Extracting length requires right-shifting by 1 (Ref: `GetLengthFromCount` in
 * `art/runtime/mirror/string.h`).
 *
 * TODO(b/510867467): Support non-Latin-1 (UTF-16) strings by reading raw bytes
 * and converting in user space.
 */
static __always_inline __attribute__((unused)) int readString(
    void* jstring, uint32_t maxLength, char* dest) {
  if (jstring == NULL) {
    dest[0] = '\0';
    return 0;
  }
  uint32_t count = 0;
  int ret = bpf_probe_read_user(&count, sizeof(count),
                                (char*)jstring + kJavaStringCountOffset);
  if (ret < 0) return ret;

  // Explicitly validate compression state. 0 = kCompressed (Latin-1).
  // TODO(b/510867467): Support non-Latin-1 (UTF-16) strings by reading raw
  // bytes and converting in user space. We still return -EOPNOTSUPP for now.
  if ((count & 1) != 0) {
    dest[0] = '\0';
    return -EOPNOTSUPP;
  }

  // Match ART GetLengthFromCount() exactly: right-shift discarding flag bit.
  uint32_t len = count >> 1;
  uint32_t readLen = maxLength - 1 < len ? maxLength - 1 : len;

  ret = bpf_probe_read_user(dest, readLen, (char*)jstring + kJavaStringValueOffset);
  if (ret < 0) return ret;

  dest[readLen] = '\0';
  return readLen;
}


/**
 * readJavaStringArgAsBytes - Convenience helper fetching a String arg from
 * registers into JavaStringBytes.
 */
static __always_inline __attribute__((unused)) int readJavaStringArgAsBytes(
    struct pt_regs* ctx, uint32_t maxDataLength, int position,
    struct JavaStringBytes* dest) {
  ptrResult res = getArgCompressedRef(ctx, position);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}

/**
 * readByteArray - Reads data from a Java Primitive Byte Array object.
 *
 * NOTE: This function assumes 1 byte per element and is explicitly intended
 * for byte[] arrays only.
 *
 * Memory layout verified in `art/runtime/mirror/array.h`:
 * - length_ field (line 137): array length (offset 8).
 * - first_element_ (line 140, kFirstElementOffset = 12): array data start.
 */
static __always_inline __attribute__((unused)) int readByteArray(
    void* jarray, void* dest, uint32_t maxLength, uint32_t* outLength) {
  if (jarray == NULL) {
    *outLength = 0;
    return 0;
  }
  uint32_t actualLen = 0;
  int ret = bpf_probe_read_user(&actualLen, sizeof(actualLen),
                                (char*)jarray + kJavaArrayLengthOffset);
  if (ret < 0) return ret;

  uint32_t readLen = actualLen > maxLength ? maxLength : actualLen;
  *outLength = readLen;

  return bpf_probe_read_user(dest, readLen, (char*)jarray + kJavaArrayDataOffset);
}

/**
 * readStringFromArtStack - Fetches a string reference from the stack for ART
 * managed frames and resolves its content into a destination buffer.
 *
 * @ctx: The pt_regs pointer passed to the BPF program.
 * @maxLength: Maximum number of bytes to copy into dest.
 * @precedingArgsFrameOffset: The byte offset within the ART managed frame,
 *   calculated by summing the size of the Method* reference (8 bytes) and
 *   all preceding arguments (4 bytes or 8 bytes each).
 * @dest: Destination buffer for the string content.
 *
 * Intention & Calculation Methodology:
 *   In ART managed calling conventions, arguments that spill to the stack are
 *   packed into 32-bit (4-byte) slots. 64-bit primitive types (longs and
 * doubles) consume two consecutive 32-bit slots (8 bytes), while all other
 * types consume a single 32-bit slot (4 bytes). (Ref:
 * art/compiler/jni/quick/calling_convention.h and calling_convention.cc,
 *   specifically ManagedRuntimeCallingConvention::Next() slot management).
 *
 *   This helper abstracts away architecture-specific stack biases—specifically
 * the +8 byte return address pushed by CALL on x86_64—by taking the canonical
 * ART frame offset and automatically applying the necessary runtime stack bias.
 *   (Ref: art/compiler/jni/quick/x86_64/calling_convention_x86_64.cc,
 * specifically
 *   X86_64ManagedRuntimeCallingConvention::CurrentParamStackOffset()).
 */
static __always_inline __attribute__((unused)) int readStringFromArtStack(
    struct pt_regs* ctx, uint32_t maxLength, int precedingArgsFrameOffset,
    char* dest) {
  ptrResult res = readArtStackCompressedRef(ctx, precedingArgsFrameOffset);
  if (res.error < 0) return res.error;
  return readString(res.ptr, maxLength, dest);
}

/**
 * readJavaStringFromArtStackAsBytes - Fetches a string reference from the stack for ART
 * managed frames and resolves its content into a JavaStringBytes struct.
 */
static __always_inline __attribute__((unused)) int readJavaStringFromArtStackAsBytes(
    struct pt_regs* ctx, uint32_t maxDataLength, int precedingArgsFrameOffset,
    struct JavaStringBytes* dest) {
  ptrResult res = readArtStackCompressedRef(ctx, precedingArgsFrameOffset);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}


/**
 * getJitMethodStackFrame - Obtains stack base of the active JIT execution
 * frame.
 */
static __always_inline __attribute__((unused)) uint8_t* getJitMethodStackFrame(
    struct pt_regs* ctx) {
  u64Result arg = getArg64(ctx, 0);
  if (arg.error < 0) return NULL;
  return (uint8_t*)PT_REGS_SP(ctx) + arg.val;
}

/**
 * is_jit_probe - Checks if the given 64-bit uprobe cookie corresponds to JIT mode.
 */
static __always_inline __attribute__((unused)) bool is_jit_probe(uint64_t cookie) {
  return (cookie & UPROBE_COOKIE_JIT_FLAG) != 0;
}

/**
 * get_method_identifier - Extracts the canonical 56-bit expected Method address
 * from the uprobe cookie, stripping MTE/TBI tag bits.
 */
static __always_inline __attribute__((unused)) uint64_t get_method_identifier(uint64_t cookie) {
  return cookie & UPROBE_COOKIE_ID_MASK;
}

/**
 * should_filter_probe - Evaluates the attached Uprobe Cookie against the runtime
 * context to isolate multiplexed JIT stub execution cross-talk.
 *
 * Returns 0 (ALLOW) or 1 (FILTER).
 */
static __always_inline __attribute__((unused)) int should_filter_probe(struct pt_regs* ctx) {
  uint64_t cookie = bpf_get_attach_cookie(ctx);
  if (cookie == 0) {
    return 0; // Allow by default if no cookie is attached
  }

  if (!is_jit_probe(cookie)) {
    return 0; // AOT execution proceeds immediately
  }

  // JIT Path: Read ArtMethod* from SP[0]
  u64Result art_method_res = readArtStack64(ctx, 0);
  if (art_method_res.error != 0) {
    return 1; // Defensive filter
  }
  uint64_t actual_art_method = art_method_res.val;
  uint64_t canonical_actual = actual_art_method & UPROBE_COOKIE_ID_MASK;
  uint64_t expected_id = get_method_identifier(cookie);

  if (expected_id == canonical_actual) {
    return 0; // Match
  }
  return 1; // Filter multiplexed cross-talk
}

/**
 * readStringArg - Convenience logic fetching arg from register and reading into
 * buffer.
 */
static __always_inline __attribute__((unused)) int readStringArg(
    struct pt_regs* ctx, uint32_t maxLength, int position, char* dest) {
  ptrResult res = getArgCompressedRef(ctx, position);
  if (res.error < 0) return res.error;
  return readString(res.ptr, maxLength, dest);
}
