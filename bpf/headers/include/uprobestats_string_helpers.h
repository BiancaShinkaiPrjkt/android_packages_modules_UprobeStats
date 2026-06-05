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
#include "uprobestats_bpf_structs.h"

/**
 * readJavaStringAsBytes - Reads a Java String object (Latin-1 or UTF-16) into a
 * JavaStringBytes struct.
 *
 * ART Memory Layout Assumptions (verified in art/runtime/mirror/string.h):
 * - count_ field (offset 8, kJavaStringCountOffset): Stores length and
 *   compression flag.
 *   - GetCompressionFlagFromCount(): bit 0 (0 = kCompressed/Latin-1, 1 =
 *     kUncompressed/UTF-16).
 *   - GetLengthFromCount(): count >> 1 (number of characters).
 * - value_ field (offset 16, kJavaStringValueOffset): Stores character data.
 *
 * Compatible with both legacy (bpfloader) and modern (libbpf) compile targets.
 */
static __always_inline __attribute__((unused)) int
readJavaStringAsBytes(void *jstring, uint32_t maxDataLength,
                      struct JavaStringBytes *dest) {
  if (jstring == NULL) {
    dest->encoding = 0;
    dest->length_bytes = 0;
    dest->data[0] = '\0';
    return 0;
  }
  uint32_t count = 0;
  int ret = bpf_probe_read_user(&count, sizeof(count), (char*)jstring + 8);
  if (ret < 0)
    return ret;

  uint32_t encoding = count & 1;
  dest->encoding = encoding;

  uint32_t len = count >> 1;  // len is character count
  dest->original_char_count = len;
  uint32_t readBytes;
  if (encoding == 0) {  // Latin-1: 1 byte per char
    readBytes = len > maxDataLength ? maxDataLength : len;
  } else {                                   // UTF-16: 2 bytes per char
    uint32_t maxBytes = maxDataLength & ~1;  // ensure even number of bytes
    uint32_t totalBytes = len * 2;
    readBytes = totalBytes > maxBytes ? maxBytes : totalBytes;
  }
  dest->length_bytes = readBytes;

  ret = bpf_probe_read_user(dest->data, readBytes, (char*)jstring + 16);
  if (ret < 0)
    return ret;

  return readBytes;
}
