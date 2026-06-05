/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#define MAX_STRING_LENGTH 128

#define UPROBE_COOKIE_JIT_FLAG (1ULL << 63)
#define UPROBE_COOKIE_ID_MASK 0x00FFFFFFFFFFFFFFULL


__BEGIN_DECLS

// TODO(b/408763304): use libbpf instead of redefining pt_regs, which is defined
// by the kernel and architecture specific.
// We don't use `#ifdef` here because there are bpf programs that depend on
// a field (`sp`), which isn't defined on the x86 version, and I'm not even sure
// where in the struct that field should be (or if it just has a different
// name). Thus, we have limited test coverage on x86 (one test, at time of
// writing). This is really unforunate, and also liable to break on future
// kernels. We should probably prioritize migrating to libbpf sooner than later.
#ifndef ENABLE_LIBBPF
struct pt_regs { // really, specific to arm64, but named for the struct we
                 // should be getting from elsewhere.
  unsigned long regs[31];
  unsigned long sp;
  unsigned long pc;
  unsigned long pr;
  unsigned long sr;
  unsigned long gbr;
  unsigned long mach;
  unsigned long macl;
  long tra;
};
#endif

struct pt_regs_x86_supported { // used only in bpf programs that need to compile
                               // on x86 for the sake of tests.
  unsigned long regs[16];
  unsigned long pc;
  unsigned long pr;
  unsigned long sr;
  unsigned long gbr;
  unsigned long mach;
  unsigned long macl;
  long tra;
};

struct CallTimestamp {
  unsigned int event;
  unsigned long timestampNs;
};

/**
 * JavaStringBytes - BPF-to-userspace transfer container for Java String objects.
 *
 * Designed to safely capture ART `mirror::String` payloads in kernel space
 * while deferring complex encoding validation and string reconstruction to userspace.
 *
 * @encoding: The compression flag extracted from the ART string count field.
 *   - 0: Latin-1 (ISO-8859-1), where each character occupies 1 byte.
 *   - 1: UTF-16 LE, where each character occupies 2 bytes.
 * @length_bytes: The number of raw bytes actually copied into @data. BPF ring buffers
 *   enforce strict capacity limits (MAX_STRING_LENGTH), capping the captured payload.
 * @original_char_count: The true, un-truncated character length of the string object
 *   residing in the managed ART heap (count >> 1). Userspace checks this against
 *   @length_bytes to determine if the string was captured in full or cropped.
 * @data: Fixed-size buffer containing the raw captured byte payload.
 */
struct JavaStringBytes {
  uint32_t encoding;
  uint32_t length_bytes;
  uint32_t original_char_count;
  char data[MAX_STRING_LENGTH];
};

struct CallResult {
  unsigned long pc;
  unsigned long regs[10];
};

struct SetUidTempAllowlistStateRecord {
  uint64_t uid;
  bool onAllowlist;
};

struct UpdateDeviceIdleTempAllowlistRecord {
  unsigned long method_identifier;
  int changing_uid;
  bool adding;
  long duration_ms;
  int type;
  int reason_code;
  char reason[256];
  int calling_uid;
};

struct BindServiceLocked {
  int64_t error_code;
  struct JavaStringBytes intent_action;
  struct JavaStringBytes intent_package;
  struct JavaStringBytes intent_component_name_package;
  struct JavaStringBytes intent_component_name_class;
  long bind_flags;
  struct JavaStringBytes calling_package;
};

struct ComponentEnabledSetting {
  int64_t error_code;
  struct JavaStringBytes package_name;
  struct JavaStringBytes class_name;
  int new_state;
  struct JavaStringBytes calling_package_name;
};

struct ProcessChange {
  int pid;
  int uid;
  char process_name[256];
};

const uint32_t K_BITMAP_EVENT_TYPE_ALLOCATION = 0;
const uint32_t K_BITMAP_EVENT_TYPE_DEALLOCATION = 1;
const uint32_t K_BITMAP_EVENT_TYPE_ACTIVITY_START = 2;
const uint32_t K_BITMAP_EVENT_TYPE_BITMAP_SCALED = 3;

struct BitmapEvent {
  uint32_t type;
  uint32_t width;
  uint32_t height;
  uint32_t scaled_width;
  uint32_t scaled_height;
  uint32_t pixel_storage_type;
  uint32_t bitmap_size;
  void *native_ptr;
  char activity_name[128];
};

struct BinderTransaction {
  char interface_descriptor[MAX_STRING_LENGTH];
  unsigned long code;
  int calling_uid;
  unsigned long timestamp_ns;
};

struct BinderInterfaceBpfMapKey {
  char interface_descriptor[MAX_STRING_LENGTH];
};

struct BinderCodesBpfMapValue {
  unsigned long codes[10];
};

struct StartActivityAsUser {
  unsigned long method_identifier;
  char calling_package[MAX_STRING_LENGTH];
  int request_code;
  int start_flags;
  int user_id;
  int validate_incoming_user;
  unsigned long x0;
};

struct AccessibilityEvent {
  int error_code;
  unsigned long timestamp_ns;
  int variant; // 1 == runtime permission grant, 2 == a11y service connection
  struct JavaStringBytes package_name; // runtime permission grant
  struct JavaStringBytes permission_name; // runtime permission grant
  int uid; // a11y service connection
  int code; // a11y service connection
};

struct KeepAliveEvent {
  int error_code;
  unsigned long timestamp_ns; // Both variants
  uint32_t variant; // 1 == acquire_wake_lock, 2 == release_wake_lock
  int32_t flags; // Variant 1 only
  struct JavaStringBytes tag; // Variant 1 only
  struct JavaStringBytes package_name; // Variant 1 only
  int uid; // Variant 1 only (0 for Variant 2)
  uint64_t lock_address; // Both variants (used to correlate acquire and release)
};

#define K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN 256
struct NfcTransceiveData {
  int calling_uid;
  uint32_t payload_len;
  uint8_t payload[K_MAX_NFC_TRANSCEIVE_PAYLOAD_LEN];
};

__END_DECLS
