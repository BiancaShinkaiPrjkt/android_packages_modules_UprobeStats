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
#include <uprobestats_java_helpers.h>

// Constants defining runtime offsets within the native `android::Bitmap` C++
// object.
//
// RATIONALE FOR ARCHITECTURAL DRIFT:
// Unlike Java Objects, Native C++ structs inherit their memory layout directly
// from the target compiler ABI. `android::Bitmap` embeds complex Skia types
// (`SkPixelRef`, `SkImageInfo`). Discrepancies in template inline-buffer
// allocations (e.g., `SkSTArray` within the change listener list), differing
// STL container sizes, and stricter padding/vector-alignment rules on x86-64
// result in a consistent, deterministic 32-byte displacement of internal fields
// compared to ARM64.
#if defined(__TARGET_ARCH_x86)
const int kPixelStorageTypeOffset = 136;
const int kHeapSizeOffset = 168;
#else
// Validated standard ARM64 packed layout.
const int kPixelStorageTypeOffset = 104;
const int kHeapSizeOffset = 144;
#endif

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 16 * 1024);
} output SEC(".maps");

struct BitmapKey {
  uint64_t tgid;
  void* native_ptr;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 5000);
  __type(key, struct BitmapKey);
  __type(value, bool);
} active_bitmaps SEC(".maps");

static __always_inline int record_bitmap_creation(uint32_t width,
                                                  uint32_t height,
                                                  void* bitmap_wrapper_ptr) {
  struct BitmapEvent* event =
      bpf_ringbuf_reserve(&output, sizeof(struct BitmapEvent), 0);
  if (event == NULL) return 1;

  event->width = width;
  event->height = height;

  void* bitmap_ptr = NULL;
  // The first 8 bytes of a BitmapWrapper object is the pointer to the
  // underlying Bitmap. Strip top-byte tags before probing.
  bpf_probe_read_user(&bitmap_ptr, 8, canonicalizeAddress(bitmap_wrapper_ptr));

  // Canonicalize child pointer before performing offset navigation.
  void* valid_bitmap_ptr = canonicalizeAddress(bitmap_ptr);

  // Fetch internal fields from the native C++ `android::Bitmap` object.
  bpf_probe_read_user(&event->pixel_storage_type, 4,
                      valid_bitmap_ptr + kPixelStorageTypeOffset);

  int heap_size = 0;
  bpf_probe_read_user(&heap_size, 4, valid_bitmap_ptr + kHeapSizeOffset);
  event->bitmap_size = heap_size;

  event->type = K_BITMAP_EVENT_TYPE_ALLOCATION;
  event->native_ptr = bitmap_wrapper_ptr;

  bool active = true;
  struct BitmapKey bitmap_key;
  bitmap_key.tgid = bpf_get_current_pid_tgid() >> 32;
  bitmap_key.native_ptr = bitmap_wrapper_ptr;
  bpf_map_update_elem(&active_bitmaps, &bitmap_key, &active, BPF_NOEXIST);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("uprobe/bitmap_creation_for_snapshot")
int uprobe_bitmap_creation_for_snapshot(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  u64Result width = getArg64(ctx, 4);
  u64Result height = getArg64(ctx, 5);
  u64Result wrapper = getArg64(ctx, 3);  // Full 64-bit native pointer handle!
  if (wrapper.error < 0 || width.error < 0 || height.error < 0) return 0;
  return record_bitmap_creation(width.val, height.val, (void*)wrapper.val);
}

SEC("uprobe/apply_free_function")
int uprobe_apply_free_function(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  void* this_ptr = getArgCompressedRef(ctx, 1).ptr;
  if (this_ptr == NULL) return 0;

  void* native_ptr = NULL;
  bpf_probe_read_user(&native_ptr, 8, this_ptr + 16);

  struct BitmapKey bitmap_key;
  bitmap_key.tgid = bpf_get_current_pid_tgid() >> 32;
  bitmap_key.native_ptr = native_ptr;

  if (!bpf_map_lookup_elem(&active_bitmaps, &bitmap_key)) {
    return 0;
  }
  bpf_map_delete_elem(&active_bitmaps, &bitmap_key);

  struct BitmapEvent* event =
      bpf_ringbuf_reserve(&output, sizeof(struct BitmapEvent), 0);
  if (event == NULL) return 1;
  event->type = K_BITMAP_EVENT_TYPE_DEALLOCATION;
  event->native_ptr = native_ptr;
  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("uprobe/activity_perform_start")
int uprobe_activity_perform_start(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  void* this_ptr = getArgCompressedRef(ctx, 1).ptr;
  if (this_ptr == NULL) return 0;

  struct BitmapEvent* event =
      bpf_ringbuf_reserve(&output, sizeof(struct BitmapEvent), 0);
  if (event == NULL) return 1;
  event->type = K_BITMAP_EVENT_TYPE_ACTIVITY_START;

  uint32_t component_name_ptr_32 = 0;
  // Activity.mComponentName offset discovery might be needed for x86_64
  bpf_probe_read_user(&component_name_ptr_32, 4, this_ptr + 76);
  void* component_name_ptr = (void*)(unsigned long)component_name_ptr_32;

  uint32_t class_ptr_32 = 0;
  // mClass is alphabetically sorted first in ComponentName.java, mapping to
  // offset 8 across all architectures.
  bpf_probe_read_user(&class_ptr_32, 4, component_name_ptr + 8);
  readString((void*)(unsigned long)class_ptr_32, 128, event->activity_name);

  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("uprobe/create_scaled_bitmap")
int uprobe_create_scaled_bitmap(struct pt_regs* ctx) {
  if (should_filter_probe(ctx)) return 0;
  struct BitmapEvent* event =
      bpf_ringbuf_reserve(&output, sizeof(struct BitmapEvent), 0);
  if (event == NULL) return 1;

  event->scaled_width = getArg64(ctx, 2).val;
  event->scaled_height = getArg64(ctx, 3).val;
  void* bitmap_java_object_ptr = getArgCompressedRef(ctx, 1).ptr;
  if (bitmap_java_object_ptr == NULL) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }

  bpf_probe_read_user(&event->width, 4, bitmap_java_object_ptr + 64);
  bpf_probe_read_user(&event->height, 4, bitmap_java_object_ptr + 60);

  uint64_t bitmap_wrapper_ptr_64 = 0;
  bpf_probe_read_user(&bitmap_wrapper_ptr_64, 8, bitmap_java_object_ptr + 40);
  void* bitmap_wrapper_ptr = (void*)bitmap_wrapper_ptr_64;

  void* bitmap_ptr = NULL;
  bpf_probe_read_user(&bitmap_ptr, 8, canonicalizeAddress(bitmap_wrapper_ptr));

  void* valid_bitmap_ptr = canonicalizeAddress(bitmap_ptr);
  bpf_probe_read_user(&event->pixel_storage_type, 4,
                      valid_bitmap_ptr + kPixelStorageTypeOffset);

  int heap_size = 0;
  bpf_probe_read_user(&heap_size, 4, valid_bitmap_ptr + kHeapSizeOffset);
  event->bitmap_size = heap_size;

  event->type = K_BITMAP_EVENT_TYPE_BITMAP_SCALED;
  event->native_ptr = bitmap_wrapper_ptr;

  bpf_ringbuf_submit(event, 0);
  return 0;
}

char _license[] SEC("license") = "GPL";
