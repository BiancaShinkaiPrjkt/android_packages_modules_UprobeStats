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

#include "uprobestats_java_helpers.h"

#define OFFSET_INTENT_COMPONENT 20
#define OFFSET_COMPONENT_PACKAGE 12
#define OFFSET_COMPONENT_CLASS 8

/**
 * readIntentComponent - Reads the ComponentName pointer from an Intent object.
 */
static __always_inline __attribute__((unused)) ptrResult
readIntentComponent(void* intentPtr) {
  return readCompressedRef(intentPtr + OFFSET_INTENT_COMPONENT);
}

#define OFFSET_INTENT_ACTION 8
#define OFFSET_INTENT_PACKAGE 48

/**
 * readIntentActionAsBytes - Reads the action string from an Intent object
 * into a JavaStringBytes struct.
 */
static __always_inline __attribute__((unused)) int readIntentActionAsBytes(
    void* intentPtr, unsigned int maxDataLength, struct JavaStringBytes* dest) {
  ptrResult res = readCompressedRef(intentPtr + OFFSET_INTENT_ACTION);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}

/**
 * readIntentPackageAsBytes - Reads the package name string from an Intent object
 * into a JavaStringBytes struct.
 */
static __always_inline __attribute__((unused)) int readIntentPackageAsBytes(
    void* intentPtr, unsigned int maxDataLength, struct JavaStringBytes* dest) {
  ptrResult res = readCompressedRef(intentPtr + OFFSET_INTENT_PACKAGE);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}

/**
 * readComponentPackage - Reads the package name string from a ComponentName
 * object.
 */
static __always_inline __attribute__((unused)) int readComponentPackage(
    void* compPtr, unsigned int maxDataLength, struct JavaStringBytes* dest) {
  ptrResult res = readCompressedRef(compPtr + OFFSET_COMPONENT_PACKAGE);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}

/**
 * readComponentClass - Reads the class name string from a ComponentName object.
 */
static __always_inline __attribute__((unused)) int readComponentClass(
    void* compPtr, unsigned int maxDataLength, struct JavaStringBytes* dest) {
  ptrResult res = readCompressedRef(compPtr + OFFSET_COMPONENT_CLASS);
  if (res.error < 0) return res.error;
  return readJavaStringAsBytes(res.ptr, maxDataLength, dest);
}

