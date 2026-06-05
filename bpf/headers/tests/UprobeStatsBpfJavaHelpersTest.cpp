#include <linux/ptrace.h>
#include <stdint.h>

// Define target arch to compile the correct path in uprobestats_bpf_core.h
#ifndef __TARGET_ARCH_arm64
#define __TARGET_ARCH_arm64
#endif

#include "uprobestats_java_helpers.h"
#include <gtest/gtest.h>

// Mock Globals
static uint64_t g_attach_cookie = 0;
static uint64_t g_stack_value = 0;
static bool g_probe_read_should_fail = false;

// Mock Implementations
extern "C" {
uint64_t bpf_get_attach_cookie(struct pt_regs* ctx) {
    (void)ctx;
    return g_attach_cookie;
}

int bpf_probe_read_user(void* dst, uint32_t size, const void* src) {
    (void)src; // In test, we ignore the actual src address and copy our mock value
    if (g_probe_read_should_fail) {
        return -14; // -EFAULT
    }
    if (size == sizeof(uint64_t)) {
        *(uint64_t*)dst = g_stack_value;
        return 0;
    }
    return -22; // -EINVAL
}
}

class UprobeStatsBpfJavaHelpersTest : public ::testing::Test {
  protected:
    void SetUp() override {
        g_attach_cookie = 0;
        g_stack_value = 0;
        g_probe_read_should_fail = false;
    }
};

// 1. Allow by default when cookie is 0
TEST_F(UprobeStatsBpfJavaHelpersTest, NoCookieAllows) {
    struct pt_regs regs = {};
    g_attach_cookie = 0;
    EXPECT_EQ(should_filter_probe(&regs), 0);
}

// 2. Allow immediately if not a JIT cookie (e.g. AOT cookie)
TEST_F(UprobeStatsBpfJavaHelpersTest, NonJitCookieAllows) {
    struct pt_regs regs = {};
    // Cookie without JIT flag set
    g_attach_cookie = 0x12345678ULL & UPROBE_COOKIE_ID_MASK;
    EXPECT_EQ(should_filter_probe(&regs), 0);
}

// 3. JIT Cookie matches the actual ArtMethod pointer on the stack
TEST_F(UprobeStatsBpfJavaHelpersTest, JitCookieMatchAllows) {
    struct pt_regs regs = {};
    uint64_t method_addr = 0xABCD1234ULL;
    g_attach_cookie = method_addr | UPROBE_COOKIE_JIT_FLAG;
    g_stack_value = method_addr;

    EXPECT_EQ(should_filter_probe(&regs), 0);
}

// 4. JIT Cookie mismatch filters the probe execution
TEST_F(UprobeStatsBpfJavaHelpersTest, JitCookieMismatchFilters) {
    struct pt_regs regs = {};
    g_attach_cookie = 0xABCD1234ULL | UPROBE_COOKIE_JIT_FLAG;
    g_stack_value = 0x99999999ULL; // Mismatched method pointer

    EXPECT_EQ(should_filter_probe(&regs), 1);
}

// 5. JIT Cookie matches even if the stack contains tagged MTE/TBI pointers
TEST_F(UprobeStatsBpfJavaHelpersTest, MteTagSanitizationAllows) {
    struct pt_regs regs = {};
    uint64_t method_addr = 0x0011223344556677ULL & UPROBE_COOKIE_ID_MASK;
    g_attach_cookie = method_addr | UPROBE_COOKIE_JIT_FLAG;

    // Stack has top-byte set to 0xF5 (tagged pointer)
    g_stack_value = method_addr | (0xF5ULL << 56);

    EXPECT_EQ(should_filter_probe(&regs), 0);
}

// 6. Defensive filter on stack read failure
TEST_F(UprobeStatsBpfJavaHelpersTest, StackReadFailureFilters) {
    struct pt_regs regs = {};
    g_attach_cookie = 0xABCD1234ULL | UPROBE_COOKIE_JIT_FLAG;
    g_probe_read_should_fail = true;

    EXPECT_EQ(should_filter_probe(&regs), 1);
}
