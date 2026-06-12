#include <linux/ptrace.h>
#include <stdint.h>

#include "uprobestats_java_helpers.h"
#include <gtest/gtest.h>

// Mock Globals
static uint64_t g_attach_cookie = 0;
static uint64_t g_stack_value = 0;
static bool g_probe_read_should_fail = false;

// Mock Memory Region Framework
struct MockMemoryRegion {
    const void* addr;
    const void* data;
    uint32_t size;
};

#define MAX_MOCK_REGIONS 8
static MockMemoryRegion g_mock_regions[MAX_MOCK_REGIONS] = {};
static int g_mock_regions_count = 0;

static void register_mock_memory(const void* addr, const void* data, uint32_t size) {
    if (g_mock_regions_count < MAX_MOCK_REGIONS) {
        g_mock_regions[g_mock_regions_count++] = {addr, data, size};
    }
}

static void clear_mock_memory() {
    g_mock_regions_count = 0;
    memset(g_mock_regions, 0, sizeof(g_mock_regions));
}

// Mock Implementations
extern "C" {
uint64_t bpf_get_attach_cookie(struct pt_regs* ctx) {
    (void)ctx;
    return g_attach_cookie;
}

int bpf_probe_read_user(void* dst, uint32_t size, const void* src) {
    if (g_probe_read_should_fail) {
        return -14; // -EFAULT
    }
    // Check registered mock memory regions
    for (int i = 0; i < g_mock_regions_count; ++i) {
        if (src >= g_mock_regions[i].addr &&
            (char*)src + size <= (char*)g_mock_regions[i].addr + g_mock_regions[i].size) {
            uint32_t offset = (char*)src - (char*)g_mock_regions[i].addr;
            memcpy(dst, (char*)g_mock_regions[i].data + offset, size);
            return 0;
        }
    }
    // Fallback for stack reads in should_filter_probe tests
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
        clear_mock_memory();
    }
};

// =============================================================================
// 1. should_filter_probe Tests (Common)
// =============================================================================

TEST_F(UprobeStatsBpfJavaHelpersTest, NoCookieAllows) {
    struct pt_regs regs = {};
    g_attach_cookie = 0;
    EXPECT_EQ(should_filter_probe(&regs), 0);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, NonJitCookieAllows) {
    struct pt_regs regs = {};
    g_attach_cookie = 0x12345678ULL & UPROBE_COOKIE_ID_MASK;
    EXPECT_EQ(should_filter_probe(&regs), 0);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, JitCookieMatchAllows) {
    struct pt_regs regs = {};
    uint64_t method_addr = 0xABCD1234ULL;
    g_attach_cookie = method_addr | UPROBE_COOKIE_JIT_FLAG;
    g_stack_value = method_addr;

    EXPECT_EQ(should_filter_probe(&regs), 0);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, JitCookieMismatchFilters) {
    struct pt_regs regs = {};
    g_attach_cookie = 0xABCD1234ULL | UPROBE_COOKIE_JIT_FLAG;
    g_stack_value = 0x99999999ULL;

    EXPECT_EQ(should_filter_probe(&regs), 1);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, MteTagSanitizationAllows) {
    struct pt_regs regs = {};
    uint64_t method_addr = 0x0011223344556677ULL & UPROBE_COOKIE_ID_MASK;
    g_attach_cookie = method_addr | UPROBE_COOKIE_JIT_FLAG;
    g_stack_value = method_addr | (0xF5ULL << 56);

    EXPECT_EQ(should_filter_probe(&regs), 0);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, StackReadFailureFilters) {
    struct pt_regs regs = {};
    g_attach_cookie = 0xABCD1234ULL | UPROBE_COOKIE_JIT_FLAG;
    g_probe_read_should_fail = true;

    EXPECT_EQ(should_filter_probe(&regs), 1);
}

// =============================================================================
// 2. getArg64 Tests (Arch-Specific Mappings & Stack Spills)
// =============================================================================

TEST_F(UprobeStatsBpfJavaHelpersTest, GetArg64ResolvesCorrectRegistersAndStack) {
    struct pt_regs regs = {};
#if defined(__TARGET_ARCH_arm64)
    // ARM64 passes 8 args in registers
    regs.regs[0] = 0x1111ULL;
    regs.regs[7] = 0x7777ULL;
    EXPECT_EQ(getArg64(&regs, 0).val, 0x1111ULL);
    EXPECT_EQ(getArg64(&regs, 7).val, 0x7777ULL);

    // Spills to stack at index 8. Mock stack value at offset 0
    uint64_t mock_stack[1] = { 0x8888ULL };
    regs.sp = (uintptr_t)mock_stack;
    register_mock_memory(mock_stack, mock_stack, sizeof(mock_stack));
    EXPECT_EQ(getArg64(&regs, 8).val, 0x8888ULL);
#elif defined(__TARGET_ARCH_x86)
    // x86-64 passes 6 args in registers
    regs.rdi = 0x1111ULL;
    regs.r9 = 0x6666ULL;
    EXPECT_EQ(getArg64(&regs, 0).val, 0x1111ULL);
    EXPECT_EQ(getArg64(&regs, 5).val, 0x6666ULL);

    // Spills to stack at index 6.
    // x86 has return address bias (8 bytes). Stack arg 6 starts at SP + 8.
    uint64_t mock_stack[2] = {
        0xFEEDULL, // Return address (offset 0)
        0x8888ULL  // Arg 6 (offset 8)
    };
    regs.rsp = (uintptr_t)mock_stack;
    register_mock_memory(mock_stack, mock_stack, sizeof(mock_stack));
    EXPECT_EQ(getArg64(&regs, 6).val, 0x8888ULL);
#endif
}

// =============================================================================
// 3. canonicalizeAddress Tests (MTE/TBI Pointer Tag Stripping)
// =============================================================================

TEST_F(UprobeStatsBpfJavaHelpersTest, CanonicalizeAddressBehavesCorrectly) {
    void* tagged_addr = (void*)0xF500112233445566ULL;
#if defined(__TARGET_ARCH_arm64)
    // ARM64 strips top-byte tags
    EXPECT_EQ(canonicalizeAddress(tagged_addr), (void*)0x0000112233445566ULL);
#elif defined(__TARGET_ARCH_x86)
    // x86 preserves the tagged pointer as-is (no-op)
    EXPECT_EQ(canonicalizeAddress(tagged_addr), tagged_addr);
#endif
}

// =============================================================================
// 4. getJitMethodStackFrame Tests (Dynamic JIT Frame Resolution)
// =============================================================================

TEST_F(UprobeStatsBpfJavaHelpersTest, GetJitMethodStackFrameResolvesCorrectly) {
    struct pt_regs regs = {};
#if defined(__TARGET_ARCH_arm64)
    regs.regs[0] = 0x16; // offset parameter (22 bytes)
    regs.sp = 0x1000;
#elif defined(__TARGET_ARCH_x86)
    regs.rdi = 0x16; // offset parameter (22 bytes)
    regs.rsp = 0x1000;
#endif
    EXPECT_EQ((uintptr_t)getJitMethodStackFrame(&regs), 0x1016ULL);
}

// =============================================================================
// 5. readJavaStringAsBytes Tests (Latin-1 & UTF-16 String Parsing)
// =============================================================================

struct MockJavaString {
    char pad1[8];
    uint32_t count;
    char pad2[4];
    char value[32];
};

TEST_F(UprobeStatsBpfJavaHelpersTest, ReadJavaStringAsBytesLatin1Succeeds) {
    MockJavaString mock_str = {
        .pad1 = {},
        .count = (5 << 1) | 0, // len = 5, Latin-1
        .pad2 = {},
        .value = "hello"
    };
    register_mock_memory(&mock_str, &mock_str, sizeof(mock_str));

    struct JavaStringBytes dest = {};
    int ret = readJavaStringAsBytes(&mock_str, sizeof(dest.data), &dest);

    EXPECT_EQ(ret, 5);
    EXPECT_EQ(dest.encoding, 0);
    EXPECT_EQ(dest.original_char_count, 5);
    EXPECT_EQ(dest.length_bytes, 5);
    EXPECT_STREQ(dest.data, "hello");
}

TEST_F(UprobeStatsBpfJavaHelpersTest, ReadJavaStringAsBytesUtf16Succeeds) {
    MockJavaString mock_str = {
        .pad1 = {},
        .count = (5 << 1) | 1, // len = 5, UTF-16
        .pad2 = {},
        .value = "h\0e\0l\0l\0o\0"
    };
    register_mock_memory(&mock_str, &mock_str, sizeof(mock_str));

    struct JavaStringBytes dest = {};
    int ret = readJavaStringAsBytes(&mock_str, sizeof(dest.data), &dest);

    EXPECT_EQ(ret, 10); // 5 chars * 2 bytes = 10 bytes
    EXPECT_EQ(dest.encoding, 1);
    EXPECT_EQ(dest.original_char_count, 5);
    EXPECT_EQ(dest.length_bytes, 10);
    EXPECT_EQ(memcmp(dest.data, "h\0e\0l\0l\0o\0", 10), 0);
}

TEST_F(UprobeStatsBpfJavaHelpersTest, ReadJavaStringAsBytesUtf16AlignsCapping) {
    MockJavaString mock_str = {
        .pad1 = {},
        .count = (5 << 1) | 1, // len = 5, UTF-16 (needs 10 bytes)
        .pad2 = {},
        .value = "h\0e\0l\0l\0o\0"
    };
    register_mock_memory(&mock_str, &mock_str, sizeof(mock_str));

    struct JavaStringBytes dest = {};
    // Cap maximum data bytes to 7.
    // UTF-16 aligns even: maxBytes = 7 & ~1 = 6 bytes (3 chars)
    int ret = readJavaStringAsBytes(&mock_str, 7, &dest);

    EXPECT_EQ(ret, 6);
    EXPECT_EQ(dest.encoding, 1);
    EXPECT_EQ(dest.original_char_count, 5);
    EXPECT_EQ(dest.length_bytes, 6);
    EXPECT_EQ(memcmp(dest.data, "h\0e\0l\0l\0", 6), 0);
}
