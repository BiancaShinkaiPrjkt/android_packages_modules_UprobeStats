#pragma once
#include <stdint.h>

// Mock x86 pt_regs to support GTest host compilation with ENABLE_LIBBPF
struct pt_regs {
    unsigned long rdi;
    unsigned long rsi;
    unsigned long rdx;
    unsigned long rcx;
    unsigned long r8;
    unsigned long r9;
    unsigned long rsp;
    unsigned long rip;
};
