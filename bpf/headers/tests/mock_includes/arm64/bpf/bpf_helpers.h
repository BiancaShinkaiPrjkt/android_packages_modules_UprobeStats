#pragma once
#include <stdint.h>

struct pt_regs;

extern "C" {
uint64_t bpf_get_attach_cookie(struct pt_regs* ctx);
int bpf_probe_read_user(void* dst, uint32_t size, const void* src);
}
