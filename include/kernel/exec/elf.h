#ifndef MIN_KERNEL_EXEC_ELF_H
#define MIN_KERNEL_EXEC_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool elf64_exec_buffer(const uint8_t *image, size_t image_size, uint64_t *exit_code_out);
bool elf64_exec_path(const char *path, uint64_t *exit_code_out);

struct process;
bool elf64_build_process(
    const uint8_t *image,
    size_t image_size,
    uint64_t ppid,
    struct process **proc_out,
    uint64_t *entry_rip_out,
    uint64_t *entry_rsp_out
);

#endif
