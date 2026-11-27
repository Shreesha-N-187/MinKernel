BITS 64

section .rodata
align 16

global _binary_hello_elf_start
global _binary_hello_elf_end
_binary_hello_elf_start:
    incbin "build/user/hello.elf"
_binary_hello_elf_end:

align 16
global _binary_sysinfo_elf_start
global _binary_sysinfo_elf_end
_binary_sysinfo_elf_start:
    incbin "build/user/sysinfo.elf"
_binary_sysinfo_elf_end:

section .note.GNU-stack noalloc noexec nowrite
