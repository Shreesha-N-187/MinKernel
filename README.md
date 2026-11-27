# MinKernel (x86-64 Bare-Metal OS Kernel)

MinKernel is a freestanding x86-64 OS kernel booting via Limine v6 in 64-bit long mode.
It enforces W^X paging, preemptive multitasking, ramfs VFS, Ring 3 syscalls,
isolated per-process PML4 (CR3) address spaces, and an ELF64 binary loader.

## M2 Deliverables (Completed & Independent of M1)

1. Boot & CPU Tables (entry.asm, gdt.c, idt.c, exceptions.c)
2. Memory Management (pmm.c, vmm.c, heap.c) - 4 KiB frame PMM, 4-level W^X VMM, coalescing heap
3. Per-Process Isolation (vmm_create_user_pml4, vmm_destroy_user_pml4) - private CR3 per process
4. Preemptive Scheduler & Sync (lapic.c, sched.c, sync.c) - 100 Hz LAPIC timer, kthreads, mutexes
5. VFS (ramfs) & Serial kshell (vfs.c, kshell.c) - ls, cat, mkdir, touch, write, ps, mem, exec, quit
6. Syscalls & ELF64 Loader (syscall.c, syscall_entry.asm, elf.c) - fast syscall/sysret + /bin/hello

## Build & Run

Run: make clean && make run
At minkernel>, run: exec /bin/hello
At minkernel>, run: quit (or Ctrl-A then x) to exit QEMU.

## M1 Integration Contract (When Storage/FS Is Ready)

1. VFS Mount (src/fs/vfs.c): Mount M1 block-backed filesystem node at /mnt.
2. File Syscalls (src/arch/x86_64/syscall.c): Add SYS_OPEN, SYS_READ, SYS_CLOSE over VFS.
