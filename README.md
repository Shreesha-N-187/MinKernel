<div align="center">

```text
    __|__|__|__      __  __ _       _  __                    _
   |   x86_64  |    |  \/  (_)_ __ | |/ /___ _ __ _ __   ___| |
  =|  MINKERN  |=   | |\/| | | '_ \| ' // _ \ '__| '_ \ / _ \ |
   |  RING 0/3 |    | |  | | | | | | . \  __/ |  | | | |  __/ |
    ""|""|""|""     |_|  |_|_|_| |_|_|\_\___|_|  |_| |_|\___|_|
                     [ VMM | VFS | ELF64 | IPC | Deadlock | Simulators ]
```

### A Freestanding x86_64 Operating System Kernel Built from Scratch

![Architecture](https://img.shields.io/badge/Arch-x86__64-00ADD8?style=flat-square)
![Language](https://img.shields.io/badge/Language-C%20%2F%20ASM-A8B9CC?style=flat-square)
![Bootloader](https://img.shields.io/badge/Bootloader-Limine-blueviolet?style=flat-square)
![Status](https://img.shields.io/badge/Audit-7%2F7%20Pass%20%7C%200%20Leaks-2ea44f?style=flat-square)

*Zero `libc`. Zero host OS dependencies. Pure bare-metal x86_64 running on QEMU.*

</div>

---

## Overview

**MinKernel** is a freestanding, 64-bit operating system kernel written in C and x86_64 assembly (`-ffreestanding -mno-sse -mcmodel=kernel`). Designed to bridge OS theory and bare-metal systems engineering, it implements hardware-enforced **Ring 0 / Ring 3 isolation**, **4-level W^X virtual memory**, **preemptive multitasking**, an **in-memory VFS**, **ELF64 user binary execution**, **blocking UNIX pipes**, **Banker's Algorithm deadlock avoidance**, and **interactive in-kernel OS simulators**—all verified by a built-in zero-leak audit suite.

---

## System Architecture

```text
+-----------------------------------------------------------------------+
|                       RING 3 :: USER SPACE (CPL=3)                    |
|     /bin/hello   |   /bin/sysinfo   |   Fault Isolation (baduser)     |
+---------------------------------+-------------------------------------+
                                  |  SYSCALL / SYSRET (Fast Path)
+---------------------------------v-------------------------------------+
|                      RING 0 :: KERNEL SPACE (CPL=0)                   |
|                                                                       |
|  +------------------+  +------------------+  +---------------------+  |
|  |  Interactive     |  |  Process & IPC   |  |  Deadlock & Audit   |  |
|  |  kshell & Sims   |  |  ELF64 Loader    |  |  Banker's Algorithm |  |
|  |  schedsim/pagesim|  |  4KB UNIX Pipes  |  |  7-Suite 0-Leak Test|  |
|  +------------------+  +------------------+  +---------------------+  |
|  +------------------+  +------------------+  +---------------------+  |
|  |  Memory Manager  |  |  Scheduler/Sync  |  |  Virtual File Sys   |  |
|  |  PMM / 4-Lvl VMM |  |  LAPIC 100 Hz    |  |  In-Memory VFS Tree |  |
|  |  Demand Paging   |  |  Mutex / Sem     |  |  Per-Proc FD Table  |  |
|  +------------------+  +------------------+  +---------------------+  |
+---------------------------------+-------------------------------------+
                                  |  x86_64 Hardware Abstraction
+---------------------------------v-------------------------------------+
|        GDT / IDT / APIC / Serial UART (COM1) / QEMU isa-debug-exit    |
+-----------------------------------------------------------------------+
```

---

## Core Subsystems

| Subsystem | Key Capabilities |
| :--- | :--- |
| **Memory Management** | 4 KiB frame Physical Memory Manager (PMM), 4-level Virtual Memory Manager (W^X enforcement), coalescing kernel heap, demand zero-paging, and Ring 3 stack guard pages. |
| **Execution & Isolation** | Fast `SYSCALL`/`SYSRET` Ring 0 ↔ Ring 3 transitions, compiled C **ELF64** loader, and hardware `#PF` fault isolation (rogue user processes are terminated without crashing the kernel). |
| **Concurrency & Scheduling** | Preemptive multitasking driven by a 100 Hz LAPIC timer, context switching, kernel threads, mutexes, and semaphores. |
| **Virtual File System (VFS)** | Hierarchical in-memory filesystem (`/bin`, `/var/log`, `/etc`) with per-process POSIX-style File Descriptor tables (`open`, `read`, `write`, `seek`, `close`). |
| **UNIX Pipes & IPC** | Blocking 4 KiB ring-buffer pipes, Ring 3 `SYS_PIPE` support, producer-consumer synchronization, `EOF` signaling, and `EPIPE` broken-pipe cleanup. |
| **Deadlock Engine** | **Banker's Algorithm** for safe-sequence verification and unsafe-request rollback, plus circular-wait deadlock detection. |
| **Interactive Simulators** | In-kernel **`schedsim`** (FCFS, SJF, Priority, Round-Robin Gantt charts + AWT/TAT scoreboard) and **`pagesim`** (FIFO, LRU, Optimal + live **Belady's Anomaly**) with Auto-Play, Step-by-Step, and Instant modes. |

---

## Quick Start

### Prerequisites
* `x86_64` cross-compiler (`clang` / `gcc` + `ld.lld` or `x86_64-elf-gcc`)
* `qemu-system-x86_64`
* `xorriso` & `make`

### Build & Run
```bash
git clone [https://github.com/Shreesha-N-187/MinKernel.git](https://github.com/Shreesha-N-187/MinKernel.git)
cd MinKernel
make all && make iso && make run
```

---

## Command Center (`kshell`)

Once booted, MinKernel drops into an interactive serial shell (`minkernel>`):

```text
  [ SYSTEM & FILESYSTEM ]
   |-- fetch              Live kernel, CPU & memory info card
   |-- mem                Physical memory & heap usage bars
   |-- ps                 Active processes & thread states
   |-- tree / ls [path]   Explore the in-memory filesystem
   |-- cat / write / rm   Read, write & manage VFS files (mkdir, touch)
   \-- uname / quit       Kernel uptime / clean zero-leak shutdown

  [ EXECUTION & ISOLATION ]
   |-- exec <path>        Run Ring 3 ELF64 binary (/bin/hello, /bin/sysinfo)
   |-- ring3              Verify Ring 0 -> Ring 3 syscall transition
   \-- baduser / fault    Trigger Ring 3 #PF isolation / CR2 diagnostics

  [ INTERACTIVE SIMULATORS ]
   |-- schedsim [q]       CPU scheduling Gantt chart (FCFS/SJF/Prio/RR)
   \-- pagesim [n|belady] Page replacement (FIFO/LRU/OPT & Belady's Anomaly)

  [ KERNEL VERIFICATION ]
   |-- verify             Run full subsystem audit + leak scoreboard
   |-- deadlocktest       Banker's algorithm & circular-wait detection
   |-- pipetest           Blocking UNIX pipe & EPIPE IPC tests
   |-- proctest           Process spawn, wait & address-space cleanup
   \-- m8test             Deep stress suite (mm, fd, sched, pg, vfs, elf)
```

---

## Sample Output

### Interactive CPU Scheduler (`schedsim`)
```text
[ CPU SCHEDULING SIMULATOR ]
Workload: P1(b=6,p=2) P2(b=3,p=1) P3(b=8,p=4) P4(b=4,p=3) | RR Quantum=3
Mode: [A] Auto-Play  [S] Step-by-Step  [I] Instant  [Q] Quit > Instant

  FCFS    : | P1(6) | P2(3) | P3(8) | P4(4) |
  SJF     : | P2(3) | P4(4) | P1(6) | P3(8) |
  PRIORITY: | P2(3) | P1(6) | P4(4) | P3(8) |
  RR(q=3) : | P1(3) | P2(3) | P3(3) | P4(3) | P1(3) | P3(3) | P4(1) | P3(2) |

+------------+----------+----------+
| ALGORITHM  | AVG WAIT | AVG TAT  |
+------------+----------+----------+
| FCFS       |   8.00   |  13.25   |
| SJF        |   5.75*  |  11.00   |
| PRIORITY   |   6.25   |  11.50   |
| RR         |  10.00   |  15.25   |
+------------+----------+----------+
```

### Full Kernel Audit (`verify`)
```text
+==================================================+
|        MinKernel x86_64 Full Audit Complete      |
|  Suites: 7/7 RAN     |  Frame Delta: 0 leaked    |
+==================================================+
```

---

## License

Developed as an Operating Systems engineering project. Free for educational and research use.
