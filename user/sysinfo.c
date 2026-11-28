#include "syscall.h"

static void print_str(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    sys_write(1, s, n);
}

static void print_uint(uint64_t val)
{
    char buf[21];
    int idx = 20;
    buf[idx] = '\0';
    if (val == 0) {
        sys_write(1, "0", 1);
        return;
    }
    while (val > 0 && idx > 0) {
        buf[--idx] = (char)('0' + (val % 10ULL));
        val /= 10ULL;
    }
    sys_write(1, &buf[idx], (size_t)(20 - idx));
}

void _start(void)
{
    sysinfo_t info;
    if (sys_sysinfo(&info) != 0) {
        print_str("[sysinfo] SYS_SYSINFO failed!\n");
        sys_exit(1);
    }

    print_str("=== MinKernel Ring 3 System Telemetry (/bin/sysinfo) ===\n");
    print_str("  Caller TID       : ");
    print_uint(sys_gettid());
    print_str("\n  LAPIC Ticks      : ");
    print_uint(info.ticks);
    print_str(" (at 100 Hz)\n  PMM Frames Free  : ");
    print_uint(info.free_frames);
    print_str(" / ");
    print_uint(info.total_frames);
    print_str("\n  Context Switches : ");
    print_uint(info.ctx_switches);
    print_str("\n========================================================\n");

    sys_exit(0);
}
