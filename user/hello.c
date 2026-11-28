#include "syscall.h"

static const char banner[] = "[ELF64 Ring3] Compiled C user binary running from /bin/hello!\n";
static uint64_t bss_counter;
static uint64_t data_magic = 7;

static size_t u_strlen(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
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
    sys_write(1, banner, u_strlen(banner));

    uint64_t tid = sys_gettid();
    sys_write(1, "[ELF64 Ring3] Active TID=", 25);
    print_uint(tid);

    bss_counter += data_magic * 6ULL;
    sys_write(1, ", computed exit status=", 23);
    print_uint(bss_counter);
    sys_write(1, "\n", 1);

    sys_yield();
    sys_exit(bss_counter);
}
