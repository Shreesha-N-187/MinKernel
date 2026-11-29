CC := clang
AS := nasm
LD := ld.lld
XORRISO := xorriso
QEMU := qemu-system-x86_64

LIMINE_SHARE := /opt/homebrew/Cellar/limine/12.11.1/share/limine
OVMF_CODE := /opt/homebrew/share/qemu/edk2-x86_64-code.fd

BUILD_DIR := build
ISO_ROOT := $(BUILD_DIR)/iso_root
KERNEL_ELF := $(BUILD_DIR)/minkernel.elf
KERNEL_ISO := $(BUILD_DIR)/minkernel.iso

CFLAGS := \
	--target=x86_64-unknown-none-elf \
	-ffreestanding \
	-fno-stack-protector \
	-fno-stack-check \
	-fno-lto \
	-fno-pic \
	-fno-pie \
	-m64 \
	-march=x86-64 \
	-mno-80387 \
	-mno-mmx \
	-mno-sse \
	-mno-sse2 \
	-mno-red-zone \
	-mcmodel=kernel \
	-O2 \
	-Wall \
	-Wextra \
	-Werror \
	-std=c11 \
	-Iinclude \
	-Ivendor/limine

ASFLAGS := -f elf64

LDFLAGS := \
	-m elf_x86_64 \
	-nostdlib \
	-static \
	-z max-page-size=0x1000 \
	-T linker.ld

C_SRCS := \
	src/arch/x86_64/exception_dispatch.c \
	src/arch/x86_64/exceptions.c \
	src/arch/x86_64/gdt.c \
	src/arch/x86_64/idt.c \
	src/arch/x86_64/pic.c \
	src/arch/x86_64/irq.c \
	src/arch/x86_64/lapic.c \
	src/arch/x86_64/syscall.c \
	src/drivers/serial.c \
	src/drivers/pit.c \
	src/mm/pmm.c \
	src/mm/vmm.c \
	src/mm/heap.c \
	src/proc/proc.c \
	src/ipc/pipe.c \
	src/sched/sched.c \
	src/sync/sync.c \
	src/sync/banker.c \
	src/fs/vfs.c \
	src/exec/elf.c \
	src/shell/kshell.c \
	src/kernel/main.c

ASM_SRCS := \
	src/arch/x86_64/entry.asm \
	src/arch/x86_64/exception_stubs.asm \
	src/arch/x86_64/gdt_reload.asm \
	src/arch/x86_64/irq_stubs.asm \
	src/arch/x86_64/context_switch.asm \
	src/arch/x86_64/syscall_entry.asm \
	src/exec/user_blobs.asm

OBJS := \
	$(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SRCS)) \
	$(patsubst %.asm,$(BUILD_DIR)/%.o,$(ASM_SRCS))

.PHONY: all iso run clean

all: $(KERNEL_ELF)

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.asm
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) $< -o $@

build/user/hello.elf: user/hello.c user/syscall.h user/linker.ld
	mkdir -p build/user
	$(CC) --target=x86_64-unknown-none-elf -ffreestanding -fno-stack-protector -fno-pic -fno-pie -m64 -march=x86-64 -mno-80387 -mno-mmx -mno-sse -mno-sse2 -mcmodel=small -O2 -Wall -Wextra -Werror -std=c11 -c user/hello.c -o build/user/hello_c.o
	$(LD) -m elf_x86_64 -nostdlib -static -z max-page-size=0x1000 -T user/linker.ld build/user/hello_c.o -o $@

build/user/sysinfo.elf: user/sysinfo.c user/syscall.h user/linker.ld
	mkdir -p build/user
	$(CC) --target=x86_64-unknown-none-elf -ffreestanding -fno-stack-protector -fno-pic -fno-pie -m64 -march=x86-64 -mno-80387 -mno-mmx -mno-sse -mno-sse2 -mcmodel=small -O2 -Wall -Wextra -Werror -std=c11 -c user/sysinfo.c -o build/user/sysinfo_c.o
	$(LD) -m elf_x86_64 -nostdlib -static -z max-page-size=0x1000 -T user/linker.ld build/user/sysinfo_c.o -o $@

build/src/exec/user_blobs.o: build/user/hello.elf build/user/sysinfo.elf


$(KERNEL_ELF): $(OBJS) linker.ld
	$(LD) $(LDFLAGS) $(OBJS) -o $@

iso: $(KERNEL_ISO)

$(KERNEL_ISO): $(KERNEL_ELF) limine.conf
	rm -rf $(ISO_ROOT)
	mkdir -p $(ISO_ROOT)/boot
	mkdir -p $(ISO_ROOT)/EFI/BOOT
	cp $(KERNEL_ELF) $(ISO_ROOT)/boot/minkernel.elf
	cp limine.conf $(ISO_ROOT)/EFI/BOOT/limine.conf
	cp $(LIMINE_SHARE)/BOOTX64.EFI $(ISO_ROOT)/EFI/BOOT/BOOTX64.EFI
	cp $(LIMINE_SHARE)/limine-uefi-cd.bin $(ISO_ROOT)/boot/limine-uefi-cd.bin
	$(XORRISO) -as mkisofs \
		-R -r -J \
		-e boot/limine-uefi-cd.bin \
		-no-emul-boot \
		-isohybrid-gpt-basdat \
		-o $(KERNEL_ISO) \
		$(ISO_ROOT)

run: $(KERNEL_ISO)
	$(QEMU) \
		-machine q35 \
		-cpu qemu64 \
		-m 256M \
		-drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
		-cdrom $(KERNEL_ISO) \
		-serial mon:stdio \
		-display none \
		-device isa-debug-exit,iobase=0xf4,iosize=0x04 \
		-no-reboot; status=$$?; [ $$status -eq 1 ] && exit 0 || exit $$status

clean:
	rm -rf $(BUILD_DIR)
