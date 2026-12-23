# COS — сборка и запуск.
#
# Требуется: rustup (toolchain из rust-toolchain.toml ставится автоматически),
# qemu-system-x86_64, OVMF (edk2-ovmf / ovmf), mkfs.fat (dosfstools), python3 (для make test).
#
#   make                — собрать всё и образ диска build/disk.img
#   make run            — запустить в QEMU (окно + журнал COM1 в терминале)
#   make run-nographic  — без окна: консоль ОС через COM1 в этом терминале
#   make debug          — QEMU ждёт GDB на :1234 (во втором терминале: make gdb)
#   make test           — автоматический прогон: загрузка, команды shell, ring 3
#                         (SMP=4 make test — те же проверки на 4 CPU, по шагу на каждый AP)
#   make image          — пересоздать образ диска с нуля
#   make help           — все цели

SHELL := /bin/bash
HOST := $(shell rustc -vV | sed -n 's/^host: //p')
CARGO ?= cargo
IMG := build/disk.img
IMG_SIZE_MB ?= 64
FAT ?= 32
# Opt-in boot inventory; never mounts or probes another volume.
VOLUME_INVENTORY ?= 0
ifeq ($(VOLUME_INVENTORY),1)
VOLUME_FEATURE := volume-inventory
VOLUME_SMOKE := --volume-inventory
endif
MEM ?= 256M
SMP ?= 2
KVM ?= 0

KERNEL_TARGET := kernel/x86_64-cos-kernel.json
KERNEL_ELF := target/x86_64-cos-kernel/release/kernel
STUB_EFI := target/x86_64-unknown-uefi/release/uefi-stub.efi
USER_DIR := target/x86_64-unknown-none/release
USER_PROGRAMS := hello greet spin fault filetest guidemo eventdemo paint notes sysinfo files settings netdemo sigtest mmaptest dynload orphan heaptest pipetest threadtest cowtest memlimit tcpdemo release-preflight slot-preview boot-health cert-inspect assistant-preview ls grep getenv
USER_ELFS := $(addprefix $(USER_DIR)/,$(USER_PROGRAMS))
MKIMAGE := target/$(HOST)/release/mkimage
DISK_FILES := $(shell find disk -type f 2>/dev/null | sed 's/ /\\ /g')
BUILD_STD := -Zjson-target-spec -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem
# WP9.1: 5-байтовый NOP на входе каждой функции ядра (и build-std) — любой вход
# заменяется одной инструкцией `jmp rel32`; цель ищется по имени через kallsyms.
KERNEL_RUSTFLAGS := -Zpatchable-function-entry=5

# Прошивка: единый образ OVMF для -bios или пара CODE/VARS для pflash.
OVMF ?= $(firstword $(wildcard /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.fd \
	/usr/share/ovmf/OVMF.fd /usr/share/OVMF/OVMF.fd /usr/share/qemu/OVMF.fd /usr/share/edk2/ovmf/OVMF.fd))
OVMF_CODE ?= $(firstword $(wildcard /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
	/usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/edk2/x64/OVMF_CODE.4m.fd /usr/share/edk2-ovmf/x64/OVMF_CODE.fd))
OVMF_VARS ?= $(firstword $(wildcard /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd \
	/usr/share/edk2/ovmf/OVMF_VARS.fd /usr/share/edk2/x64/OVMF_VARS.4m.fd /usr/share/edk2-ovmf/x64/OVMF_VARS.fd))

ifneq ($(OVMF),)
FIRMWARE := -bios $(OVMF)
else ifneq ($(OVMF_CODE),)
FIRMWARE := -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) -drive if=pflash,format=raw,file=build/OVMF_VARS.fd
endif

QEMU ?= qemu-system-x86_64
# WP10.1: SMEP и SMAP в TCG включаются явно (KVM=1 переопределяет -cpu host).
QEMU_BASE := -machine pc -m $(MEM) -smp $(SMP) -cpu qemu64,+smep,+smap $(FIRMWARE) \
	-device ich9-ahci,id=ahci \
	-drive file=$(IMG),format=raw,if=none,id=sata0 \
	-device ide-hd,bus=ahci.0,drive=sata0 \
	-netdev user,id=net0 \
	-device e1000,netdev=net0 \
	-no-reboot \
	-display sdl,show-cursor=off
# WP9.4 opt-in receives only a typed accelerator selector.
# Ordinary make test and run/debug still use the original QEMU_EXTRA.
override WP94_SMOKE_EXTERNAL_EXTRA := $(filter command environment,$(origin QEMU_EXTRA))
override WP94_SMOKE_KVM_FLAG :=
QEMU_EXTRA :=
ifeq ($(KVM),1)
QEMU_EXTRA := -enable-kvm -cpu host
override WP94_SMOKE_KVM_FLAG := --kvm
endif
QEMU_BASE += $(QEMU_EXTRA)

LLVM_BIN := $(shell rustc --print sysroot)/lib/rustlib/$(HOST)/bin

# AP-5: проверяем и конечный ELF, и все .ko, даже при повторной сборке.
# Ошибка дизассемблера тоже прерывает сборку.
define check_soft_float
	@set -e -o pipefail; for bin in $(1); do \
		$(LLVM_BIN)/llvm-objdump -d --no-show-raw-insn "$$bin" | \
		awk -v bin="$$bin" '$$1 ~ /^[0-9a-f]+:$$/ && (/%([xyz]?mm[0-9]+|st\()/ || $$2 ~ /^f[a-z0-9]+$$/) { \
			if (!bad++) print bin ": AP-5: " $$0 > "/dev/stderr" \
		} END {exit (bad != 0)}'; \
	done
endef

# WP2.3: разделяемые библиотеки (.so) для /lib. x86_64-unknown-none не умеет
# cdylib, поэтому две стадии: объект с PIC (-Z plt=yes — вызовы экспортов через
# PLT) и компоновка rust-lld из тулчейна (-shared, SysV-хэш для DT_HASH,
# RELRO + немедленное связывание).
SO_DIR := build/so
SO_NAMES := libdemo
SO_LIBS := $(addprefix $(SO_DIR)/,$(addsuffix .so,$(SO_NAMES)))
RUST_LLD := $(LLVM_BIN)/rust-lld
# WP4.2: -D warnings — как [workspace.lints] у крейтов cargo.
SO_RUSTC := rustc --edition 2024 --target x86_64-unknown-none --crate-type lib --emit=obj \
	-C opt-level=2 -C relocation-model=pic -C panic=abort -Z plt=yes -D warnings
SO_LINK := $(RUST_LLD) -flavor gnu -shared --hash-style=sysv -z relro -z now

# WP3.1: модули ядра (.ko) — тот же PIC ET_DYN, но под требования ядра:
# x86_64-unknown-none уже soft-float и без red zone; frame pointer нужен для
# бэктрейсов ядра. Модуль с SSE/AVX-регистрами отвергается при сборке.
MOD_DIR := build/modules
MOD_NAMES := hello badimport lpfix
# WP9.4 test modules exist only in the opt-in FAT. Ordinary images stay stock.
WP94_HEAP := $(filter wp94-module-heap wp94-heap-witness,$(KERNEL_FEATURES))
WP94_WITNESS := $(filter wp94-heap-witness,$(KERNEL_FEATURES))
WP94_MODE := $(if $(WP94_WITNESS),witness,$(if $(WP94_HEAP),heap,off))
ifneq ($(WP94_HEAP),)
MOD_NAMES += wp94_leakcheck wp94_initfail
endif
MOD_KOS := $(addprefix $(MOD_DIR)/,$(addsuffix .ko,$(MOD_NAMES)))

.PHONY: all build cargo kernel stub user tools image run run-nographic debug gdb test unit backup addr2line \
	inspect fsck snapshot clean help check-ovmf safety fuzz

all: build

build: cargo
	@$(MAKE) --no-print-directory $(IMG)

cargo: kernel stub user tools

kernel:
	RUSTFLAGS="$(strip $(KERNEL_RUSTFLAGS) $(RUSTFLAGS))" \
		$(CARGO) build -p kernel --release --target $(KERNEL_TARGET) $(BUILD_STD) $(if $(strip $(KERNEL_FEATURES) $(VOLUME_FEATURE)),--features "$(strip $(KERNEL_FEATURES) $(VOLUME_FEATURE))")
	$(call check_soft_float,$(KERNEL_ELF))

stub:
ifeq ($(QAH_WP94_BOOT_EFI_REPRO),1)
	$(CARGO) rustc -p uefi-stub --release --target x86_64-unknown-uefi -- -C link-arg=/DEBUG:NONE
else
	$(CARGO) build -p uefi-stub --release --target x86_64-unknown-uefi
endif

user:
	$(CARGO) build -p userland --release --target x86_64-unknown-none --bins

tools:
	$(CARGO) build -p mkimage --release --target $(HOST)

# Образ пересобирается только при изменении входных файлов, поэтому файлы,
# созданные внутри ОС командой write, переживают повторный `make run`.
$(SO_DIR)/%.so: userland/so/%.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name $* $< -o $(SO_DIR)/$*.o
	$(SO_LINK) -soname $*.so -o $@ $(SO_DIR)/$*.o

$(MOD_DIR)/%.ko: kernel/modules/%.rs
	@mkdir -p $(MOD_DIR)
	$(SO_RUSTC) -C force-frame-pointers=yes --crate-name $* $< -o $(MOD_DIR)/$*.o
	$(SO_LINK) -soname $*.ko -o $@ $(MOD_DIR)/$*.o

.PHONY: check-modules
check-modules: $(MOD_KOS)
	$(call check_soft_float,$(MOD_KOS))

# Toggling feature can restore an older cached Cargo ELF. Repackage only
# when the chosen mode changes, rather than reformatting on every build.
.PHONY: volume-inventory-mode-check
build/.volume-inventory-mode: volume-inventory-mode-check
	@mkdir -p build
	@if [[ "$$(cat $@ 2>/dev/null)" != "$(if $(VOLUME_FEATURE),on,off)" ]]; then \
		printf '%s\n' "$(if $(VOLUME_FEATURE),on,off)" > $@.tmp && mv -- $@.tmp $@; \
	fi

.PHONY: wp94-heap-mode-check
build/.wp94-heap-mode: wp94-heap-mode-check
	@mkdir -p build
	@if [[ "$$(cat $@ 2>/dev/null)" != "$(WP94_MODE)" ]]; then \
		printf '%s\n' "$(WP94_MODE)" > $@.tmp && mv -- $@.tmp $@; \
	fi

$(IMG): build/.volume-inventory-mode build/.wp94-heap-mode $(KERNEL_ELF) tools/kallsyms.py $(STUB_EFI) $(USER_ELFS) $(SO_LIBS) $(MOD_KOS) $(MKIMAGE) $(DISK_FILES) | check-modules
	@command -v mkfs.fat >/dev/null || { echo "mkfs.fat not found: install dosfstools"; exit 1; }
	@mkdir -p build
	rm -rf build/root
	mkdir -p build/root/EFI/BOOT build/root/bin build/root/lib/modules
	cp $(STUB_EFI) build/root/EFI/BOOT/BOOTX64.EFI
	cp $(KERNEL_ELF) build/kernel.elf
	python3 tools/kallsyms.py $(LLVM_BIN)/llvm-nm build/kernel.elf
	cp build/kernel.elf build/root/kernel.elf
	for p in $(USER_PROGRAMS); do cp $(USER_DIR)/$$p build/root/bin/$$p.elf; done
	cp $(SO_LIBS) build/root/lib/
	cp $(MOD_KOS) build/root/lib/modules/
	cp -r disk/. build/root/
	rm -f build/disk.img.tmp
	mkfs.fat -F $(FAT) -n COSDISK -C build/disk.img.tmp $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
	$(MKIMAGE) put build/disk.img.tmp build/root
	mv build/disk.img.tmp $(IMG)
	@echo "Disk image ready: $(IMG) (FAT$(FAT), $(IMG_SIZE_MB) MiB)"

image:
	rm -f build/disk.img
	@$(MAKE) --no-print-directory build

check-ovmf:
	@if [ -z "$(FIRMWARE)" ]; then \
		echo "OVMF firmware not found. Install it (Arch: edk2-ovmf, Debian/Ubuntu: ovmf, Fedora: edk2-ovmf)"; \
		echo "or pass OVMF=/path/to/OVMF.fd"; exit 1; fi
	@if [ -z "$(OVMF)" ] && [ ! -f build/OVMF_VARS.fd ]; then cp $(OVMF_VARS) build/OVMF_VARS.fd; fi

run: build check-ovmf
	$(QEMU) $(QEMU_BASE) -serial stdio

run-nographic: build check-ovmf
	$(QEMU) $(QEMU_BASE) -nographic

debug: build check-ovmf
	@echo ">>> QEMU is waiting for GDB on localhost:1234 - run 'make gdb' in another terminal"
	$(QEMU) $(QEMU_BASE) -serial stdio -s -S

gdb:
	gdb build/kernel.elf -ex "target remote localhost:1234" -ex "hbreak _start" -ex "continue"

# WP4.3: хост-тесты abi (ELF, sysv_hash против таблицы rust-lld) и fat (mkfs.fat-образ).
unit: $(SO_LIBS)
	$(CARGO) test -p abi -p fat --target $(HOST)
	@mkdir -p build
	rustc --edition=2024 --test tools/crashdump_test.rs -o build/crashdump-test
	build/crashdump-test
	rustc --edition=2024 --test -D warnings tools/scheduler_affinity_test.rs -o build/scheduler-affinity-test
	build/scheduler-affinity-test
	rustc --edition=2024 --test -D warnings tools/wp86_lapic_test.rs -o build/wp86-lapic-test
	build/wp86-lapic-test
	rustc --edition=2024 --test tools/slot_preview_test.rs -o build/slot-preview-test
	build/slot-preview-test
	@mkdir -p build/boot-health-test
	rustc --edition=2024 --crate-type=rlib --crate-name abi abi/src/lib.rs -o build/boot-health-test/libabi.rlib
	rustc --edition=2024 --test tools/boot_health_test.rs --extern abi=build/boot-health-test/libabi.rlib -o build/boot-health-test/suite
	build/boot-health-test/suite
	rustc --edition=2024 --test tools/wp165_cert_test.rs -o build/wp165-cert-test
	build/wp165-cert-test
	python3 -B tools/wp166_preview_fixtures.py
	rustc --edition=2024 --test tools/wp166_preview_test.rs -o build/wp166-preview-test
	build/wp166-preview-test
	python3 -B tools/test_demo.py
	python3 -B tools/test_native_gui_smoke.py

# WP4.9: механическая проверка INV-10 - у каждого unsafe есть // SAFETY: или # Safety.
safety:
	python3 tools/check_safety.py

# WP4.4: фаззинг парсеров на хосте (ELF, FAT, сеть). `ITER=100000 make fuzz`.
fuzz:
	$(CARGO) test -p abi --test fuzz_elf -- --nocapture
	$(CARGO) test -p abi --test fuzz_net -- --nocapture
	$(CARGO) test -p fat --test fuzz_fat -- --nocapture

# A single verbatim preparation recipe shared with the stock test entry.
# Host-only target builds identical FAT contents but never invokes smoketest.
define make_test_fat
	@test -d build/root || { echo "build/root missing: run make build first"; exit 1; }
	rm -f build/test.img
	mkfs.fat -F $(FAT) -n COSDISK -C build/test.img $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
	$(MKIMAGE) put build/test.img build/root >/dev/null
	$(MKIMAGE) put build/test.img tools/fixtures >/dev/null
endef

.PHONY: wp94-host-test-image
wp94-host-test-image: build
	$(make_test_fat)

test: build check-ovmf unit safety
ifeq ($(QAH_WP94_RUNTIME_AUDIT),1)
	@test -z "$(WP94_SMOKE_EXTERNAL_EXTRA)" && test "$(KVM)" = 1 || { echo "WP9.4: runtime audit needs stock KVM=1 and no supplied QEMU_EXTRA" >&2; exit 2; }
endif
ifneq ($(WP94_HEAP),)
	@test -z "$(WP94_SMOKE_EXTERNAL_EXTRA)" || { echo "WP9.4: external QEMU_EXTRA is not qualification" >&2; exit 2; }
	@test "$(WP94_SMOKE_KVM_FLAG)" = --kvm || { echo "WP9.4: stock KVM=1 is required for native qualification" >&2; exit 2; }
endif
	$(make_test_fat)
ifneq ($(WP94_HEAP),)
	python3 tools/smoketest.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image build/test.img --mem $(MEM) --smp $(SMP) $(WP94_SMOKE_KVM_FLAG) $(if $(ONLY),--only $(ONLY),) $(VOLUME_SMOKE)$(if $(WP94_HEAP), --wp94-module-heap,)$(if $(WP94_WITNESS), --wp94-heap-witness,)
else
	python3 tools/smoketest.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image build/test.img --mem $(MEM) --smp $(SMP) --extra "$(QEMU_EXTRA)" $(if $(ONLY),--only $(ONLY),) $(VOLUME_SMOKE)$(if $(WP94_HEAP), --wp94-module-heap,)$(if $(WP94_WITNESS), --wp94-heap-witness,)
endif

backup:
	tools/backup.sh $(or $(LABEL),manual)

addr2line:
	@test -n "$(ADDR)" || { echo "usage: make addr2line ADDR=0xffffffff8000xxxx"; exit 1; }
	@if command -v addr2line >/dev/null; then addr2line -f -C -i -e build/kernel.elf $(ADDR); \
	elif command -v llvm-symbolizer >/dev/null; then llvm-symbolizer --obj=build/kernel.elf $(ADDR); \
	else python3 -c 'import subprocess,sys; a=int(sys.argv[1],16); \
	syms=[l.split(None,2) for l in subprocess.run([sys.argv[2],"-C","-n","build/kernel.elf"],capture_output=True,text=True).stdout.splitlines()]; \
	best=[s for s in syms if len(s)==3 and int(s[0],16)<=a]; print(best[-1][2] if best else "?")' $(ADDR) $(LLVM_BIN)/llvm-nm; fi

inspect: tools
	$(MKIMAGE) ls $(IMG) $(or $(DIR),/)

fsck:
	fsck.fat -n $(IMG)

snapshot: build
	@mkdir -p dist
	cp $(IMG) dist/disk.img
	cp $(STUB_EFI) dist/BOOTX64.EFI
	cp build/kernel.elf dist/kernel.elf
	git rev-parse --short HEAD > dist/COMMIT 2>/dev/null || true
	@echo "Snapshot saved to dist/: boot it with"
	@echo "  $(QEMU) -machine pc -m $(MEM) $(FIRMWARE) -drive file=dist/disk.img,format=raw,if=ide -serial stdio"

clean:
	$(CARGO) clean
	rm -rf build

help:
	@echo "make [build]             build loader, kernel, user programs and $(IMG)"
	@echo "make run                 boot in QEMU (window + serial log); KVM=1 for acceleration"
	@echo "make run-nographic       boot without a window (console on serial)"
	@echo "make debug / make gdb    QEMU with GDB stub / attach GDB"
	@echo "make test                automated smoke test (boot, shell commands, ring 3); runs make unit first"
	@echo "make unit                host unit tests of abi, fat, crash dumps and demo smoke checks"
	@echo "make image               recreate the disk image from scratch (FAT=16|32)"
	@echo "make inspect [DIR=/bin]  list the image contents on the host"
	@echo "make fsck                check the image with fsck.fat"
	@echo "make addr2line ADDR=...  resolve a kernel address from a backtrace"
	@echo "make snapshot            copy the current working build to dist/"
	@echo "make backup [LABEL=x]    archive sources + build into backups/"
	@echo "make clean               remove build artifacts"
