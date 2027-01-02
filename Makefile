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
# WP16.1: воспроизводимый образ. FAT-метки времени в mkimage берутся из
# SOURCE_DATE_EPOCH (по умолчанию 315532800 = 1980-01-01 UTC, эпоха FAT),
# серийный номер тома фиксирован (-i), а mkfs.fat --invariant убирает
# остальные зависящие от времени/случайности значения, если dosfstools
# его поддерживает (>= 4.2). Две чистые `make image` на одних входах
# обязаны давать одинаковый sha256.
SOURCE_DATE_EPOCH ?= 315532800
export SOURCE_DATE_EPOCH
MKFS_FAT_INVARIANT := $(shell mkfs.fat --help 2>&1 | grep -q -- --invariant && echo --invariant)
# Opt-in boot inventory; never mounts or probes another volume.
VOLUME_INVENTORY ?= 0
ifeq ($(VOLUME_INVENTORY),1)
VOLUME_FEATURE := volume-inventory
VOLUME_SMOKE := --volume-inventory
endif
# WP16.3 (PARTIAL): opt-in наблюдение GPT/слотов, без установщика.
# KERNEL_FEATURES=wp163-boot-origin также собирает uefi-stub с той же фичей;
# wp163-root-observation тянет volume-inventory через Cargo и добавляет
# проверку QAHROOT в smoketest; wp163-gpt-metadata — только serial QAHGPTMETA.
WP163_COMMA := ,
WP163_FEATURES := $(subst $(WP163_COMMA), ,$(KERNEL_FEATURES))
WP163_BOOT_ORIGIN := $(filter wp163-boot-origin,$(WP163_FEATURES))
WP163_ROOT_OBSERVATION := $(filter wp163-root-observation,$(WP163_FEATURES))
ifneq ($(WP163_ROOT_OBSERVATION),)
VOLUME_SMOKE += --wp163-root-observation
endif
WP163_MODE := $(strip $(WP163_FEATURES))
# 15.5 строка 8 (WP11.6): ring-3 statusd под супервизором включён штатно,
# а не opt-in профилем: убитый statusd-user пожинается init и перезапускается
# с новым PID в обычном make test. Ядерный statusd остаётся владельцем экрана
# (ring-3 — зеркальный форматтер), поэтому его смерть экран не ломает.
# override обязателен: KERNEL_FEATURES=... в командной строке make иначе
# перекрывает присваивание целиком, и добавка теряется (профиль
# wp94-heap-witness собирался без statusd-user, KVM-архив 2027-01-01).
ifeq ($(filter wp116-statusd-restart,$(subst $(WP163_COMMA), ,$(KERNEL_FEATURES))),)
override KERNEL_FEATURES := $(strip $(KERNEL_FEATURES) wp116-statusd-restart)
endif
MEM ?= 256M
SMP ?= 2
KVM ?= 0

KERNEL_TARGET := kernel/x86_64-cos-kernel.json
KERNEL_ELF := target/x86_64-cos-kernel/release/kernel
STUB_EFI := target/x86_64-unknown-uefi/release/uefi-stub.efi
USER_DIR := target/x86_64-unknown-none/release
USER_PROGRAMS := init hello greet spin fault filetest guidemo eventdemo paint notes sysinfo files settings netdemo sigtest mmaptest dynload orphan heaptest alloctest pipetest poll6test threadtest cowtest vmtest memlimit tcpdemo release-preflight release-verify slot-preview stage-ab boot-health cert-inspect assistant-preview assistant ls grep getenv stdlibtest uidtest randtest permtest owntest texttest irqtest copytest qasm workspace-update qasld qar qcc mkimage native-build
WP87_EDGE_WIDE := $(findstring wp87-edge-wide,$(KERNEL_FEATURES))
WP87_EDGE_LATE := $(findstring wp87-edge-late,$(KERNEL_FEATURES))
ifneq ($(or $(findstring wp87-witness,$(KERNEL_FEATURES)),$(findstring wp87-rollback,$(KERNEL_FEATURES)),$(WP87_EDGE_WIDE),$(WP87_EDGE_LATE)),)
USER_PROGRAMS += pmsleep
endif
USER_ELFS := $(addprefix $(USER_DIR)/,$(USER_PROGRAMS))
MKIMAGE := target/$(HOST)/release/mkimage
DISK_FILES := $(shell find disk -type f 2>/dev/null | sed 's/ /\\ /g')
BUILD_STD := -Zjson-target-spec -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem
# WP9.1: 5-байтовый NOP на входе каждой функции ядра (и build-std) — любой вход
# заменяется одной инструкцией `jmp rel32`; цель ищется по имени через kallsyms.
# WP10.5: канарейка стека в ядре и в build-std (core/alloc/compiler_builtins
# получают те же RUSTFLAGS, поэтому partial-mitigations предупреждения нет);
# __stack_chk_guard/__stack_chk_fail определены в kernel/src/stack_protector.rs.
KERNEL_RUSTFLAGS := -Zpatchable-function-entry=5 -Zstack-protector=strong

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
# WP10.5: +rdrand — источник канарейки стека в TCG (на железе без него ядро
# честно падает в tsc-mix и пишет это в журнал).
QEMU_BASE := -machine pc -m $(MEM) -smp $(SMP) -cpu qemu64,+smep,+smap,+rdrand $(FIRMWARE) \
	-device ich9-ahci,id=ahci \
	-drive file=$(IMG),format=raw,if=none,id=sata0 \
	-device ide-hd,bus=ahci.0,drive=sata0 \
	-netdev user,id=net0 \
	-device e1000,netdev=net0 \
	-no-reboot \
	-display sdl,show-cursor=off
QEMU_EXTRA :=
ifeq ($(KVM),1)
QEMU_EXTRA := -enable-kvm -cpu host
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
# WP11.1.1: liba/libb — цепочка DT_NEEDED с конструкторами; libneedmissing и
# пара libcyca/libcycb — негативные стенды (нет зависимости / цикл).
# WP11.1.2: libgnu — только DT_GNU_HASH (без SysV DT_HASH), libgnubad — её
# копия с битой корзиной .gnu.hash (tools/gnu_hash_break.py).
# WP11.1.3: libtls — PT_TLS initial-exec, libtlsuser — global-dynamic с
# DT_NEEDED libtls; libtlsbad1/libtlsbad2 — копии libtls с битым PT_TLS
# (tools/tls_break.py: filesz > memsz и align не степень двойки).
# 15.5 строка 7: liblazy (-z lazy + слабые символы, DT_NEEDED liba),
# liblazymissing/libnowmissing (один исходник, отсутствующий сильный
# символ: lazy грузится, now отклоняется), libifunc (IFUNC/IRELATIVE),
# libbadabi-* — копии libdemo с неподдерживаемым ABI (tools/elf_abi_break.py).
SO_NAMES := libdemo liba libb libneedmissing libcyca libcycb libgnu libgnubad \
	libtls libtlsuser libtlsbad1 libtlsbad2 libfinia libfinib \
	liblazy liblazymissing libnowmissing libifunc \
	libbadabi-osabi libbadabi-flags1 libbadabi-symbolic libbadabi-verneed \
	libbadabi-textrel libbadabi-relr libbadabi-rpath libbadabi-execstack \
	libbadabi-hidden
SO_LIBS := $(addprefix $(SO_DIR)/,$(addsuffix .so,$(SO_NAMES)))
# Стабы только для линковки стендов: soname задаёт DT_NEEDED, в образ не идут.
SO_STUB_DIR := build/so-stub
RUST_LLD := $(LLVM_BIN)/rust-lld
# WP4.2: -D warnings — как [workspace.lints] у крейтов cargo.
SO_RUSTC := rustc --edition 2024 --target x86_64-unknown-none --crate-type lib --emit=obj \
	-C opt-level=2 -C relocation-model=pic -C panic=abort -Z plt=yes -D warnings
# WP10.5: модули .ko — с канарейкой ядра: __stack_chk_guard/__stack_chk_fail
# остаются неопределёнными символами и разрешаются загрузчиком (lkm.rs) в
# адреса ядра. Пользовательская libdemo.so канарейку НЕ получает: её
# загрузчик не разрешает символы основного образа (см. карточку WP10.5).
# allow-partial: precompiled core для x86_64-unknown-none без канарейки.
MOD_RUSTC := $(SO_RUSTC) -Z stack-protector=strong -Z allow-partial-mitigations=stack-protector
SO_LINK := $(RUST_LLD) -flavor gnu -shared --hash-style=sysv -z relro -z now
# 15.5 строка 7: ленивое связывание PLT (без DF_BIND_NOW/DF_1_NOW).
SO_LINK_LAZY := $(RUST_LLD) -flavor gnu -shared --hash-style=sysv -z relro -z lazy
# WP11.1.2: стенд только с GNU hash — DT_HASH в файле нет вообще.
SO_LINK_GNU := $(RUST_LLD) -flavor gnu -shared --hash-style=gnu -z relro -z now
# WP11.2.1: PIE-программа без зависимостей (ET_DYN, -pie) для /bin:
# тот же PIC-объект, что у .so, компоновка rust-lld -pie. piebad.elf —
# её копия с битым DT_RELA (tools/pie_break.py), негатив exec -> ENOEXEC.
# WP11.2.2: piedep — PIE с DT_NEEDED libb+liba и PT_INTERP /lib/ld-qah.so;
# piemissing/piecycle — негативы exec (нет зависимости / цикл);
# piecopy — static-модель, R_X86_64_COPY на данные libb.
PIE_DIR := build/pie
PIE_ELFS := $(PIE_DIR)/pietest.elf $(PIE_DIR)/piebad.elf $(PIE_DIR)/piedep.elf \
	$(PIE_DIR)/piemissing.elf $(PIE_DIR)/piecycle.elf $(PIE_DIR)/piecopy.elf \
	$(PIE_DIR)/pietls.elf $(PIE_DIR)/pielazy.elf
PIE_LINK := $(RUST_LLD) -flavor gnu -pie --hash-style=sysv -z relro -z now -e _start
# 15.5 строка 7: PIE с ленивым связыванием главного образа.
PIE_LINK_LAZY := $(RUST_LLD) -flavor gnu -pie --hash-style=sysv -z relro -z lazy -e _start

# WP3.1: модули ядра (.ko) — тот же PIC ET_DYN, но под требования ядра:
# x86_64-unknown-none уже soft-float и без red zone; frame pointer нужен для
# бэктрейсов ядра. Модуль с SSE/AVX-регистрами отвергается при сборке.
MOD_DIR := build/modules
MOD_NAMES := hello badimport lpfix lpsleep lpbad lpunknown lpstale wp94_leakcheck wp94_initfail wp95_base wp95_user wp95_failuser wp95_heapdep
# WP9.4: наблюдатель кучи — opt-in (KERNEL_FEATURES=wp94-heap-witness);
# штамп режима заставляет пересобрать образ при переключении.
WP94_WITNESS := $(filter wp94-heap-witness,$(KERNEL_FEATURES))
WP94_MODE := $(if $(WP94_WITNESS),witness,heap)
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

# The standard statusd profile stages the byte-pinned payloads before kernel build.
WP116_COMMA := ,
ifneq ($(filter wp116-boot-elf-pair wp116-statusd-restart,$(subst $(WP116_COMMA), ,$(KERNEL_FEATURES))),)
kernel: wp116-boot-elf-inputs
endif

.PHONY: wp116-boot-elf-inputs
wp116-boot-elf-inputs:
	$(CARGO) build --locked -p userland --release --target x86_64-unknown-none --bin init
	$(CARGO) build --locked -p userland --release --target x86_64-unknown-none --bin statusd --features wp116-statusd-protocol
	@mkdir -p build/wp116-boot-elf-pair
	cp $(USER_DIR)/init build/wp116-boot-elf-pair/init.elf.tmp
	cp $(USER_DIR)/statusd build/wp116-boot-elf-pair/statusd.elf.tmp
	mv build/wp116-boot-elf-pair/init.elf.tmp build/wp116-boot-elf-pair/init.elf
	mv build/wp116-boot-elf-pair/statusd.elf.tmp build/wp116-boot-elf-pair/statusd.elf

# WP10.3.5: QAH_KASLR_FORCED_SLIDE=0|max|tlb|<slot> собирает stub с
# принудительным slide краёв плана (тестовая сборка; в штатном образе
# переменная не задаётся). Cargo сам перестраивает stub при смене env
# (option_env! в dep-info), цель stub phony — вызов cargo не пропускается.
stub:
	$(if $(QAH_KASLR_FORCED_SLIDE),QAH_KASLR_FORCED_SLIDE=$(QAH_KASLR_FORCED_SLIDE)) \
		$(CARGO) build -p uefi-stub --release --target x86_64-unknown-uefi $(if $(WP163_BOOT_ORIGIN),--features wp163-boot-origin)

user:
	$(CARGO) build -p userland --release --target x86_64-unknown-none --bins $(if $(WP87_EDGE_WIDE),--features wp87-edge-wide)

tools:
	$(CARGO) build -p mkimage --release --target $(HOST)

# 15.5 строка 1: Legacy BIOS образ. MBR (boot/mbr.S) + stage2
# (legacy-stub: real mode E820/VBE/FAT32 -> long mode -> тот же BootInfo)
# + FAT32-раздел с тем же корнем, что UEFI-образ. UEFI-путь не трогается.
# Нужны host as/ld/objcopy (binutils) в дополнение к обычным требованиям.
AS ?= as
LD ?= ld
OBJCOPY ?= objcopy
LEGACY_IMG := build/legacy.img
LEGACY_STAGE2_ELF := target/x86_64-unknown-none/release/legacy-stub
SEABIOS ?= $(firstword $(wildcard /usr/share/seabios/bios.bin /usr/share/qemu/bios.bin))

.PHONY: legacy legacy-stub run-legacy test-legacy
legacy-stub:
	@mkdir -p build
	RUSTFLAGS="-C relocation-model=static -C link-arg=-Tlegacy-stub/link.ld" \
		$(if $(QAH_KASLR_FORCED_SLIDE),QAH_KASLR_FORCED_SLIDE=$(QAH_KASLR_FORCED_SLIDE)) \
		$(CARGO) build -p legacy-stub --release --target x86_64-unknown-none
	$(OBJCOPY) -O binary $(LEGACY_STAGE2_ELF) build/stage2.bin
	@python3 -c "import subprocess,sys; out=subprocess.run(['nm','$(LEGACY_STAGE2_ELF)'],capture_output=True,text=True).stdout; end=[int(l.split()[0],16) for l in out.splitlines() if l.endswith(' __bss_end')]; assert end and end[0] < 0x60000, f'stage2 image end {end} overlaps bounce buffer 0x60000'; print(f'stage2: build/stage2.bin, image end {end[0]:#x} (< 0x60000 bounce)')"
	$(AS) --32 boot/mbr.S -o build/mbr.o
	$(LD) -m elf_i386 -Ttext=0x7c00 build/mbr.o -o build/mbr.elf
	$(OBJCOPY) -O binary build/mbr.elf build/mbr.bin
	@test $$(stat -c%s build/mbr.bin) -le 446 || { echo "MBR code exceeds 446 bytes"; exit 1; }

legacy: $(IMG) legacy-stub tools
	rm -f build/legacy-part.img
	mkfs.fat -F 32 -n COSDISK $(MKFS_FAT_INVARIANT) -i 51414831 -C build/legacy-part.img $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
	$(MKIMAGE) put build/legacy-part.img build/root >/dev/null
	python3 tools/mklegacy.py --mbr build/mbr.bin --stage2 build/stage2.bin \
		--part build/legacy-part.img --out $(LEGACY_IMG)

run-legacy: legacy
	$(QEMU) -machine pc -m $(MEM) -smp $(SMP) -cpu qemu64,+smep,+smap,+rdrand \
		$(if $(SEABIOS),-bios $(SEABIOS)) -boot order=c \
		-device ich9-ahci,id=ahci \
		-drive file=$(LEGACY_IMG),format=raw,if=none,id=sata0 \
		-device ide-hd,bus=ahci.0,drive=sata0 \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-no-reboot -display sdl,show-cursor=off -serial stdio

test-legacy: legacy
	python3 tools/legacy_smoke.py --qemu "$(QEMU)" --image $(LEGACY_IMG) \
		--mem $(MEM) --smp $(SMP) $(if $(SEABIOS),--bios $(SEABIOS))

# Образ пересобирается только при изменении входных файлов, поэтому файлы,
# созданные внутри ОС командой write, переживают повторный `make run`.
$(SO_DIR)/%.so: userland/so/%.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name $* $< -o $(SO_DIR)/$*.o
	$(SO_LINK) -soname $*.so -o $@ $(SO_DIR)/$*.o

# WP11.1.1: liba получает DT_INIT (-init) в дополнение к .init_array;
# libb линкуется с liba.so — rust-lld записывает DT_NEEDED liba.so.
$(SO_DIR)/liba.so: userland/so/liba.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name liba $< -o $(SO_DIR)/liba.o
	$(SO_LINK) -init liba_dt_init -soname liba.so -o $@ $(SO_DIR)/liba.o

$(SO_DIR)/libb.so: userland/so/libb.rs $(SO_DIR)/liba.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libb $< -o $(SO_DIR)/libb.o
	$(SO_LINK) -soname libb.so -o $@ $(SO_DIR)/libb.o $(SO_DIR)/liba.so

# WP11.1.1: негативные стенды. libneedmissing зависит от libmissing.so,
# которой нет в образе; libcycb линкуется со стабом libcyca, а настоящая
# libcyca — с libcycb: в образе взаимная зависимость (цикл).
$(SO_STUB_DIR)/%.so: userland/so/stub.rs
	@mkdir -p $(SO_STUB_DIR)
	$(SO_RUSTC) --crate-name stub $< -o $(SO_STUB_DIR)/stub.o
	$(SO_LINK) -soname $*.so -o $@ $(SO_STUB_DIR)/stub.o

$(SO_DIR)/libneedmissing.so: userland/so/libneedmissing.rs $(SO_STUB_DIR)/libmissing.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libneedmissing $< -o $(SO_DIR)/libneedmissing.o
	$(SO_LINK) -soname libneedmissing.so -o $@ $(SO_DIR)/libneedmissing.o $(SO_STUB_DIR)/libmissing.so

$(SO_DIR)/libcycb.so: userland/so/libcycb.rs $(SO_STUB_DIR)/libcyca.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libcycb $< -o $(SO_DIR)/libcycb.o
	$(SO_LINK) -soname libcycb.so -o $@ $(SO_DIR)/libcycb.o $(SO_STUB_DIR)/libcyca.so

$(SO_DIR)/libcyca.so: userland/so/libcyca.rs $(SO_DIR)/libcycb.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libcyca $< -o $(SO_DIR)/libcyca.o
	$(SO_LINK) -soname libcyca.so -o $@ $(SO_DIR)/libcyca.o $(SO_DIR)/libcycb.so

# WP11.1.2: libgnu линкуется только с --hash-style=gnu; libgnubad — та же
# библиотека с заведомо битой корзиной .gnu.hash (негатив: ENOEXEC).
$(SO_DIR)/libgnu.so: userland/so/libgnu.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libgnu $< -o $(SO_DIR)/libgnu.o
	$(SO_LINK_GNU) -soname libgnu.so -o $@ $(SO_DIR)/libgnu.o

$(SO_DIR)/libgnubad.so: $(SO_DIR)/libgnu.so tools/gnu_hash_break.py
	@mkdir -p $(SO_DIR)
	cp $(SO_DIR)/libgnu.so $@.tmp
	python3 tools/gnu_hash_break.py $@.tmp
	mv $@.tmp $@

# WP11.1.3: libtls собирается в модели initial-exec (TPOFF64 в GOT);
# libtlsuser — модель по умолчанию global-dynamic (__tls_get_addr,
# DTPMOD/DTPOFF), линкуется с libtls.so (DT_NEEDED + чужой TLS-символ).
$(SO_DIR)/libtls.so: userland/so/libtls.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) -Z tls-model=initial-exec --crate-name libtls $< -o $(SO_DIR)/libtls.o
	$(SO_LINK) -soname libtls.so -o $@ $(SO_DIR)/libtls.o

$(SO_DIR)/libtlsuser.so: userland/so/libtlsuser.rs $(SO_DIR)/libtls.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libtlsuser $< -o $(SO_DIR)/libtlsuser.o
	$(SO_LINK) -soname libtlsuser.so -o $@ $(SO_DIR)/libtlsuser.o $(SO_DIR)/libtls.so

# WP11.1.4: libfinia/libfinib — цепочка DT_NEEDED с финализаторами обоих
# видов (DT_FINI через -fini + .fini_array); libfinib линкуется с libfinia.
$(SO_DIR)/libfinia.so: userland/so/libfinia.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libfinia $< -o $(SO_DIR)/libfinia.o
	$(SO_LINK) -fini libfinia_dt_fini -soname libfinia.so -o $@ $(SO_DIR)/libfinia.o

$(SO_DIR)/libfinib.so: userland/so/libfinib.rs $(SO_DIR)/libfinia.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libfinib $< -o $(SO_DIR)/libfinib.o
	$(SO_LINK) -fini libfinib_dt_fini -soname libfinib.so -o $@ $(SO_DIR)/libfinib.o $(SO_DIR)/libfinia.so

# WP11.1.3 негативы: битый PT_TLS — ENOEXEC при load_so, не паника.
$(SO_DIR)/libtlsbad1.so: $(SO_DIR)/libtls.so tools/tls_break.py
	@mkdir -p $(SO_DIR)
	cp $(SO_DIR)/libtls.so $@.tmp
	python3 tools/tls_break.py filesz $@.tmp
	mv $@.tmp $@

$(SO_DIR)/libtlsbad2.so: $(SO_DIR)/libtls.so tools/tls_break.py
	@mkdir -p $(SO_DIR)
	cp $(SO_DIR)/libtls.so $@.tmp
	python3 tools/tls_break.py align $@.tmp
	mv $@.tmp $@

# 15.5 строка 7: liblazy — ленивый PLT и слабые символы, DT_NEEDED liba.
$(SO_DIR)/liblazy.so: userland/so/liblazy.rs $(SO_DIR)/liba.so
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name liblazy $< -o $(SO_DIR)/liblazy.o
	$(SO_LINK_LAZY) -soname liblazy.so -o $@ $(SO_DIR)/liblazy.o $(SO_DIR)/liba.so

# 15.5 строка 7: один исходник с отсутствующим сильным символом в двух
# режимах связывания: lazy обязан загрузиться, now — отклонён при загрузке.
$(SO_DIR)/liblazymissing.so: userland/so/libbindmissing.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libbindmissing $< -o $(SO_DIR)/liblazymissing.o
	$(SO_LINK_LAZY) -soname liblazymissing.so -o $@ $(SO_DIR)/liblazymissing.o

$(SO_DIR)/libnowmissing.so: userland/so/libbindmissing.rs
	@mkdir -p $(SO_DIR)
	$(SO_RUSTC) --crate-name libbindmissing $< -o $(SO_DIR)/libnowmissing.o
	$(SO_LINK) -soname libnowmissing.so -o $@ $(SO_DIR)/libnowmissing.o

# 15.5 строка 7: libbadabi-* — копии libdemo с неподдерживаемым ABI.
$(SO_DIR)/libbadabi-%.so: $(SO_DIR)/libdemo.so tools/elf_abi_break.py
	@mkdir -p $(SO_DIR)
	cp $(SO_DIR)/libdemo.so $@.tmp
	python3 tools/elf_abi_break.py $* $@.tmp
	mv $@.tmp $@

# WP11.2.1: pietest — PIE без DT_NEEDED; piebad — битый DT_RELA (ENOEXEC).
$(PIE_DIR)/pietest.elf: userland/pie/pietest.rs
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name pietest $< -o $(PIE_DIR)/pietest.o
	$(PIE_LINK) -o $@ $(PIE_DIR)/pietest.o

$(PIE_DIR)/piebad.elf: $(PIE_DIR)/pietest.elf tools/pie_break.py
	@mkdir -p $(PIE_DIR)
	cp $(PIE_DIR)/pietest.elf $@.tmp
	python3 tools/pie_break.py $@.tmp
	mv $@.tmp $@

# WP11.2.2: piedep линкуется с libb.so и liba.so (DT_NEEDED обеих),
# PT_INTERP — /lib/ld-qah.so (компонует ядро), DT_INIT главного образа.
$(PIE_DIR)/piedep.elf: userland/pie/piedep.rs $(SO_DIR)/libb.so $(SO_DIR)/liba.so
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name piedep $< -o $(PIE_DIR)/piedep.o
	$(PIE_LINK) --dynamic-linker /lib/ld-qah.so -init piedep_dt_init -o $@ $(PIE_DIR)/piedep.o $(SO_DIR)/libb.so $(SO_DIR)/liba.so

$(PIE_DIR)/piemissing.elf: userland/pie/piemissing.rs $(SO_STUB_DIR)/libmissing.so
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name piemissing $< -o $(PIE_DIR)/piemissing.o
	$(PIE_LINK) --dynamic-linker /lib/ld-qah.so -o $@ $(PIE_DIR)/piemissing.o $(SO_STUB_DIR)/libmissing.so

$(PIE_DIR)/piecycle.elf: userland/pie/piecycle.rs $(SO_DIR)/libcyca.so
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name piecycle $< -o $(PIE_DIR)/piecycle.o
	$(PIE_LINK) --dynamic-linker /lib/ld-qah.so -o $@ $(PIE_DIR)/piecycle.o $(SO_DIR)/libcyca.so

# WP11.2.2: piecopy — объект static-модели: доступ к LIBB_DATA даёт
# R_X86_64_COPY, вызов libb_answer — JUMP_SLOT через PLT.
# WP11.1.3: pietls — PIE с собственным PT_TLS (local-exec, модель по
# умолчанию) и DT_NEEDED libtls.so (initial-exec зависимость).
$(PIE_DIR)/pietls.elf: userland/pie/pietls.rs $(SO_DIR)/libtls.so
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name pietls $< -o $(PIE_DIR)/pietls.o
	$(PIE_LINK) --dynamic-linker /lib/ld-qah.so -o $@ $(PIE_DIR)/pietls.o $(SO_DIR)/libtls.so

# 15.5 строка 7: pielazy — ленивый PLT главного образа, слабые символы и
# IFUNC главного образа; DT_NEEDED liba.
$(PIE_DIR)/pielazy.elf: userland/pie/pielazy.rs $(SO_DIR)/liba.so
	@mkdir -p $(PIE_DIR)
	$(SO_RUSTC) --crate-name pielazy $< -o $(PIE_DIR)/pielazy.o
	$(PIE_LINK_LAZY) --dynamic-linker /lib/ld-qah.so -o $@ $(PIE_DIR)/pielazy.o $(SO_DIR)/liba.so

$(PIE_DIR)/piecopy.elf: userland/pie/piecopy.rs $(SO_DIR)/libb.so
	@mkdir -p $(PIE_DIR)
	rustc --edition 2024 --target x86_64-unknown-none --crate-type lib --emit=obj \
		-C opt-level=2 -C relocation-model=static -C panic=abort -Z plt=yes -D warnings \
		--crate-name piecopy $< -o $(PIE_DIR)/piecopy.o
	$(PIE_LINK) --dynamic-linker /lib/ld-qah.so -o $@ $(PIE_DIR)/piecopy.o $(SO_DIR)/libb.so

$(MOD_DIR)/%.ko: kernel/modules/%.rs
	@mkdir -p $(MOD_DIR)
	$(MOD_RUSTC) -C force-frame-pointers=yes --crate-name $* $< -o $(MOD_DIR)/$*.o
	$(SO_LINK) -soname $*.ko -o $@ $(MOD_DIR)/$*.o

# WP9.5: зависимые модули линкуются с базовым .ko как с разделяемой
# библиотекой — rust-lld записывает DT_NEEDED <base>.ko (soname базового),
# а импорт wp95_answer остаётся неопределённым до резолва ядром.
# wp95_heapdep зависит от heap-модуля WP9.4: insmod обязан отказать (EPERM).
$(MOD_DIR)/wp95_user.ko: kernel/modules/wp95_user.rs $(MOD_DIR)/wp95_base.ko
	@mkdir -p $(MOD_DIR)
	$(MOD_RUSTC) -C force-frame-pointers=yes --crate-name wp95_user $< -o $(MOD_DIR)/wp95_user.o
	$(SO_LINK) -soname wp95_user.ko -o $@ $(MOD_DIR)/wp95_user.o $(MOD_DIR)/wp95_base.ko

$(MOD_DIR)/wp95_failuser.ko: kernel/modules/wp95_failuser.rs $(MOD_DIR)/wp95_base.ko
	@mkdir -p $(MOD_DIR)
	$(MOD_RUSTC) -C force-frame-pointers=yes --crate-name wp95_failuser $< -o $(MOD_DIR)/wp95_failuser.o
	$(SO_LINK) -soname wp95_failuser.ko -o $@ $(MOD_DIR)/wp95_failuser.o $(MOD_DIR)/wp95_base.ko

$(MOD_DIR)/wp95_heapdep.ko: kernel/modules/wp95_heapdep.rs $(MOD_DIR)/wp94_leakcheck.ko
	@mkdir -p $(MOD_DIR)
	$(MOD_RUSTC) -C force-frame-pointers=yes --crate-name wp95_heapdep $< -o $(MOD_DIR)/wp95_heapdep.o
	$(SO_LINK) -soname wp95_heapdep.ko -o $@ $(MOD_DIR)/wp95_heapdep.o $(MOD_DIR)/wp94_leakcheck.ko

.PHONY: check-modules
check-modules: $(MOD_KOS)
	$(call check_soft_float,$(MOD_KOS))
	# 15.5 строка 10: импорты каждого .ko внутри явного ABI модулей
	# (abi/src/module_abi.rs + docs/module-abi.md), badimport — негатив.
	python3 -B tools/check_module_abi.py $(MOD_KOS)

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
	@if [[ "$$(cat $@ 2>/dev/null)" != "$(WP94_MODE)" ]]; then printf '%s\n' "$(WP94_MODE)" > $@.tmp && mv -- $@.tmp $@; fi

.PHONY: wp163-mode-check
build/.wp163-mode: wp163-mode-check
	@mkdir -p build
	@if [[ "$$(cat $@ 2>/dev/null)" != "$(WP163_MODE)" ]]; then printf '%s\n' "$(WP163_MODE)" > $@.tmp && mv -- $@.tmp $@; fi

$(IMG): build/.volume-inventory-mode build/.wp94-heap-mode build/.wp163-mode $(KERNEL_ELF) tools/kallsyms.py tools/check_kernel_relocs.py $(STUB_EFI) $(USER_ELFS) $(SO_LIBS) $(PIE_ELFS) $(MOD_KOS) $(MKIMAGE) $(DISK_FILES) | check-modules
	@command -v mkfs.fat >/dev/null || { echo "mkfs.fat not found: install dosfstools"; exit 1; }
	@mkdir -p build
	rm -rf build/root
	mkdir -p build/root/EFI/BOOT build/root/bin build/root/lib/modules build/root/tmp
	cp $(STUB_EFI) build/root/EFI/BOOT/BOOTX64.EFI
	cp $(KERNEL_ELF) build/kernel.elf
	python3 tools/kallsyms.py $(LLVM_BIN)/llvm-nm build/kernel.elf
	# WP10.3.2/10.3.3: полнота релокаций перемещаемого образа — ни одного
	# абсолютного указателя на образ вне слотов RELATIVE (kallsyms с
	# KSYMTAB3 хранит offset и из проверки не исключена).
	python3 tools/check_kernel_relocs.py build/kernel.elf
	cp build/kernel.elf build/root/kernel.elf
	# WP9.7.1: обрезанный образ ядра — негативная фикстура kexec --check
	head -c 4096 build/kernel.elf > build/root/kernel-trunc.elf
	for p in $(USER_PROGRAMS); do cp $(USER_DIR)/$$p build/root/bin/$$p.elf; done
	cp $(PIE_ELFS) build/root/bin/
	cp $(SO_LIBS) build/root/lib/
	cp $(MOD_KOS) build/root/lib/modules/
	# WP9.2: штамп build-id этой сборки ядра в копии патч-модулей образа
	# (исходные .ko остаются с заполнителем и не зависят от kernel.elf).
	# lpstale намеренно НЕ штампуется: негативный модуль чужой сборки.
	python3 tools/stamp_patch.py build/kernel.elf build/root/lib/modules/lpfix.ko build/root/lib/modules/lpbad.ko build/root/lib/modules/lpunknown.ko build/root/lib/modules/lpsleep.ko
	# WP10.4: подписанная копия hello (TEST ONLY ключ) + подменённая копия и
	# конфиг политики warn с тестовым ключом — только фикстуры смоуков;
	# боевой ключ и режим по умолчанию — решение владельца.
	python3 tools/module_sign.py sign --test-key build/root/lib/modules/hello.ko build/root/lib/modules/hello_signed.ko
	python3 tools/module_sign.py tamper build/root/lib/modules/hello_signed.ko build/root/lib/modules/hello_tampered.ko
	python3 tools/module_sign.py write-test-config build/root/lib/modules/module-signing.conf
	cp -r disk/. build/root/
	# WP16.2: подписанные фикстуры генерируются при сборке (бинарники в репозиторий не кладём: GitHub-коннектор UTF-8 only)
	mkdir -p build/root/relcheck
	python3 tools/release_sign.py --write build/root/relcheck
	# WP16.3: фикстуры stage-ab генерируются при сборке (бинарники не в репозитории)
	python3 tools/stage_ab_fixtures.py build/root/stageimg
	rm -f build/disk.img.tmp
	mkfs.fat -F $(FAT) -n COSDISK $(MKFS_FAT_INVARIANT) -i 51414831 -C build/disk.img.tmp $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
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
unit: $(SO_LIBS) $(PIE_ELFS)
	python3 tools/module_sign.py selftest
	python3 tools/key_provision.py selftest
	python3 tools/release_sign.py --write disk/relcheck
	$(CARGO) test -p abi -p fat --target $(HOST)
	@mkdir -p build
	rustc --edition=2024 --test tools/crashdump_test.rs -o build/crashdump-test
	build/crashdump-test
	rustc --edition=2024 --test -D warnings tools/scheduler_affinity_test.rs -o build/scheduler-affinity-test
	build/scheduler-affinity-test
	rustc --edition=2024 --test -D warnings tools/wp116_gui_reaper_test.rs -o build/wp116-gui-reaper-test
	build/wp116-gui-reaper-test
	python3 -B tools/test_wp116_gui_smoke.py
	$(MAKE) --no-print-directory unit-wp116-status
	rustc --edition=2024 --test -D warnings tools/wp86_lapic_test.rs -o build/wp86-lapic-test
	build/wp86-lapic-test
	@mkdir -p build/boot-health-test
	rustc --edition=2024 --crate-type=rlib --crate-name abi abi/src/lib.rs -o build/boot-health-test/libabi.rlib
	rustc --edition=2024 --crate-type=rlib --crate-name fat fat/src/lib.rs -o build/libfat.rlib
	rustc --edition=2024 --test -D warnings tools/slot_preview_test.rs --extern abi=build/boot-health-test/libabi.rlib -o build/slot-preview-test
	build/slot-preview-test
	python3 tools/stage_ab_fixtures.py tools/fixtures/stageimg
	rustc --edition=2024 --test -D warnings tools/stage_ab_test.rs --extern abi=build/boot-health-test/libabi.rlib -o build/stage-ab-test
	build/stage-ab-test
	rustc --edition=2024 --test -D warnings tools/gpt_geometry_test.rs --extern abi=build/boot-health-test/libabi.rlib --extern fat=build/libfat.rlib -o build/gpt-geometry-test
	build/gpt-geometry-test
	rustc --edition=2024 --test -D warnings tools/wp163_gpt_metadata_test.rs --extern abi=build/boot-health-test/libabi.rlib --extern fat=build/libfat.rlib -o build/wp163-gpt-metadata-test
	build/wp163-gpt-metadata-test
	rustc --edition=2024 --test tools/boot_health_test.rs --extern abi=build/boot-health-test/libabi.rlib -o build/boot-health-test/suite
	build/boot-health-test/suite
	rustc --edition=2024 --test -D warnings tools/wp122_input_test.rs --extern abi=build/boot-health-test/libabi.rlib --extern fat=build/libfat.rlib -o build/wp122-input-test
	build/wp122-input-test
	rustc --edition=2024 --test -D warnings tools/wp142_icons_test.rs -o build/wp142-icons-test
	build/wp142-icons-test
	rustc --edition=2024 --test -D warnings userland/src/text.rs -o build/text-geometry-test
	build/text-geometry-test
	rustc --edition=2024 --test -D warnings --extern abi=build/boot-health-test/libabi.rlib tools/wp165_cert_test.rs -o build/wp165-cert-test
	build/wp165-cert-test
	python3 -B tools/wp166_preview_fixtures.py
	rustc --edition=2024 --test tools/wp166_preview_test.rs -o build/wp166-preview-test
	build/wp166-preview-test
	rustc --edition=2024 --test -D warnings --extern abi=build/boot-health-test/libabi.rlib tools/wp166_assistant_test.rs -o build/wp166-assistant-test
	build/wp166-assistant-test
	rustc --edition=2024 --test -D warnings --extern abi=build/boot-health-test/libabi.rlib tools/wp168_update_pipeline_test.rs -o build/wp168-update-pipeline-test
	build/wp168-update-pipeline-test
	rustc --edition=2024 --test -D warnings tools/wp114_stdlib_test.rs -o build/wp114-stdlib-test
	build/wp114-stdlib-test
	rustc --edition=2024 --test -D warnings tools/wp117_qasm_test.rs -o build/wp117-qasm-test
	build/wp117-qasm-test
	rustc --edition=2024 --test -D warnings tools/wp1172_qobj_test.rs -o build/wp1172-qobj-test
	build/wp1172-qobj-test
	rustc --edition=2024 --test -D warnings tools/wp1173_qcc_test.rs -o build/wp1173-qcc-test
	build/wp1173-qcc-test
	rustc --edition=2024 --test -D warnings --extern abi=build/boot-health-test/libabi.rlib --extern fat=build/libfat.rlib tools/wp1174_imgtool_test.rs -o build/wp1174-imgtool-test
	build/wp1174-imgtool-test
	rustc --edition=2024 --test -D warnings --extern abi=build/boot-health-test/libabi.rlib --extern fat=build/libfat.rlib tools/wp169_nativebuild_test.rs -o build/wp169-nativebuild-test
	build/wp169-nativebuild-test
	rustc --edition=2024 --test -D warnings tools/wp133_aml_test.rs -o build/wp133-aml-test
	build/wp133-aml-test
	python3 -B tools/test_demo.py
	python3 -B tools/test_wp124_capture.py
	python3 -B tools/test_wp94_module_smoke.py
	python3 -B tools/test_check_module_abi.py
	python3 -B tools/test_stamp_patch.py
	python3 -B tools/test_gnu_hash_break.py
	python3 -B tools/test_pie_break.py
	python3 -B tools/test_tls_break.py
	python3 -B tools/test_elf_abi_break.py
	python3 -B tools/test_check_kernel_relocs.py
	python3 -B tools/test_wp1512_frames.py
	python3 -B tools/test_wp154_windows.py
	python3 -B tools/test_smoketest_regressions.py
	cd tools && python3 -B -m unittest test_wp87_trace test_wp87_archive test_wp87_observer test_wp87_regression
	python3 -B tools/test_inventory.py
	rustc --edition=2024 --test -D warnings tools/wp155r19_fbmode_test.rs --extern abi=build/boot-health-test/libabi.rlib -o build/wp155r19-fbmode-test
	build/wp155r19-fbmode-test

.PHONY: unit-wp116-status
unit-wp116-status:
	@mkdir -p build/wp116-status-host
	rustc --edition=2024 -D warnings --crate-type=rlib --crate-name abi abi/src/lib.rs -o build/wp116-status-host/libabi.rlib
	rustc --edition=2024 -D warnings --crate-type=rlib --crate-name qah_status_v1 userland/services/status-v1/status_v1.rs -o build/wp116-status-host/libqah_status_v1.rlib
	rustc --edition=2024 --test -D warnings --extern qah_status_v1=build/wp116-status-host/libqah_status_v1.rlib tools/wp116_statusd_protocol_test.rs -o build/wp116-status-host/protocol
	build/wp116-status-host/protocol --test-threads=1
	rustc --edition=2024 --test -D warnings --cfg 'feature="wp116-statusd-restart"' --extern abi=build/wp116-status-host/libabi.rlib --extern qah_status_v1=build/wp116-status-host/libqah_status_v1.rlib tools/wp116_status_restart_host.rs -o build/wp116-status-host/restart
	build/wp116-status-host/restart --test-threads=1

# WP4.9: механическая проверка INV-10 - у каждого unsafe есть // SAFETY: или # Safety.
safety:
	python3 tools/check_safety.py

# WP4.4 + реестр 15.5/9: фаззинг парсеров на хосте (ELF, FAT, сеть
# ARP/IPv4/UDP/IPv6/TCP/DNS/DHCP, GPT, USB-дескрипторы, AML).
# `ITER=100000 make fuzz`; те же тесты с ITER по умолчанию и
# фиксированными сидами входят в make unit (cargo test / wp133-aml).
fuzz:
	$(CARGO) test -p abi --test fuzz_elf -- --nocapture
	$(CARGO) test -p abi --test fuzz_net -- --nocapture
	$(CARGO) test -p abi --test fuzz_gpt -- --nocapture
	$(CARGO) test -p abi --test fuzz_usb -- --nocapture
	$(CARGO) test -p fat --test fuzz_fat -- --nocapture
	@mkdir -p build
	rustc --edition=2024 --test -D warnings tools/wp133_aml_test.rs -o build/wp133-aml-test
	build/wp133-aml-test fuzz_aml --nocapture

.PHONY: wp1174-boot-check
# WP11.7.4 точечная приёмка (не make unit/test: нужен QEMU+OVMF):
# гость собирает образ mkimage из компонентов на диске, хост извлекает
# артефакт и грузит его отдельным экземпляром QEMU до shell.
wp1174-boot-check: build check-ovmf
	python3 tools/wp1174_boot_check.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image $(IMG)

.PHONY: gpt-image ab-boot-test
# A/B GPT-диск: ESP + QAH-SYSTEM-A/B (корни из build/root, различаются
# /slot-id.txt) + QAH-DATA + QAH-BOOTCTRL. Загрузчик выбирает слот по
# BOOTCTRL, ядро монтирует корень слота и /data. Раскладку читает GPT,
# в коде позиций разделов нет.
gpt-image: build
	rm -rf build/gpt-ab
	mkdir -p build/gpt-ab/esp/EFI/BOOT build/gpt-ab/data
	cp build/root/EFI/BOOT/BOOTX64.EFI build/gpt-ab/esp/EFI/BOOT/
	cp build/root/kernel.elf build/gpt-ab/esp/kernel.elf
	cp -r build/root build/gpt-ab/root-a
	cp -r build/root build/gpt-ab/root-b
	printf 'slot-a\n' > build/gpt-ab/root-a/slot-id.txt
	printf 'slot-b\n' > build/gpt-ab/root-b/slot-id.txt
	mkdir -p build/gpt-ab/root-a/data build/gpt-ab/root-b/data
	printf 'qah-data\n' > build/gpt-ab/data/data-id.txt
	python3 tools/mk_gpt_ab_image.py --out build/gpt-ab.img \
		--esp-tree build/gpt-ab/esp --root-a build/gpt-ab/root-a \
		--root-b build/gpt-ab/root-b --data-tree build/gpt-ab/data \
		--mkimage $(MKIMAGE)
	python3 tools/mk_gpt_ab_image.py --check build/gpt-ab.img

# Гостевой A/B-прогон: многократные переключения слотов настоящими
# перезагрузками, ручной и автоматический откат в обе стороны, /data.
ab-boot-test: build check-ovmf
	python3 tools/ab_boot_test.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --mem $(MEM) --smp $(SMP) $(if $(QEMU_EXTRA),--extra "$(QEMU_EXTRA)")

.PHONY: wp169-candidate-check
# WP16.9.2 точечная приёмка (не make unit/test: нужен QEMU+OVMF):
# гость собирает приложение native-build и образ-кандидат, хост
# сверяет манифест sha256, проверяет блокировку по битому исходнику
# и подменённому хэшу и грузит кандидат отдельным экземпляром QEMU
# до shell, где нативно собранное приложение печатает
# `native: candidate booted`.
wp169-candidate-check: build check-ovmf
	python3 tools/wp169_candidate_check.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image $(IMG)

.PHONY: kaslr-two-boot
# WP10.3.4 приёмка KASLR: две загрузки одного образа — разные базы
# ядра (третья при совпадении). Нужен собранный build/test.img
# (make test его создаёт); на KVM: QEMU_EXTRA="-enable-kvm -cpu host".
kaslr-two-boot: check-ovmf
	python3 tools/kaslr_two_boot.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image build/test.img --mem $(MEM) --smp $(SMP) --extra "$(QEMU_EXTRA)"

.PHONY: kaslr-edges
# WP10.3.5 края KASLR: одна загрузка с ожиданием режима EXPECT
# (forced-zero/forced-max/forced-tlb/disabled/random) + потребители под
# slide и негативный смоук утечки базы. Forced-режимы требуют сборки
# stub с тем же QAH_KASLR_FORCED_SLIDE, например:
#   make kaslr-edges QAH_KASLR_FORCED_SLIDE=max EXPECT=forced-max
# disabled: QEMU_EXTRA="-cpu qemu64,+smep,+smap,-rdrand,-rdseed".
kaslr-edges: build check-ovmf
	@test -n "$(EXPECT)" || { echo "usage: make kaslr-edges EXPECT=forced-max QAH_KASLR_FORCED_SLIDE=max"; exit 1; }
	rm -f build/test.img
	mkfs.fat -F $(FAT) -n COSDISK -C build/test.img $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
	$(MKIMAGE) put build/test.img build/root >/dev/null
	$(MKIMAGE) put build/test.img tools/fixtures >/dev/null
	python3 tools/kaslr_edges.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image build/test.img --mem $(MEM) --smp $(SMP) --extra "$(QEMU_EXTRA)" --expect $(EXPECT)

test: build check-ovmf unit safety
	@test -d build/root || { echo "build/root missing: run make build first"; exit 1; }
	rm -f build/test.img
	mkfs.fat -F $(FAT) -n COSDISK -C build/test.img $$(( $(IMG_SIZE_MB) * 1024 )) >/dev/null
	$(MKIMAGE) put build/test.img build/root >/dev/null
	$(MKIMAGE) put build/test.img tools/fixtures >/dev/null
	python3 tools/smoketest.py --qemu "$(QEMU)" --firmware "$(FIRMWARE)" --image build/test.img --mem $(MEM) --smp $(SMP) --extra "$(QEMU_EXTRA)" $(if $(ONLY),--only $(ONLY),) $(VOLUME_SMOKE)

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
	@echo "make legacy              build Legacy BIOS image build/legacy.img (MBR+stage2+FAT32)"
	@echo "make run-legacy          boot legacy image in QEMU/SeaBIOS (window + serial log)"
	@echo "make test-legacy         legacy smoke: shell, desktop screendump, clear refusals"
	@echo "make inspect [DIR=/bin]  list the image contents on the host"
	@echo "make fsck                check the image with fsck.fat"
	@echo "make addr2line ADDR=...  resolve a kernel address from a backtrace"
	@echo "make snapshot            copy the current working build to dist/"
	@echo "make backup [LABEL=x]    archive sources + build into backups/"
	@echo "make clean               remove build artifacts"
