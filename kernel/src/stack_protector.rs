//! WP10.5: защита стека (stack protector, `-Z stack-protector=strong`).
//!
//! Ядро, `core`/`alloc`/`compiler_builtins` (через `RUSTFLAGS` в Makefile) и
//! модули `.ko` собираются с канарейкой в каждой функции, у которой есть
//! локальный массив или берётся адрес локальной переменной. LLVM для
//! `x86_64-unknown-none`-семейства читает канарейку из глобальной
//! [`__stack_chk_guard`] и при несовпадении в эпилоге вызывает
//! [`__stack_chk_fail`], который уходит в обычную панику ядра (дамп WP3.3,
//! остановка остальных CPU) со строкой `stack smashing detected`.
//!
//! Канарейка не зашита в образ: [`init`] вызывается из голого `_start` ДО
//! `kernel_main`, то есть до первого защищённого кадра, и заменяет
//! placeholder случайным значением. Источник — `rdrand`/`rdseed`, если CPU
//! их умеет (в QEMU/TCG `+rdrand` включается явно, как SMEP/SMAP в WP10.1);
//! иначе микс `rdtsc` с адресом BootInfo. Младший байт обнуляется
//! (terminator canary, как в Linux/glibc): строковое переполнение упирается
//! в ноль, энтропии остаётся 56 бит. После `init` значение никогда не
//! меняется: кадры приостановленных задач, AP и обработчиков прерываний
//! проверяют ту же канарейку, что загрузили на входе.
//!
//! Модули `.ko` импортируют те же два символа; загрузчик
//! ([`crate::lkm`]) разрешает их в адреса ядра, поэтому у модуля та же
//! канарейка, что у ядра, а сбой в модуле — та же паника.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Канарейка стека ядра. LLVM генерирует прямое чтение этого символа
/// (`mov (%rip), %reg` / GOT в модулях), поэтому тип обязан быть ровно
/// одним `u64` без обёрток; `AtomicU64` этому удовлетворяет и даёт
/// безопасную запись из [`init`].
///
/// Placeholder до [`init`] не используется ни одним кадром: `init`
/// вызывается из `_start` раньше любого Rust-кода. Значение ненулевое и с
/// нулевым младшим байтом, чтобы даже гипотетический ранний кадр не
/// сравнивался с нулём.
#[unsafe(no_mangle)]
pub static __stack_chk_guard: AtomicU64 = AtomicU64::new(0x5a3c_96f0_1e2d_4b00);

/// Откуда взялась канарейка (для строки журнала загрузки).
static SOURCE: AtomicU32 = AtomicU32::new(0);
const SOURCE_RDRAND: u32 = 1;
const SOURCE_RDSEED: u32 = 2;
const SOURCE_TSC_MIX: u32 = 3;

/// WP16.5.4 диагностика: CPU умеет RDRAND (CPUID.1:ECX[30]).
/// WP16.5.8a: та же проверка — источник seed пула `random`.
pub(crate) fn has_rdrand() -> bool {
    cpuid_reg(1, 2) & (1 << 30) != 0
}

/// WP16.5.4 диагностика: CPU умеет RDSEED (CPUID.7.0:EBX[18]).
pub(crate) fn has_rdseed() -> bool {
    cpuid_reg(0, 0) >= 7 && cpuid_reg(7, 1) & (1 << 18) != 0
}

/// Название источника канарейки для журнала.
pub fn source_name() -> &'static str {
    match SOURCE.load(Ordering::Relaxed) {
        SOURCE_RDRAND => "rdrand",
        SOURCE_RDSEED => "rdseed",
        _ => "tsc-mix",
    }
}

/// SplitMix64-финализатор: перемешивает слабые входы (rdtsc, адрес) в
/// равномерно распределённые биты. Скалярная арифметика без массивов и
/// адресов локальных переменных — функция не инструментируется канарейкой,
/// что критично для [`init`] (см. ниже).
#[inline(always)]
pub(crate) fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Один регистр результата CPUID (`which`: 0=EAX, 1=EBX, 2=ECX, 3=EDX).
/// Скалярный возврат вместо структуры: [`init`] не должна брать адрес
/// локальной переменной (sret) и получать канарейку.
#[inline(always)]
pub(crate) fn cpuid_reg(leaf: u32, which: u32) -> u32 {
    let eax: u32;
    let ebx: u64;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID доступна на любом x86_64 и не имеет побочных эффектов;
    // rbx сохраняется и восстанавливается внутри блока (LLVM резервирует его).
    unsafe {
        asm!(
            "mov {rbx_save}, rbx",
            "cpuid",
            "xchg {rbx_save}, rbx",
            rbx_save = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") 0u32 => ecx,
            out("edx") edx,
            options(nostack, preserves_flags),
        );
    }
    match which {
        0 => eax,
        1 => ebx as u32,
        2 => ecx,
        _ => edx,
    }
}

/// Одна попытка `rdrand`: `None`, если генератор временно недоступен (CF=0).
#[inline(always)]
pub(crate) fn rdrand() -> Option<u64> {
    let value: u64;
    let ok: u8;
    // SAFETY: вызывается только после проверки CPUID.1:ECX[30] в init;
    // инструкция не трогает память и стек.
    unsafe {
        asm!(
            "rdrand {value}",
            "setc {ok}",
            value = out(reg) value,
            ok = out(reg_byte) ok,
            options(nomem, nostack),
        );
    }
    if ok != 0 { Some(value) } else { None }
}

/// Одна попытка `rdseed`: `None`, если энтропии пока нет (CF=0).
/// WP16.5.8a: также источник seed пула `random` (предпочтительный).
#[inline(always)]
pub(crate) fn rdseed() -> Option<u64> {
    let value: u64;
    let ok: u8;
    // SAFETY: вызывается только после проверки CPUID.7.0:EBX[18] в init;
    // инструкция не трогает память и стек.
    unsafe {
        asm!(
            "rdseed {value}",
            "setc {ok}",
            value = out(reg) value,
            ok = out(reg_byte) ok,
            options(nomem, nostack),
        );
    }
    if ok != 0 { Some(value) } else { None }
}

/// Счётчик тактов; на x86_64 TSC есть всегда, но вызывающий проверяет
/// CPUID.1:EDX[4], чтобы не получить #UD на экзотическом CPU.
#[inline(always)]
pub(crate) fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: вызывается только после проверки CPUID.1:EDX[4] в init;
    // чтение TSC не имеет побочных эффектов.
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Ставит случайную канарейку. Вызывается ровно один раз из голого
/// `_start` до `kernel_main`; `seed` — физический адрес BootInfo.
///
/// Функция и все её помощники намеренно скалярны (нет массивов, адресов
/// локальных переменных и вызовов, возвращающих структуры): при
/// `stack-protector=strong` такой код не инструментируется, иначе её
/// собственный эпилог сравнивал бы канарейку, загруженную до записи, с
/// новой и падал бы в [`__stack_chk_fail`]. Отсутствие канарейки в этой
/// функции проверяется дизассемблером собранного ядра (нет ссылок на
/// `__stack_chk_guard`).
#[inline(never)]
pub extern "C" fn init(seed: u64) {
    let max_basic = cpuid_reg(0, 0);
    let ecx1 = cpuid_reg(1, 2);
    let edx1 = cpuid_reg(1, 3);
    let mut x = mix(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut source = SOURCE_TSC_MIX;

    // rdseed — прямой источник энтропии, предпочитаем его; rdrand —
    // кондиционированный DRBG, тоже полноценный источник для канарейки.
    let ebx7 = if max_basic >= 7 { cpuid_reg(7, 1) } else { 0 };
    if ebx7 & (1 << 18) != 0 {
        let mut got = 0u32;
        let mut tries = 0u32;
        while got < 2 && tries < 64 {
            tries += 1;
            if let Some(v) = rdseed() {
                x = mix(x ^ v);
                got += 1;
            }
        }
        if got == 2 {
            source = SOURCE_RDSEED;
        }
    }
    if source == SOURCE_TSC_MIX && ecx1 & (1 << 30) != 0 {
        let mut got = 0u32;
        let mut tries = 0u32;
        while got < 2 && tries < 16 {
            tries += 1;
            if let Some(v) = rdrand() {
                x = mix(x ^ v);
                got += 1;
            }
        }
        if got == 2 {
            source = SOURCE_RDRAND;
        }
    }
    // TSC примешиваем всегда, когда он есть: даже при rdrand это не вредит,
    // а без него — единственный непредсказуемый из образа вход вместе с
    // адресом BootInfo (момент загрузки и раскладка памяти прошивки).
    if edx1 & (1 << 4) != 0 {
        x = mix(x ^ rdtsc());
        x = mix(x ^ rdtsc().rotate_left(23));
    }

    // Terminator canary: младший байт 0, остальные биты случайны; ноль
    // целиком исключён, иначе переполнение нулями проходило бы проверку.
    let mut guard = x & !0xff;
    if guard == 0 {
        guard = 0x5a3c_96f0_1e2d_4b00;
    }
    SOURCE.store(source, Ordering::Relaxed);
    __stack_chk_guard.store(guard, Ordering::Relaxed);
}

/// Обработчик, который LLVM вызывает при несовпадении канарейки в эпилоге
/// любой защищённой функции ядра или модуля. Стек вызывающего уже
/// испорчен, поэтому не пытаемся возвращаться: обычная паника ядра
/// (остановка остальных CPU, бэктрейс, crash dump WP3.3, halt).
#[unsafe(no_mangle)]
pub extern "C" fn __stack_chk_fail() -> ! {
    panic!("stack smashing detected");
}

/// Намеренное переполнение буфера для `crash stack-smash` (приёмка WP10.5).
///
/// Пишет байты выше конца локального массива — туда, где эпилог держит
/// канарейку (между локальными переменными и сохранёнными регистрами).
/// Проверка в эпилоге обязана сработать раньше возврата, поэтому функция
/// никогда не возвращается вызывающему, хотя тип это допускает.
#[inline(never)]
pub fn deliberate_smash() -> u8 {
    let mut buf = [0u8; 64];
    let ptr = core::hint::black_box(buf.as_mut_ptr());
    // Цикл записи — на asm с указателем в регистре: компилятор вправе
    // заспилить ptr в слот сразу над буфером, и обычная запись по
    // переполнению испортила бы сам указатель раньше канарейки (#PF
    // вместо stack smashing). Здесь портится только кадр, не регистры.
    // SAFETY: намеренная порча собственного кадра ради проверки
    // канарейки WP10.5; запись идёт вверх по стеку (страницы отображены),
    // эпилог обнаружит испорченную канарейку и уйдёт в обработчик до
    // любого использования испорченных данных.
    unsafe {
        core::arch::asm!(
            "mov ecx, 64",
            "2: mov byte ptr [rax + rcx], 0x41",
            "inc rcx",
            "cmp rcx, 160",
            "jne 2b",
            in("rax") ptr,
            out("rcx") _,
            options(nostack),
        );
    }
    core::hint::black_box(buf[0])
}
