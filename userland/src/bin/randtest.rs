//! WP16.5.8a: гостевая проверка энтропии — `getrandom` ядра и
//! `OsEntropy` userland. Сами случайные байты НЕ печатаются:
//! проверяются только различие двух выдач, не-нули, отказ на
//! превышение потолка вызова и качество после пробы.

#![no_std]
#![no_main]

use userland::{entry, eprintln, println, Args};

entry!(main);

fn fail(what: &str) -> i32 {
    eprintln!("RANDTEST FAIL: {}", what);
    2
}

fn main(_args: Args) -> i32 {
    // До пробы качество честно None и fill отказывает.
    let mut entropy = userland::OsEntropy::new();
    let mut buf = [0xAAu8; 32];
    if abi::trust::EntropySource::quality(&entropy) != abi::trust::EntropyQuality::None
        || abi::trust::EntropySource::fill(&mut entropy, &mut buf)
        || buf != [0; 32]
    {
        return fail("unprobed OsEntropy claimed quality or filled");
    }
    if !entropy.probe() {
        return fail("OsEntropy probe refused (no hardware entropy?)");
    }
    if abi::trust::EntropySource::quality(&entropy) != abi::trust::EntropyQuality::OsCsprng {
        return fail("probed OsEntropy quality is not os-csprng");
    }
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    if !abi::trust::EntropySource::fill(&mut entropy, &mut first)
        || !abi::trust::EntropySource::fill(&mut entropy, &mut second)
    {
        return fail("OsEntropy fill refused after probe");
    }
    if first == second {
        return fail("two getrandom batches are identical");
    }
    if first.iter().all(|&b| b == 0) || second.iter().all(|&b| b == 0) {
        return fail("getrandom batch is all zero");
    }
    // Прямой сисколл: потолок вызова и зарезервированные flags.
    let mut big = [0u8; 1025];
    let r = userland::syscall3(
        abi::sys::SYS_GETRANDOM,
        big.as_mut_ptr() as u64,
        big.len() as u64,
        0,
    );
    if r != -userland::errno::EINVAL {
        return fail("oversize getrandom was not EINVAL");
    }
    let r = userland::syscall3(
        abi::sys::SYS_GETRANDOM,
        first.as_mut_ptr() as u64,
        first.len() as u64,
        1,
    );
    if r != -userland::errno::EINVAL {
        return fail("getrandom with flags was not EINVAL");
    }
    // Обёртка режет длинный буфер на куски потолка сама.
    if userland::getrandom(&mut big) != big.len() as i64 {
        return fail("chunked getrandom wrapper refused");
    }
    abi::csprng::wipe(&mut first);
    abi::csprng::wipe(&mut second);
    abi::csprng::wipe(&mut big);
    println!("RANDTEST: ALL OK");
    0
}
