//! WP16.5.8a: энтропия ядра для userland (срез 16.5.8; корни и
//! доверенное время не закрыты, гейт TLS остаётся refused).
//!
//! Пул — один ChaCha20-CSPRNG с fast key erasure ([`abi::csprng`])
//! под листовым SpinLock `random` (аудит замков — `sync.rs`).
//! Seed — 256 бит только из аппаратного источника: RDSEED
//! предпочтительно (сырая энтропия), иначе RDRAND (кондиционированный
//! DRBG CPU); повторы при CF=0 ограничены. TSC/адресного fallback
//! НЕТ: CPU без RDSEED/RDRAND или источник, не давший seed, —
//! честный отказ `-EAGAIN` из `getrandom` и качество `None` в
//! `trust-status`, а не слабая случайность. В QEMU/TCG инструкции
//! эмулирует хост (`+rdrand` в Makefile) — это не доказательство
//! качества на железе Максима, живая приёмка остаётся 16.5.8.
//!
//! Reseed: каждые [`RESEED_BYTES`] выданных байт свежий 256-битный
//! seed того же источника примешивается в ключ. Порог 64 КиБ —
//! компромисс: окно выдачи на одном seed-epoch мало (при потолке
//! вызова 1024 байта это минимум 64 вызова), а цена reseed — четыре
//! инструкции RDSEED/RDRAND. Если reseed не удался, выдача после
//! порога ОСТАНАВЛИВАЕТСЯ (`-EAGAIN` до успешного reseed), а не
//! продолжается молча на старом состоянии.
//!
//! Диагностика без секретов: источник seed, seeded yes/no, счётчик
//! reseed ([`status`], shell `trust-status`). Сами байты и seed
//! никуда не печатаются и затираются после использования.
//!
//! Ограничения: health-тестов источника сверх CF нет; защита от
//! снапшотов/клонов ВМ (reseed после восстановления) нет; virtio-rng
//! нет. Замок держится на время сбора seed: повторы ограничены
//! ([`SEED_TRIES`] на слово), прерывания на этом CPU запрещены
//! семантикой SpinLock — на железе с залипшим CF это ограниченная
//! задержка, а не зависание.

use abi::csprng::{wipe, Csprng, SEED_LEN};
use abi::sys::errno;
use abi::trust::EntropyQuality;

use crate::stack_protector;
use crate::sync::SpinLock;

/// Выдано байт на одном seed-epoch до обязательного reseed.
const RESEED_BYTES: u64 = 64 * 1024;
/// Попыток на одно 64-битное слово seed при CF=0. RDSEED под
/// конкуренцией ядер может отказывать сериями; 1024 попыток с
/// `spin_loop` — с запасом, но конечно: дальше честный отказ.
const SEED_TRIES: u32 = 1024;

/// Откуда взят seed пула. `None` — пул не засеян.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedSource {
    None,
    Rdseed,
    Rdrand,
}

impl SeedSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Rdseed => "rdseed",
            Self::Rdrand => "rdrand",
        }
    }
}

/// Диагностика пула без секретов (shell `trust-status`).
#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub source: SeedSource,
    pub seeded: bool,
    pub reseeds: u64,
}

impl Status {
    /// Качество для гейта доверия: `OsCsprng` только при засеянном
    /// пуле, иначе честное `None`.
    pub fn quality(&self) -> EntropyQuality {
        if self.seeded {
            EntropyQuality::OsCsprng
        } else {
            EntropyQuality::None
        }
    }
}

struct Pool {
    csprng: Csprng,
    source: SeedSource,
    reseeds: u64,
    bytes_since_reseed: u64,
}

static POOL: SpinLock<Pool> = SpinLock::new(
    "random",
    Pool {
        csprng: Csprng::new(),
        source: SeedSource::None,
        reseeds: 0,
        bytes_since_reseed: 0,
    },
);

/// Собрать 256-битный seed: RDSEED, если CPU умеет, иначе RDRAND.
/// Частично собранный seed при отказе источника затирается и не
/// используется; если RDSEED есть, но не дал seed, пробуем RDRAND
/// (метка источника в диагностике — фактическая).
fn collect_seed() -> Option<([u8; SEED_LEN], SeedSource)> {
    if stack_protector::has_rdseed()
        && let Some(seed) = collect_words(stack_protector::rdseed)
    {
        return Some((seed, SeedSource::Rdseed));
    }
    if stack_protector::has_rdrand()
        && let Some(seed) = collect_words(stack_protector::rdrand)
    {
        return Some((seed, SeedSource::Rdrand));
    }
    None
}

fn collect_words(next: fn() -> Option<u64>) -> Option<[u8; SEED_LEN]> {
    let mut seed = [0u8; SEED_LEN];
    for word in seed.chunks_mut(8) {
        let mut value = None;
        for _ in 0..SEED_TRIES {
            if let Some(v) = next() {
                value = Some(v);
                break;
            }
            core::hint::spin_loop();
        }
        match value {
            Some(v) => word.copy_from_slice(&v.to_le_bytes()),
            None => {
                wipe(&mut seed);
                return None;
            }
        }
    }
    Some(seed)
}

impl Pool {
    /// Засеять при первом использовании. `false` — аппаратной
    /// энтропии нет, пул остаётся незасеянным.
    fn ensure_seeded(&mut self) -> bool {
        if self.csprng.is_seeded() {
            return true;
        }
        match collect_seed() {
            Some((mut seed, source)) => {
                self.csprng.seed(&seed);
                wipe(&mut seed);
                self.source = source;
                self.bytes_since_reseed = 0;
                true
            }
            None => false,
        }
    }

    /// Обязательный reseed после порога выдачи. `false` — источник
    /// не дал seed: выдача останавливается до успешного reseed.
    fn reseed(&mut self) -> bool {
        match collect_seed() {
            Some((mut seed, source)) => {
                self.csprng.reseed(&seed);
                wipe(&mut seed);
                self.source = source;
                self.reseeds += 1;
                self.bytes_since_reseed = 0;
                true
            }
            None => false,
        }
    }
}

/// Заполнить `out` случайными байтами пула. `-EAGAIN` — нет
/// аппаратной энтропии или обязательный reseed не удался; буфер
/// при отказе занулён, частичной выдачи нет.
pub fn fill(out: &mut [u8]) -> Result<(), i64> {
    let mut pool = POOL.lock();
    if !pool.ensure_seeded() {
        wipe(out);
        return Err(errno::EAGAIN);
    }
    if pool.bytes_since_reseed >= RESEED_BYTES && !pool.reseed() {
        wipe(out);
        return Err(errno::EAGAIN);
    }
    if !pool.csprng.fill(out) {
        // Недостижимо после ensure_seeded, но отказ честнее выдачи.
        return Err(errno::EAGAIN);
    }
    pool.bytes_since_reseed += out.len() as u64;
    Ok(())
}

/// Состояние пула для `trust-status`. Пробует засеять пул, если он
/// ещё не засеян: диагностика показывает фактическую доступность
/// энтропии, а не «никто ещё не спрашивал».
pub fn status() -> Status {
    let mut pool = POOL.lock();
    pool.ensure_seeded();
    Status {
        source: pool.source,
        seeded: pool.csprng.is_seeded(),
        reseeds: pool.reseeds,
    }
}
