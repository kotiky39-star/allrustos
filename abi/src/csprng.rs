//! WP16.5.8a: CSPRNG на ChaCha20 с fast key erasure (срез энтропии
//! 16.5.8; корни и доверенное время этим не закрываются).
//!
//! Конструкция — та же, что у arc4random/ChaCha20-DRBG в ядрах:
//! состояние — 256-битный ключ и 96-битный nonce, вывод — блоки
//! [`chacha20_block`] со счётчиком от 0. После КАЖДОГО вызова
//! [`Csprng::fill`] (одного батча) генератор переключевается из
//! собственного следующего блока: новый ключ — первые 32 байта блока,
//! новый nonce — следующие 12, счётчик сбрасывается, старый ключ и
//! остаток блока затираются. Поэтому компрометация текущего состояния
//! не открывает уже выданные батчи (fast key erasure / backtracking
//! resistance), а выданный батч не равен продолжению потока старого
//! ключа.
//!
//! Модуль не добывает энтропию сам: seed/reseed даёт вызывающий
//! (ядро — только RDSEED/RDRAND, см. `kernel/src/random.rs`). Без
//! seed `fill` отказывает и зануляет буфер — слабого fallback
//! (TSC/адреса) здесь нет и не будет. Reseed примешивает свежий
//! 256-битный seed XOR-ом в ключ и сбрасывает счётчик: при секретном
//! seed новое состояние непредсказуемо даже при известном старом.
//! Периодичность reseed и отказ при его неудаче — политика ядра,
//! не этого модуля.
//!
//! Ограничения: внешнего аудита нет; защита от снапшотов/форков ВМ
//! (одно состояние в двух клонах) не решается на этом уровне — её
//! даёт только свежий reseed после восстановления, которого в ОС
//! пока нет; health-тесты источника — на вызывающем (ядро проверяет
//! только CF инструкций, userland — пробу `OsEntropy`).

use crate::crypto::chacha20_block;

/// Длина seed и ключа CSPRNG, байты (256 бит).
pub const SEED_LEN: usize = 32;

/// Занулить буфер с секретом так, чтобы компилятор не выкинул запись
/// как мёртвую: volatile-записи + барьер. Используется для ключей,
/// seed и промежуточных блоков.
pub fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: byte — валидная ссылка на байт буфера вызывающего;
        // volatile-запись нуля по ней не выходит за границы.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// ChaCha20-CSPRNG с fast key erasure. `new()` — незасеянный:
/// `fill` отказывает, пока вызывающий не даст seed.
pub struct Csprng {
    key: [u8; SEED_LEN],
    nonce: [u8; 12],
    counter: u32,
    seeded: bool,
}

impl Default for Csprng {
    fn default() -> Self {
        Self::new()
    }
}

impl Csprng {
    pub const fn new() -> Self {
        Self {
            key: [0; SEED_LEN],
            nonce: [0; 12],
            counter: 0,
            seeded: false,
        }
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// Первичный seed: ключ = seed, nonce = 0, счётчик = 0.
    /// Повторный вызов на засеянном генераторе — это reseed по
    /// семантике вызывающего; здесь он просто заменяет состояние,
    /// поэтому ядро для периодического обновления зовёт [`Self::reseed`].
    pub fn seed(&mut self, seed: &[u8; SEED_LEN]) {
        self.key.copy_from_slice(seed);
        self.nonce = [0; 12];
        self.counter = 0;
        self.seeded = true;
    }

    /// Примешать свежий seed в существующее состояние (XOR в ключ,
    /// счётчик в 0). На незасеянном генераторе эквивалентен `seed`:
    /// XOR с нулевым ключом даёт сам seed.
    pub fn reseed(&mut self, seed: &[u8; SEED_LEN]) {
        for (key_byte, seed_byte) in self.key.iter_mut().zip(seed.iter()) {
            *key_byte ^= seed_byte;
        }
        self.counter = 0;
        self.seeded = true;
    }

    /// Стереть состояние: дальше `fill` отказывает до нового seed.
    pub fn erase(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.nonce);
        self.counter = 0;
        self.seeded = false;
    }

    /// Переключевание из собственного вывода (fast key erasure):
    /// следующий блок старого ключа становится новым ключом/nonce,
    /// старый ключ затирается до записи нового поверх него.
    fn rekey(&mut self) {
        let mut block = self.next_block();
        wipe(&mut self.key);
        wipe(&mut self.nonce);
        self.key.copy_from_slice(&block[..SEED_LEN]);
        self.nonce.copy_from_slice(&block[SEED_LEN..SEED_LEN + 12]);
        wipe(&mut block);
        self.counter = 0;
    }

    fn next_block(&mut self) -> [u8; 64] {
        // Счётчик не должен переполниться на одном ключе: при подходе
        // к пределу переключеваемся раньше (батч ядра ≤ 1024 байт,
        // но abi не полагается на вызывающего).
        if self.counter == u32::MAX {
            self.rekey();
        }
        let block = chacha20_block(&self.key, &self.nonce, self.counter);
        self.counter += 1;
        block
    }

    /// Заполнить `out` случайными байтами. `false` — генератора нет
    /// (не засеян): буфер занулён, частичной выдачи нет. После
    /// успешной выдачи батча состояние переключевается (см. модуль):
    /// следующий батч не является продолжением потока этого ключа.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        if !self.seeded {
            wipe(out);
            return false;
        }
        if out.is_empty() {
            return true;
        }
        for chunk in out.chunks_mut(64) {
            let mut block = self.next_block();
            chunk.copy_from_slice(&block[..chunk.len()]);
            wipe(&mut block);
        }
        self.rekey();
        true
    }
}
