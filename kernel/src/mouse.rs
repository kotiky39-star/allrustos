//! Мышь PS/2: вспомогательный порт контроллера i8042, прерывание IRQ12.
//!
//! * Инициализация: включение порта AUX, сброс, определение IntelliMouse
//!   (magic-последовательность sample rate 200/100/80 -> ID 3, колесо).
//! * Пакеты: 3 байта (обычная мышь) или 4 байта (IntelliMouse: 4-й — колесо
//!   и дополнительные кнопки). Байты приходят по одному в прерывании,
//!   собираются конечным автоматом; синхронизация по биту 3 первого байта.
//! * События складываются в кольцевой буфер фиксированного размера
//!   (без выделения памяти в IRQ); потребители читают `try_read_event`
//!   или блокирующе `read_event`.
//! * Абсолютная позиция курсора ведётся здесь же: чувствительность в процентах,
//!   ограничение краями экрана (размер берётся из фреймбуфера BootInfo).

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::arch::port::{io_wait, Port};
use crate::sync::SpinLock;

// SAFETY: 0x60/0x64 — порты i8042; байты мыши читает только обработчик IRQ12
// и опрос в init (прерывания тогда запрещены), байты клавиатуры — IRQ1,
// поэтому конфликтов чтения нет.
const DATA: Port<u8> = unsafe { Port::new(0x60) };
// SAFETY: см. выше.
const STATUS: Port<u8> = unsafe { Port::new(0x64) };

const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
const STATUS_AUX_DATA: u8 = 1 << 5;

/// Команда контроллеру: включить второй порт (AUX).
const CMD_ENABLE_AUX: u8 = 0xA8;
/// Префикс: следующий байт уходит устройству AUX.
const CMD_AUX_PREFIX: u8 = 0xD4;

const STATUS_OUTPUT_FULL_TIMEOUT: u32 = 200_000;

/// Кнопки: биты как в байте 0 пакета (+ биты 4/5 для IntelliMouse Explorer).
pub const BTN_LEFT: u8 = 0x01;
pub const BTN_RIGHT: u8 = 0x02;

/// Событие мыши (одно собранное сообщение пакета).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseEvent {
    /// Смещение по X в экранных пикселях (с учётом чувствительности).
    pub dx: i32,
    /// Смещение по Y в экранных пикселях (вниз положительно).
    pub dy: i32,
    /// Маска кнопок (BTN_LEFT | BTN_RIGHT | BTN_MIDDLE | ...).
    pub buttons: u8,
    /// Прокрутка колеса за пакет: знак как приходит от PS/2/QEMU
    /// (плюс = колесо к себе, «вниз»); [`crate::input`] нормализует EV_SCROLL
    /// к общепринятому «плюс = вверх».
    pub scroll: i8,
}

const EMPTY: MouseEvent = MouseEvent { dx: 0, dy: 0, buttons: 0, scroll: 0 };

/// Кольцевой буфер событий (фиксированный, без аллокаций в IRQ).
struct Queue {
    buf: [MouseEvent; 64],
    head: usize,
    len: usize,
}

impl Queue {
    const fn new() -> Self {
        Queue { buf: [EMPTY; 64], head: 0, len: 0 }
    }

    fn push(&mut self, e: MouseEvent) -> bool {
        if self.len == self.buf.len() {
            return false;
        }
        let tail = (self.head + self.len) % self.buf.len();
        self.buf[tail] = e;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<MouseEvent> {
        if self.len == 0 {
            return None;
        }
        let e = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(e)
    }
}

/// Состояние драйвера под одним замком: очередь + автомат сборки пакета.
struct Mouse {
    queue: Queue,
    /// Принятые байты текущего пакета.
    packet: [u8; 4],
    /// Сколько байтов пакета принято.
    idx: usize,
    /// Длина пакета: 3 (обычная) или 4 (IntelliMouse).
    packet_len: usize,
}

static MOUSE: SpinLock<Mouse> = SpinLock::new(
    "mouse",
    Mouse { queue: Queue::new(), packet: [0; 4], idx: 0, packet_len: 3 },
);

/// Текущая позиция курсора (экранные координаты).
static POS_X: AtomicI32 = AtomicI32::new(0);
static POS_Y: AtomicI32 = AtomicI32::new(0);
/// Чувствительность в процентах (100 = 1:1).
static SENSITIVITY: AtomicU32 = AtomicU32::new(100);
/// Остаток масштабирования (сотые доли пикселя, |rem| < 100): без него
/// целочисленное raw*sens/100 съедало мелкие шаги при sens != 100.
static REM_X: AtomicI32 = AtomicI32::new(0);
static REM_Y: AtomicI32 = AtomicI32::new(0);
/// Идентификатор устройства мыши (0/3 = без доп. кнопок, 4 = Explorer).
static DEVICE_ID: AtomicU8 = AtomicU8::new(0);
/// Счётчики для диагностики.
static PACKETS: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Низкоуровневый обмен с контроллером (только на этапе init, IRQ запрещены)
// ---------------------------------------------------------------------------

/// Ждёт, пока входной буфер контроллера освободится.
fn wait_input_ready() {
    for _ in 0..STATUS_OUTPUT_FULL_TIMEOUT {
        if STATUS.read() & STATUS_INPUT_FULL == 0 {
            return;
        }
        io_wait();
    }
}

/// Ждёт байт ответа в выходном буфере; false — таймаут.
fn wait_output() -> bool {
    for _ in 0..STATUS_OUTPUT_FULL_TIMEOUT {
        if STATUS.read() & STATUS_OUTPUT_FULL != 0 {
            return true;
        }
        io_wait();
    }
    false
}

/// Команда контроллеру i8042 (порт 0x64).
fn controller_command(cmd: u8) {
    wait_input_ready();
    STATUS.write(cmd);
}

/// Читает байт ответа после команды контроллеру.
fn controller_read() -> Option<u8> {
    if wait_output() {
        Some(DATA.read())
    } else {
        None
    }
}

/// Посылает байт устройству AUX (мышь) через префикс 0xD4.
fn aux_command(cmd: u8) {
    wait_input_ready();
    STATUS.write(CMD_AUX_PREFIX);
    wait_input_ready();
    DATA.write(cmd);
}

/// Посылает команду мыши и ждёт подтверждение 0xFA.
fn aux_command_ack(cmd: u8) -> bool {
    aux_command(cmd);
    controller_read() == Some(0xFA)
}

/// Устанавливает sample rate (часть magic-последовательности IntelliMouse).
fn set_sample_rate(rate: u8) -> bool {
    aux_command_ack(0xF3) && aux_command_ack(rate)
}

/// Сливает оставшиеся байты ответов (после сброса и т.п.).
fn flush_aux() {
    for _ in 0..16 {
        if STATUS.read() & STATUS_OUTPUT_FULL == 0 {
            return;
        }
        let _ = DATA.read();
        io_wait();
    }
}

// ---------------------------------------------------------------------------
// Инициализация
// ---------------------------------------------------------------------------

/// Инициализирует мышь и разрешает IRQ12.
///
/// Вызывается из `keyboard::init()` в конце: прерывания на этом этапе ещё
/// запрещены, поэтому опрос контроллера безопасен.
pub fn init() -> Result<&'static str, &'static str> {
    // Включаем второй порт контроллера.
    controller_command(CMD_ENABLE_AUX);

    // Конфигурация: бит 1 = IRQ12 (AUX) разрешён, бит 5 = тактирование AUX включено.
    controller_command(0x20);
    let cfg = controller_read().ok_or("no i8042 response")?;
    let cfg = (cfg | 0x02) & !0x20;
    controller_command(0x60);
    wait_input_ready();
    DATA.write(cfg);

    // Сброс мыши: ждём ACK, результат самотеста и идентификатор.
    aux_command(0xFF);
    if controller_read() != Some(0xFA) {
        return Err("mouse did not ack reset (not present?)");
    }
    if controller_read() != Some(0xAA) {
        return Err("mouse self-test failed");
    }
    flush_aux();

    // Magic-последовательность: sample rate 200/100/80 включает колесо.
    let mut packet_len = 3usize;
    if set_sample_rate(200) && set_sample_rate(100) && set_sample_rate(80) {
        aux_command(0xF2);
        if controller_read() == Some(0xFA) {
            if let Some(id) = controller_read() {
                DEVICE_ID.store(id, Ordering::Relaxed);
                if id == 3 || id == 4 {
                    packet_len = 4;
                }
            }
        }
    }
    flush_aux();

    // Magic-последовательность 200/100/80 определяет ID, но ОСТАВЛЯЕТ мышь на
    // 80 Гц. Возвращаем рабочую частоту: 200 Гц для IntelliMouse (ID 3/4),
    // 100 Гц для обычной. Иначе пакеты идут реже и крупнее -> на медленном
    // движении курсор шагает рывками. ID при смене rate не сбрасывается.
    let rate = if packet_len == 4 { 200 } else { 100 };
    if !set_sample_rate(rate) {
        let _ = set_sample_rate(100);
    }
    flush_aux();

    // Разрешаем передачу пакетов и прерывания.
    if !aux_command_ack(0xF4) {
        return Err("mouse did not enable data reporting");
    }
    flush_aux();
    MOUSE.lock().packet_len = packet_len;
    crate::interrupts::unmask_irq(crate::interrupts::IRQ_MOUSE);

    Ok(match packet_len {
        4 => "IntelliMouse detected, 4-byte packets (wheel), IRQ12",
        _ => "standard PS/2 mouse, 3-byte packets, IRQ12",
    })
}

// ---------------------------------------------------------------------------
// Прерывание IRQ12
// ---------------------------------------------------------------------------

/// Обработчик IRQ12: читает один байт и кормит автомат пакета.
pub fn on_irq() {
    let status = STATUS.read();
    if status & STATUS_OUTPUT_FULL == 0 {
        return;
    }
    if status & STATUS_AUX_DATA == 0 {
        // Байт клавиатуры: его заберёт IRQ1, не трогаем буфер.
        return;
    }
    let byte = DATA.read();

    let mut mouse = MOUSE.lock();
    // Синхронизация: первый байт пакета всегда имеет бит 3.
    if mouse.idx == 0 && byte & 0x08 == 0 {
        return;
    }
    // Индекс в локаль: packet и idx доступны через DerefMut guard'а замка,
    // одновременные borrows guard'а запрещены (E0502).
    let idx = mouse.idx;
    mouse.packet[idx] = byte;
    let next = idx + 1;
    mouse.idx = next;
    if next < mouse.packet_len {
        return;
    }
    mouse.idx = 0;
    let [b0, b1, b2, b3] = mouse.packet;

    // Переполнение счётчиков движения: пакет недостоверен.
    if b0 & 0xC0 != 0 {
        return;
    }
    PACKETS.fetch_add(1, Ordering::Relaxed);

    // Знаковые смещения: байты 1/2 — дополняльный код; Y мыши вверх положителен,
    // а экранный Y растёт вниз, поэтому знак инвертируем.
    // PS/2: дельты 9-битные, знак в b0 (бит 4 = X, бит 5 = Y).
    // b1 as i8 терял знак при |delta| в 128..255 -> рывок назад.
    let raw_dx = i32::from(b1) - if b0 & 0x10 != 0 { 256 } else { 0 };
    let raw_dy = -(i32::from(b2) - if b0 & 0x20 != 0 { 256 } else { 0 });

    // Чувствительность в процентах.
    let sens = SENSITIVITY.load(Ordering::Relaxed) as i32;
    let ax = raw_dx * sens + REM_X.load(Ordering::Relaxed);
    let dx = ax / 100;
    REM_X.store(ax - dx * 100, Ordering::Relaxed);
    let ay = raw_dy * sens + REM_Y.load(Ordering::Relaxed);
    let dy = ay / 100;
    REM_Y.store(ay - dy * 100, Ordering::Relaxed);

    // Кнопки: три стандартные + две дополнительные у IntelliMouse Explorer.
    let mut buttons = b0 & 0x07;
    if DEVICE_ID.load(Ordering::Relaxed) == 4 {
        buttons |= (b3 & 0x30) >> 2;
    }

    // Колесо: младшие 4 байта 3 со знаком.
    let scroll = if mouse.packet_len == 4 {
        let s = b3 & 0x0F;
        if s & 0x08 != 0 { (s as i8) - 16 } else { s as i8 }
    } else {
        0
    };

    // Абсолютная позиция с ограничением краями экрана.
    let fb = &crate::boot_info().framebuffer;
    let max_x = fb.width.saturating_sub(1) as i32;
    let max_y = fb.height.saturating_sub(1) as i32;
    let x = POS_X.load(Ordering::Relaxed).clamp(0, max_x) + dx;
    let y = POS_Y.load(Ordering::Relaxed).clamp(0, max_y) + dy;
    POS_X.store(x.clamp(0, max_x), Ordering::Relaxed);
    POS_Y.store(y.clamp(0, max_y), Ordering::Relaxed);

    let event = MouseEvent { dx, dy, buttons, scroll };
    if !mouse.queue.push(event) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Потребительский API
// ---------------------------------------------------------------------------

/// Неблокирующее чтение события.
pub fn try_read_event() -> Option<MouseEvent> {
    MOUSE.lock().queue.pop()
}

/// Блокирующее чтение: уступает процессор, пока событий нет.
pub fn read_event() -> MouseEvent {
    loop {
        if let Some(e) = try_read_event() {
            return e;
        }
        if crate::arch::cpu::interrupts_enabled() && crate::scheduler::is_running() {
            crate::scheduler::yield_now();
        } else {
            core::hint::spin_loop();
        }
    }
}

/// Текущая позиция курсора.
pub fn position() -> (i32, i32) {
    (POS_X.load(Ordering::Relaxed), POS_Y.load(Ordering::Relaxed))
}





// ---------------------------------------------------------------------------
// Отладочный журнал (этап A): печатает события в консоль с прореживанием
// ---------------------------------------------------------------------------

/// Чувствительность в процентах (50..=400). 100 = 1:1.
/// Читается в обработчике IRQ12 при масштабировании дельт пакета.
pub fn set_sensitivity(percent: u32) {
    SENSITIVITY.store(percent.clamp(50, 400), Ordering::Relaxed);
    REM_X.store(0, Ordering::Relaxed);
    REM_Y.store(0, Ordering::Relaxed);
}

/// Текущая чувствительность в процентах.
///
/// WP9.1: отдельный символ в kallsyms и NOP-вход (`patchable_function_entry`
/// из Makefile) — функция патчится на лету, как любая другая в ядре.
#[inline(never)]
pub extern "C" fn sensitivity() -> u32 {
    SENSITIVITY.load(Ordering::Relaxed)
}

static WHEEL_GAIN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
/// A6: множитель колеса (1..8), применяется в input::publish_userland_scroll.
pub fn set_wheel_gain(g: u32) { WHEEL_GAIN.store(g.clamp(1, 8), Ordering::Relaxed); }
pub fn wheel_gain() -> u32 { WHEEL_GAIN.load(Ordering::Relaxed) }
