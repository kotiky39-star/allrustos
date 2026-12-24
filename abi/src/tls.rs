//! WP11.1.3: чистая арифметика статического TLS (variant II, x86_64).
//!
//! Раскладка блока потока: блоки модулей лежат по отрицательным смещениям
//! от указателя потока TP (база FS), сам TCB — по адресу TP (`fs:[0]` —
//! указатель на себя, `fs:[8]` — указатель на DTV, см. `kernel/src/ld.rs`).
//! Модули назначаются в порядке загрузки; главный образ назначается первым,
//! поэтому его блок примыкает к TP снизу и local-exec-доступ главного
//! образа (`TP - align_up(memsz, align) + st_value`, смещение зашито в код
//! линковщиком) совпадает с раскладкой. Зависимости и `.so` из `load_so`
//! получают следующие, более отрицательные смещения: их доступ идёт через
//! релокации initial-exec (`TPOFF`) или global-dynamic (`__tls_get_addr`),
//! где смещение вычисляет загрузчик, а не код.
//!
//! Здесь только проверка сегмента `PT_TLS` и назначение смещений — без
//! аллокаций и адресов процесса; ядро хранит шаблоны и отображает блоки.

/// Предел `p_memsz` одного модуля: шаблон копируется в блок каждого потока,
/// поэтому гигантский сегмент — отказ загрузки, а не сюрприз при `clone`.
pub const MAX_MODULE_MEMSZ: u64 = 1 << 20;
/// Предел суммарного статического TLS процесса (все модули).
pub const MAX_TOTAL_MEMSZ: u64 = 4 << 20;
/// Предел `p_align`: выравнивание больше страницы блок потока не даст —
/// TP выравнивается внутри страничной области, честный отказ при загрузке.
pub const MAX_ALIGN: u64 = 4096;
/// Минимальное выравнивание TP (TCB из указателей).
pub const MIN_TP_ALIGN: u64 = 16;

/// Проверенный сегмент `PT_TLS` одного образа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Байт шаблона в файле (`.tdata`); остаток `memsz - filesz` — нули (`.tbss`).
    pub filesz: u64,
    /// Полный размер блока модуля в блоке потока.
    pub memsz: u64,
    /// `p_align` как в файле (0 или 1 — без требования).
    pub align: u64,
    /// `p_vaddr`: задаёт требуемую конгруэнтность адреса блока по модулю
    /// выравнивания (`block % align == vaddr % align`).
    pub vaddr: u64,
}

impl Segment {
    /// Проверяет поля `PT_TLS` сами по себе (границы файла и попадание в
    /// `PT_LOAD` проверяет загрузчик ядра по конкретному образу).
    /// `None` — битый сегмент: загрузчик обязан дать `ENOEXEC`, не панику.
    pub fn validate(filesz: u64, memsz: u64, align: u64, vaddr: u64) -> Option<Self> {
        if filesz > memsz || memsz > MAX_MODULE_MEMSZ {
            return None;
        }
        if align > MAX_ALIGN || (align > 1 && !align.is_power_of_two()) {
            return None;
        }
        vaddr.checked_add(memsz)?;
        Some(Segment { filesz, memsz, align, vaddr })
    }

    /// Эффективное выравнивание блока (не меньше 1).
    pub fn effective_align(&self) -> u64 {
        self.align.max(1)
    }
}

/// Назначенное место модуля в блоке потока.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Module {
    /// Номер модуля для DTV/`DTPMOD` (с 1; 0 — слабый неопределённый символ).
    pub id: u64,
    /// Смещение начала блока модуля от TP (отрицательное или 0 при memsz 0).
    pub offset: i64,
}

/// Раскладка статического TLS процесса: назначенные модули только
/// добавляются (выгрузки нет — WP11.1.4), смещения уже выданных модулей
/// никогда не меняются, поэтому блоки живых потоков при `load_so`
/// расширяются копированием старых значений по тем же смещениям.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    /// Сколько байт ниже TP занято блоками модулей (с padding выравнивания).
    total: u64,
    /// Максимальное выравнивание модулей (TP выравнивается не слабее).
    max_align: u64,
    /// Следующий номер модуля.
    next_id: u64,
}

impl Default for Layout {
    fn default() -> Self {
        Layout { total: 0, max_align: MIN_TP_ALIGN, next_id: 1 }
    }
}

impl Layout {
    /// Назначает сегменту номер и смещение. `None` — суммарный предел
    /// превышен или смещение не помещается в `i64` (отказ загрузки).
    pub fn assign(&mut self, seg: &Segment) -> Option<Module> {
        let align = seg.effective_align();
        // Курсор: блок [TP - cursor, TP - cursor + memsz) не пересекается с
        // уже назначенными [TP - total, TP) и конгруэнтен vaddr по align:
        // TP выровнен не слабее align, значит cursor % align == (-vaddr) % align.
        let need = self.total.checked_add(seg.memsz)?;
        if need > MAX_TOTAL_MEMSZ {
            return None;
        }
        let want = (align - seg.vaddr % align) % align;
        let rem = need % align;
        let pad = (want + align - rem) % align;
        let cursor = need.checked_add(pad)?;
        if cursor > MAX_TOTAL_MEMSZ {
            return None;
        }
        let offset = i64::try_from(cursor).ok()?.checked_neg()?;
        let module = Module { id: self.next_id, offset };
        self.total = cursor;
        self.max_align = self.max_align.max(align);
        self.next_id = self.next_id.checked_add(1)?;
        Some(module)
    }

    /// Байт блоков ниже TP.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Выравнивание TP: максимум модулей, не слабее [`MIN_TP_ALIGN`].
    pub fn tp_align(&self) -> u64 {
        self.max_align
    }

    /// Число назначенных модулей (размер DTV без нулевой записи).
    pub fn module_count(&self) -> u64 {
        self.next_id - 1
    }

    /// Есть ли хоть один модуль с данными.
    pub fn is_empty(&self) -> bool {
        self.next_id == 1
    }
}

/// Значение `R_X86_64_TPOFF64/32` и `GOTTPOFF`: смещение символа от TP.
/// `module_offset` — начало блока модуля, `st_value` — смещение символа
/// внутри сегмента, `addend` — из записи релокации.
pub fn tpoff(module_offset: i64, st_value: u64, addend: i64) -> Option<i64> {
    module_offset
        .checked_add(i64::try_from(st_value).ok()?)?
        .checked_add(addend)
}

/// Значение `R_X86_64_DTPOFF64/32`: смещение символа внутри блока модуля
/// (номер модуля отдельно даёт `DTPMOD64`).
pub fn dtpoff(st_value: u64, addend: i64) -> Option<i64> {
    i64::try_from(st_value).ok()?.checked_add(addend)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(filesz: u64, memsz: u64, align: u64, vaddr: u64) -> Segment {
        Segment::validate(filesz, memsz, align, vaddr).expect("valid segment")
    }

    #[test]
    fn validate_rejects_broken_segments() {
        // filesz > memsz, выравнивание не степень двойки, слишком большое
        // выравнивание и гигантский memsz — битый PT_TLS, не паника.
        assert_eq!(Segment::validate(16, 8, 8, 0x2000), None);
        assert_eq!(Segment::validate(8, 16, 3, 0x2000), None);
        assert_eq!(Segment::validate(8, 16, 8192, 0x2000), None);
        assert_eq!(Segment::validate(0, MAX_MODULE_MEMSZ + 1, 8, 0x2000), None);
        assert_eq!(Segment::validate(0, 16, 8, u64::MAX - 8), None);
        // align 0/1 допустимы, пустой сегмент допустим.
        assert!(Segment::validate(0, 0, 0, 0).is_some());
        assert!(Segment::validate(8, 16, 1, 0x2001).is_some());
        assert!(Segment::validate(8, 16, MAX_ALIGN, 0x2000).is_some());
    }

    #[test]
    fn main_module_block_touches_tp() {
        // Local-exec главного образа: блок сразу под TP, символ .tdata по
        // st_value=0 — TP - align_up(memsz, align), .tbss следом.
        let mut layout = Layout::default();
        let main = layout.assign(&seg(8, 16, 8, 0x2388)).unwrap();
        assert_eq!(main, Module { id: 1, offset: -16 });
        assert_eq!(tpoff(main.offset, 0, 0), Some(-16));
        assert_eq!(tpoff(main.offset, 8, 0), Some(-8));
        assert_eq!(layout.total(), 16);
        assert_eq!(layout.module_count(), 1);
    }

    #[test]
    fn later_modules_go_below_earlier_ones() {
        let mut layout = Layout::default();
        let a = layout.assign(&seg(8, 16, 8, 0x2000)).unwrap();
        let b = layout.assign(&seg(8, 8, 8, 0x2000)).unwrap();
        let c = layout.assign(&seg(4, 4, 4, 0x2000)).unwrap();
        assert_eq!((a.id, a.offset), (1, -16));
        assert_eq!((b.id, b.offset), (2, -24));
        assert_eq!((c.id, c.offset), (3, -28));
        assert_eq!(layout.total(), 28);
        // Блоки не пересекаются и лежат ниже TP.
        assert!(c.offset + 4 <= b.offset && b.offset + 8 <= a.offset && a.offset + 16 == 0);
    }

    #[test]
    fn alignment_and_vaddr_congruence() {
        let mut layout = Layout::default();
        // Модуль с align=64 после маленького: начало блока выровнено на 64
        // (TP выровнен на max_align), padding — между блоками, не внутри.
        let a = layout.assign(&seg(8, 8, 8, 0x2000)).unwrap();
        let b = layout.assign(&seg(8, 8, 64, 0x2040)).unwrap();
        assert_eq!(a.offset, -8);
        assert_eq!(b.offset % 64, 0);
        assert!(b.offset + 8 <= a.offset);
        assert_eq!(layout.tp_align(), 64);
        // vaddr % align != 0: адрес блока конгруэнтен vaddr по модулю align.
        let mut layout = Layout::default();
        let m = layout.assign(&seg(8, 16, 16, 0x2008)).unwrap();
        // TP % 16 == 0, значит offset % 16 == 8 (как vaddr % 16).
        assert_eq!(m.offset.rem_euclid(16), 8);
        assert!(m.offset + 16 <= 0);
    }

    #[test]
    fn total_limit_and_offsets_checked() {
        let mut layout = Layout::default();
        for _ in 0..4 {
            assert!(layout.assign(&seg(0, MAX_MODULE_MEMSZ, 8, 0x2000)).is_some());
        }
        assert_eq!(layout.total(), MAX_TOTAL_MEMSZ);
        // Пятый мегабайт — честный отказ, раскладка не изменилась.
        assert_eq!(layout.assign(&seg(0, 8, 8, 0x2000)), None);
        assert_eq!(layout.module_count(), 4);
        assert_eq!(tpoff(-16, 8, 8), Some(0));
        assert_eq!(tpoff(i64::MIN, 0, -1), None);
        assert_eq!(dtpoff(8, -8), Some(0));
        assert_eq!(dtpoff(u64::MAX, 0), None);
    }
}
