//! WP2.3: динамический загрузчик разделяемых объектов (ET_DYN, `.so`) — аналог ld.so.
//! WP3.1: тот же компоновщик загружает модули ядра (`lkm.rs`) — цель компоновки
//! абстрагирована трейтом [`LinkTarget`] (адресное пространство процесса или ядро),
//! внешние символы разрешает переданный резолвер (у модулей — таблица экспортов ядра).
//!
//! Для процессов работает по запросу (`SYS_LOAD_SO` / `SYS_DLSYM`):
//! * PT_LOAD-сегменты отображаются по случайной базе окна `.so`
//!   (`abi::aslr::SO_WINDOW`, WP10.2; коллизия — повтор, затем поиск по окну)
//!   с правами сегментов (W^X: код R+X, данные R+W+NX);
//! * из PT_DYNAMIC берутся `.dynsym`, `.dynstr`, хэш-таблица (DT_GNU_HASH
//!   и/или SysV DT_HASH) и таблицы релокаций;
//! * релокации `.rela.dyn` (DT_RELA) применяются сразу: R_X86_64_RELATIVE,
//!   R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT (и R_X86_64_COPY у
//!   главного PIE-образа, WP11.2.2), TLS-релокации WP11.1.3 и IRELATIVE
//!   (15.5 строка 7, очередь резолверов IFUNC для ring 3);
//! * 15.5 строка 7: режимы связывания PLT честные. Немедленное
//!   (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`, `-z now`): `.rela.plt`
//!   разрешается при загрузке, отсутствующий сильный символ — отказ
//!   загрузки. Ленивое (без этих признаков, `-z lazy`): JUMP_SLOT не
//!   трогается (GOT-слот указывает на push в PLT, GOT[1] — база библиотеки,
//!   GOT[2] — страница-резолвер ядра в ring 3), первый вызов через PLT
//!   идёт в резолвер, тот через `SYS_SO_RESOLVE_PLT` получает адрес и слот
//!   и заполняет слот сам (COW/RELRO — правами страниц); отсутствующий
//!   сильный символ при первом вызове завершает процесс (ud2), как abort
//!   glibc, а загрузка при этом успешна. Неподдерживаемые биты
//!   DT_FLAGS/DT_FLAGS_1 и теги .dynamic (RPATH/RUNPATH, версии символов,
//!   RELR, TEXTREL, preinit, фильтры) — ENOEXEC, а не молчаливый пропуск;
//!   слабый определённый символ уступает сильному определению зависимости,
//!   слабый неопределённый — 0, hidden/internal не экспортируются;
//! * затем PT_GNU_RELRO становится только для чтения (GOT, `.data.rel.ro`);
//! * `dlsym` ищет экспорт по хэш-таблице: DT_GNU_HASH — основной путь
//!   (bloom + bucket/chain, WP11.1.2), SysV DT_HASH — запасной; библиотека
//!   только с GNU hash (без DT_HASH) загружается, число символов выводится
//!   из цепочки максимальной корзины.
//!
//! Безопасность: запись идёт через HHDM, т.е. в обход прав страниц, поэтому
//! КАЖДЫЙ адрес из файла (таблицы, слоты релокаций) проверяется на попадание
//! в образ этой библиотеки — иначе подделанный `.so` мог бы переписать код
//! основной программы. Любая ошибка снимает уже отображённые страницы.
//!
//! WP9.5: DT_NEEDED разбирается ([`needed_libraries`] до компоновки и
//! [`LoadedSo::needed`] после неё). Зависимости между модулями ядра
//! разрешает `lkm.rs` (закрепление базового модуля + резолвер по его
//! экспортам).
//!
//! WP11.1.1: пользовательские `.so` компонуются пакетом ([`load_batch`]):
//! зависимости из `/lib` загружаются рекурсивно раньше зависимых (порядок
//! и цикл проверяет `sys_load_so` до замка планировщика), неопределённые
//! символы разрешаются по экспортам уже загруженных библиотек в порядке
//! загрузки. Конструкторы DT_INIT/DT_INIT_ARRAY собираются в
//! [`LoadedSo::inits`] в порядке «зависимости раньше зависимых, внутри
//! библиотеки DT_INIT раньше INIT_ARRAY» (как glibc); ядро код ring 3 само
//! не вызывает — адреса по одному забирает обёртка `load_so` через
//! `SYS_SO_NEXT_INIT` и вызывает в процессе. Ошибка любого элемента пакета
//! откатывает весь пакет: частично загруженных зависимостей не остаётся.
//!
//! WP11.2.1: тот же компоновщик грузит PIE-программу в exec-пути
//! ([`load_pie`]); WP10.2: база случайна в окне `abi::aslr::PIE_WINDOW`.
//!
//! WP11.2.2: зависимости главного PIE-образа при exec: `DT_NEEDED`
//! разрешает вызывающий (`process.rs` читает `/lib` рекурсивно, цикл —
//! ELOOP, отсутствующая — ENOEXEC) и передаёт пакет в [`load_pie`];
//! зависимости компонуются [`load_batch`] раньше главного образа, импорты
//! главного образа (R_X86_64_64/GLOB_DAT/JUMP_SLOT и COPY для не-PIC
//! доступа к данным) разрешаются по их экспортам. Конструкторы
//! зависимостей и главного образа (главный — последним в очереди
//! [`next_init`]) до entry вызывает стартовый трамплин (страница сразу
//! ниже базы главного образа): ядро отображает страницу R+X с кодом, который
//! дренирует очередь через `SYS_SO_NEXT_INIT` и прыгает на настоящий
//! entry, сохранив argc/argv. `PT_INTERP` допустим только
//! [`PIE_INTERP`]: отдельного ld.so нет, компонует само ядро, поэтому
//! интерпретатор — декларация, а не запускаемый файл; чужой путь —
//! ENOEXEC, а не молчаливый запуск без него.
//!
//! WP11.1.3: `PT_TLS` — статический TLS variant II (арифметика раскладки —
//! `abi::tls`). Главный образ (PIE и ET_EXEC) назначается первым, его блок
//! примыкает к TP снизу (local-exec главного образа работает), зависимости
//! и `.so` из `load_so` получают следующие смещения. Блок потока ядро
//! отображает в окне `abi::aslr::TLS_WINDOW`: `[блоки модулей][TCB][DTV]`,
//! TP = база FS, `fs:[0]` — указатель на себя, `fs:[8]` — DTV
//! (`dtv[0]` — число модулей, `dtv[id]` — адрес блока модуля). Шаблон
//! `.tdata` копируется, `.tbss` — нули свежих фреймов. Релокации:
//! `TPOFF64/32` и `GOTTPOFF` (initial-exec), `DTPMOD64` + `DTPOFF64/32`
//! (global-dynamic/local-dynamic: пару читает `__tls_get_addr` — страница
//! R+X, которую ядро отображает в том же окне и разрешает как неопределённый
//! символ, если в процессе есть хоть один TLS-модуль; сохраняет все
//! регистры, кроме rax/rcx). Все модули выделяются статически при
//! exec/`load_so` (как initial-exec с запасом): `load_so` в многопоточном
//! процессе и так запрещён эксклюзивностью адресного пространства, поэтому
//! живых потоков без блока нового модуля не бывает; `clone` получает свежий
//! блок из шаблонов, `fork` — COW-копию по тому же адресу, завершение
//! потока блок освобождает. Модули ядра (`lkm.rs`) `PT_TLS` по-прежнему
//! отклоняют: у ядра свой per-CPU механизм, не ELF TLS.
//!
//! WP11.1.4: `DT_FINI`/`DT_FINI_ARRAY` и выгрузка (`SYS_UNLOAD_SO`,
//! dlclose-эквивалент). Учёт ссылок — `abi::unload`: явные ссылки
//! `load_so` плюс держание зависимостей зависимыми (`DT_NEEDED`);
//! главный PIE-образ закреплён, зависимости exec держит он сам.
//! Выгрузка двухфазная, как загрузка конструкторов: ядро ставит каскад
//! (зависимые раньше зависимостей, внутри библиотеки FINI_ARRAY в
//! обратном порядке массива, DT_FINI последним — как glibc) в очередь
//! [`next_fini`], обёртка `unload_so` вызывает fini в ring 3 из ещё
//! отображённого образа, затем `SYS_SO_FINISH_UNLOAD` снимает страницы,
//! вырезает VMA и освобождает TLS-модули ([`finish_unload`]). Пока
//! каскад идёт, `load_so`/`unload_so` дают `EBUSY` — рекурсия из fini
//! честно отклоняется, а не портит очередь; `dlsym` ещё работает
//! (образ отображён), после завершения старая база — `EINVAL`.
//! Повторная загрузка после выгрузки — заново: конструкторы, счётчики
//! и шаблоны TLS с чистого листа (TLS-модуль получает новый номер и
//! смещение; слот старого — надгробие в DTV, смещения живых модулей не
//! меняются). При выходе через обёртку `exit` userland fini всех
//! библиотек (главный образ раньше зависимостей exec) дренируются до
//! `SYS_EXIT`; сырой `SYS_EXIT`, kill, fault и exec fini не вызывают —
//! ядро код ring 3 при разборе процесса не исполняет (реестр карточки).
//!
//! Известные ограничения: неопределённый сильный символ, не найденный
//! резолвером, даёт ENOEXEC при немедленном связывании и при первом
//! вызове при ленивом; слабый резолвится в 0 (но сначала резолвер:
//! слабый символ зависимости находится, а не превращается в 0);
//! битая хэш-таблица (SysV или GNU) и битый `PT_TLS` — ENOEXEC при
//! загрузке. 15.5 строка 7: интерпозиция — порядок загрузки
//! (зависимости раньше зависимых), собственное сильное определение
//! побеждает экспорт зависимости, слабое — уступает ему; версионных
//! символов, RPATH/RUNPATH и RELR нет — такие образы отклоняются
//! (ENOEXEC), а не компонуются молча неверно; `dlsym` IFUNC-экспорта
//! возвращает адрес резолвера, а не реализации (ядро не вызывает ring 3
//! из dlsym), вызовы через PLT/GOT идут через IRELATIVE-очередь. TLS: слабый неопределённый символ в `TPOFF` —
//! ENOEXEC (адрес NULL смещением от TP не выразить; в `DTPMOD`/`DTPOFF`
//! слабый даёт модуль 0 и `__tls_get_addr` возвращает addend);
//! `TLSGD`/`TLSLD`/`TLSDESC` в динамических релокациях — ENOEXEC;
//! собственный `set_tls` программы и блок ядра не совмещаются: загрузка
//! TLS-библиотеки ставит FS на TCB ядра, а `clone` после ручного
//! `set_tls` наследует ручную базу без блока ядра.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;

use abi::elf::*;
use abi::sys::{SYS_SO_NEXT_INIT, SYS_SO_NEXT_IRELATIVE, errno, mman};
use abi::tls::{Layout as TlsLayout, Segment as TlsSegment};

use crate::memory::paging::{self, AddressSpace, MapError, flags};
use crate::memory::{PAGE_SIZE, align_down, align_up, phys_to_virt};
use crate::sync::SpinLock;
use crate::vma::{Vma, VmaList};

/// WP11.2.2: единственный допустимый PT_INTERP PIE-программы. Файла
/// `/lib/ld-qah.so` в образе нет и не запускается: динамическую
/// компоновку при exec делает ядро, сегмент лишь декларирует её.
pub const PIE_INTERP: &str = "/lib/ld-qah.so";
/// WP10.2: попыток случайной базы `.so` до детерминированного поиска по
/// окну. При обычном числе библиотек коллизия почти невозможна; повторы
/// нужны честности при плотном окне, а не энтропии.
const ASLR_TRIES: u32 = 32;
/// Предел размера образа одной библиотеки.
const MAX_SO_SPAN: u64 = 16 << 20;
/// Предел числа записей `.dynamic`.
const MAX_DYN_ENTRIES: u64 = 256;
/// WP9.5: предел числа DT_NEEDED и длины имени зависимости.
const MAX_NEEDED: usize = 16;
const MAX_NEEDED_NAME: usize = 128;
/// WP11.1.1: предел числа конструкторов одной библиотеки (DT_INIT + массив).
const MAX_INITS: u64 = 64;
/// WP11.1.4: предел числа финализаторов одной библиотеки (DT_FINI + массив).
const MAX_FINIS: u64 = 64;
/// WP11.1.1: предел снимка экспортов для резолвера пакета.
const MAX_EXPORTS: usize = 16384;
/// Абсолютный символ (значение не переносится на базу).
const SHN_ABS: u16 = 0xFFF1;
const RELA_SIZE: u64 = size_of::<Elf64Rela>() as u64;
const SYM_SIZE: u64 = size_of::<Elf64Sym>() as u64;
const DYN_SIZE: u64 = size_of::<Elf64Dyn>() as u64;

/// Разделяемый объект, загруженный в адресное пространство процесса.
#[derive(Clone)]
pub struct LoadedSo {
    /// Абсолютный путь (повторная загрузка того же пути возвращает ту же базу).
    pub path: String,
    /// База: адрес, к которому прибавляются виртуальные адреса файла (дескриптор для dlsym).
    pub base: u64,
    /// Образ [start, end) в адресном пространстве процесса.
    pub start: u64,
    pub end: u64,
    /// Отображено страниц / применено релокаций / страниц RELRO (для журнала).
    pub pages: u64,
    pub relocs: u64,
    pub relro_pages: u64,
    /// WP9.5: имена DT_NEEDED в порядке файла, без повторов.
    pub needed: Vec<String>,
    /// WP11.1.1: адреса конструкторов, ещё не вызванных в ring 3
    /// (DT_INIT первым, затем DT_INIT_ARRAY по порядку). У модулей ядра
    /// очередь не дренируется: их init — `cos_module_init` (lkm.rs).
    pub inits: Vec<u64>,
    /// WP11.1.4: адреса финализаторов в порядке вызова (FINI_ARRAY в
    /// обратном порядке массива, затем DT_FINI).
    pub finis: Vec<u64>,
    /// WP11.1.4: явные ссылки `load_so` (dlclose уменьшает только их;
    /// зависимости дополнительно держит `DT_NEEDED` зависимых).
    pub explicit_refs: u32,
    /// WP11.1.4: главный PIE-образ: `unload_so` запрещён (`EINVAL`),
    /// зависимости exec держит его `DT_NEEDED`.
    pub pinned: bool,
    /// WP11.1.4: библиотека в идущем каскаде выгрузки: fini дренируются
    /// из [`fini_queue`], страницы ещё отображены до [`finish_unload`].
    pub unloading: bool,
    /// WP11.1.4: ещё не вызванные fini каскада (порядок — как `finis`).
    pub fini_queue: Vec<u64>,
    /// WP11.1.3: назначенный TLS-модуль образа (`None` — без `PT_TLS`
    /// с данными). Шаблон хранит состояние процесса ([`TlsState`]).
    pub tls: Option<TlsModuleInfo>,
    /// 15.5 строка 7: немедленное связывание PLT образа (DT_BIND_NOW /
    /// DF_BIND_NOW / DF_1_NOW; у модулей ядра всегда немедленное).
    pub bind_now: bool,
    /// 15.5 строка 7: таблица .rela.plt внутри образа (абсолютный адрес и
    /// число записей) — резолвер ленивого связывания читает запись по
    /// индексу из PLT. 0 — таблицы нет.
    jmprel: u64,
    jmprel_count: u64,
    /// 15.5 строка 7: ожидающие IFUNC-слоты (slot, resolver): резолвер
    /// вызывает ring 3 через `SYS_SO_NEXT_IRELATIVE` до конструкторов
    /// (обёртка load_so / трамплин PIE), ядро код ring 3 не исполняет.
    pub irelatives: Vec<(u64, u64)>,
    /// 15.5 строка 7: слоты, выданные ring 3 через
    /// `SYS_SO_NEXT_IRELATIVE` и ждущие записи результата резолвера
    /// через `SYS_SO_STORE_IRELATIVE` (ядро пишет: слот может лежать в
    /// уже read-only RELRO при `-z now`).
    irelative_stores: Vec<u64>,
    /// Абсолютные адреса таблиц (внутри образа).
    symtab: u64,
    strtab: u64,
    strsz: u64,
    /// SysV DT_HASH (0/nbucket=0, если таблицы нет — gnu-only библиотека).
    hash: u64,
    nbucket: u32,
    /// Число символов в `.dynsym`: nchain из DT_HASH либо выведено из
    /// DT_GNU_HASH (WP11.1.2); если есть обе таблицы, значения обязаны совпасть.
    nchain: u32,
    /// WP11.1.2: разобранная и проверенная таблица DT_GNU_HASH, если есть.
    gnu: Option<GnuHash>,
}

/// WP11.1.2: таблица `.gnu.hash` внутри образа (абсолютные адреса).
/// Заголовок: nbuckets, symoffset (первый символ в таблице), bloom_size
/// (число u64-слов фильтра на ELFCLASS64), bloom_shift; затем bloom,
/// корзины (индексы символов или 0) и цепочки: запись символа
/// `symoffset + i` — `gnu_hash(name) & !1`, младший бит — конец цепочки.
#[derive(Clone, Copy)]
struct GnuHash {
    nbuckets: u32,
    symoffset: u32,
    bloom_size: u32,
    bloom_shift: u32,
    /// Адрес bloom-фильтра (bloom_size слов u64).
    bloom: u64,
    /// Адрес корзин (nbuckets слов u32).
    buckets: u64,
    /// Адрес цепочек (nchain - symoffset слов u32).
    chain: u64,
}

/// Границы образа: проверка, что диапазон из файла лежит внутри библиотеки.
#[derive(Clone, Copy)]
struct Image {
    /// База (start - lo; может «перевернуться» при lo > start — считаем с wrapping).
    base: u64,
    /// Начало образа в процессе и наименьший (выровненный) vaddr файла.
    start: u64,
    lo: u64,
    span: u64,
}

impl Image {
    /// Абсолютный адрес `vaddr` файла, если [vaddr, vaddr + len) внутри образа.
    fn addr(&self, vaddr: u64, len: u64) -> Result<u64, i64> {
        let off = vaddr.checked_sub(self.lo).ok_or(errno::ENOEXEC)?;
        if off > self.span || len > self.span - off {
            return Err(errno::ENOEXEC);
        }
        Ok(self.start + off)
    }

    fn end(&self) -> u64 {
        self.start + self.span
    }
}


/// WP11.1.3: назначенный TLS-модуль образа: номер для DTV/`DTPMOD`,
/// смещение блока от TP (отрицательное) и размер блока.
#[derive(Clone, Copy, Debug)]
pub struct TlsModuleInfo {
    pub id: u64,
    pub offset: i64,
    pub memsz: u64,
}

/// WP11.1.3: шаблон модуля в состоянии процесса: байты `.tdata`
/// (`template.len() == p_filesz`), остаток блока — нули `.tbss`.
#[derive(Clone)]
struct TlsTemplate {
    info: TlsModuleInfo,
    template: Vec<u8>,
    /// WP11.1.4: модуль выгруженной библиотеки — надгробие: шаблон
    /// очищен, в блок потока не копируется, запись DTV — 0. Номер и
    /// смещение не переиспользуются (релокации живых библиотек зашили
    /// свои), повторная загрузка получает новый модуль в конце раскладки.
    live: bool,
}

/// WP11.1.3: блок TLS одного потока в окне `abi::aslr::TLS_WINDOW`:
/// `[start, end)` — отображённые страницы, `tp` — база FS внутри них
/// (блоки модулей ниже TP, TCB и DTV выше).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsBlock {
    pub start: u64,
    pub end: u64,
    pub tp: u64,
}

/// WP11.1.3: состояние статического TLS процесса: раскладка и шаблоны
/// модулей, распределитель адресов окна TLS и страница `__tls_get_addr`.
/// Живёт в [`SharedTlsState`]: потоки (`clone`) делят одно состояние,
/// `fork` получает глубокую копию (адреса те же — пространство скопировано
/// COW), `exec`/новый процесс — свежее. Доступ сериализует замок; порядок
/// замков — `scheduler -> tls-state -> heap/frames` (как `load_batch` под
/// замком планировщика).
#[derive(Clone)]
pub struct TlsState {
    layout: TlsLayout,
    modules: Vec<TlsTemplate>,
    /// Следующий свободный адрес окна TLS (bump) и освобождённые диапазоны.
    next_va: u64,
    free: Vec<(u64, u64)>,
    /// Адрес страницы `__tls_get_addr` (0 — ещё не отображена).
    helper: u64,
    /// 15.5 строка 7: адрес страницы-резолвера ленивого PLT (0 — ещё не
    /// отображена). Живёт в том же окне, что TLS: fork копирует страницу
    /// COW по тому же адресу, состояние клонируется вместе с адресом.
    plt_helper: u64,
}

/// WP11.1.3: разделяемое состояние TLS процесса (см. [`TlsState`]).
pub type SharedTlsState = Arc<SpinLock<TlsState>>;

/// Свежее пустое состояние TLS нового процесса.
pub fn new_tls_state() -> SharedTlsState {
    Arc::new(SpinLock::new("tls-state", TlsState::new()))
}

/// WP11.1.3: глубокая копия состояния TLS для `fork`: адреса окна и
/// helper те же (пространство потомка — COW-копия по тем же адресам),
/// но распределитель и модули дальше живут независимо. Блоки других
/// потоков родителя в потомке не owned: их страницы скопированы COW и
/// освободятся с пространством, диапазоны в потомке не переиспользуются
/// (ограниченная утечка VA до выхода потомка, реестр карточки).
pub fn fork_tls_state(parent: &SharedTlsState) -> SharedTlsState {
    Arc::new(SpinLock::new("tls-state", parent.lock().clone()))
}

impl TlsState {
    fn new() -> Self {
        TlsState {
            layout: TlsLayout::default(),
            modules: Vec::new(),
            next_va: abi::aslr::TLS_WINDOW.0,
            free: Vec::new(),
            helper: 0,
            plt_helper: 0,
        }
    }

    /// Число назначенных модулей.
    pub fn module_count(&self) -> u64 {
        self.layout.module_count()
    }

    /// Адрес страницы `__tls_get_addr` (0 — не отображена).
    pub fn helper_addr(&self) -> u64 {
        self.helper
    }

    /// Есть ли хоть один TLS-модуль.
    pub fn has_modules(&self) -> bool {
        !self.layout.is_empty()
    }

    /// Выделяет диапазон окна TLS (размер — кратен странице): сначала
    /// освобождённые диапазоны (first-fit с разрезанием), затем bump.
    /// `None` — окно исчерпано (честный ENOMEM у вызывающего).
    fn alloc_range(&mut self, size: u64) -> Option<u64> {
        debug_assert!(size % PAGE_SIZE == 0 && size != 0);
        for i in 0..self.free.len() {
            let (start, end) = self.free[i];
            if end - start >= size {
                if end - start == size {
                    self.free.remove(i);
                } else {
                    self.free[i].0 = start + size;
                }
                return Some(start);
            }
        }
        let start = self.next_va;
        let end = start.checked_add(size)?;
        if end > abi::aslr::TLS_WINDOW.1 {
            return None;
        }
        self.next_va = end;
        Some(start)
    }

    /// Возвращает диапазон в свободные, сливая соседние: завершение
    /// потоков не фрагментирует окно до исчерпания.
    fn free_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.free.push((start, end));
        self.free.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.free.len());
        for range in self.free.drain(..) {
            match merged.last_mut() {
                Some(last) if range.0 <= last.1 => last.1 = last.1.max(range.1),
                _ => merged.push(range),
            }
        }
        self.free = merged;
    }

    /// WP11.1.4: освобождает TLS-модуль выгруженной библиотеки (надгробие,
    /// см. [`TlsTemplate::live`]). Раскладка и номера живых модулей не
    /// меняются; суммарный предел статического TLS надгробия не
    /// возвращают (ограничение карточки: цикл load/unload TLS-библиотек
    /// упирается в предел суммарно, а не по живым модулям).
    fn release_module(&mut self, id: u64) {
        if let Some(module) = self.modules.iter_mut().find(|m| m.info.id == id) {
            module.live = false;
            module.template = Vec::new();
        }
    }

    /// Снимок для отката пакета: раскладка и число модулей. Адреса окна
    /// (helper) не откатываются — страница помощника остаётся процессу.
    fn snapshot(&self) -> (TlsLayout, usize) {
        (self.layout, self.modules.len())
    }

    fn rollback(&mut self, snapshot: (TlsLayout, usize)) {
        self.layout = snapshot.0;
        self.modules.truncate(snapshot.1);
    }
}

/// WP11.1.3: размер TCB выше TP: `fs:[0]` — указатель на себя,
/// `fs:[8]` — DTV, остальное — резерв нулей.
const TCB_SIZE: u64 = 64;

/// Поля PT_DYNAMIC, нужные загрузчику (виртуальные адреса файла).
#[derive(Default)]
struct DynInfo {
    rela: u64,
    relasz: u64,
    relaent: u64,
    jmprel: u64,
    pltrelsz: u64,
    pltrel: u64,
    symtab: u64,
    syment: u64,
    strtab: u64,
    strsz: u64,
    hash: u64,
    /// WP11.1.2: DT_GNU_HASH (виртуальный адрес файла, 0 — таблицы нет).
    gnu_hash: u64,
    has_rel: bool,
    /// WP9.5: смещения имён DT_NEEDED в `.dynstr` (разрешаются после strtab).
    needed_offsets: Vec<u64>,
    /// WP11.1.1: DT_INIT и DT_INIT_ARRAY/ARRAYSZ (виртуальные адреса файла).
    init: u64,
    init_array: u64,
    init_arraysz: u64,
    /// WP11.1.4: DT_FINI и DT_FINI_ARRAY/ARRAYSZ (виртуальные адреса файла).
    fini: u64,
    fini_array: u64,
    fini_arraysz: u64,
    /// 15.5 строка 7: DT_PLTGOT (.got.plt), DT_FLAGS/DT_FLAGS_1 и признак
    /// DT_BIND_NOW — режим связывания и валидация флагов.
    pltgot: u64,
    flags: u64,
    flags_1: u64,
    bind_now_tag: bool,
}

fn map_err(e: MapError) -> i64 {
    match e {
        MapError::OutOfMemory => errno::ENOMEM,
        MapError::AlreadyMapped | MapError::HugePage => errno::ENOEXEC,
    }
}

/// Куда компонуется образ: адресное пространство процесса или ядро (WP3.1).
pub trait LinkTarget {
    /// Флаги новой страницы для сегмента с такими правами.
    fn page_flags(&self, writable: bool, executable: bool) -> u64;
    /// Физический адрес отображённой страницы.
    fn phys(&self, virt: u64) -> Option<u64>;
    /// Эффективные флаги отображённой страницы (15.5 строка 18, W^X
    /// общей страницы двух сегментов).
    fn flags_at(&self, virt: u64) -> Option<u64>;
    /// Выделяет обнулённый фрейм и отображает его по `virt`.
    fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64>;
    /// Меняет флаги отображённой страницы.
    fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool;
    /// Снимает страницу и освобождает её фрейм.
    fn unmap_free(&mut self, virt: u64);
}

impl LinkTarget for AddressSpace {
    fn page_flags(&self, writable: bool, executable: bool) -> u64 {
        let mut f = flags::PRESENT | flags::USER;
        if writable {
            f |= flags::WRITABLE;
        }
        if !executable {
            f |= paging::nx();
        }
        f
    }

    fn phys(&self, virt: u64) -> Option<u64> {
        self.translate(virt).map(|(phys, _)| phys)
    }

    fn flags_at(&self, virt: u64) -> Option<u64> {
        self.translate(virt).map(|(_, f)| f)
    }

    fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64> {
        self.alloc_and_map(virt, flags).map(|_| ()).map_err(map_err)
    }

    fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool {
        AddressSpace::update_flags(self, virt, set, clear)
    }

    fn unmap_free(&mut self, virt: u64) {
        self.unmap(virt);
    }
}

/// WP11.1.3: разрешённый внешний символ: обычный адрес либо TLS-переменная
/// другого модуля (`st_value` — смещение внутри его сегмента, адрес зависит
/// от потока и статически не существует).
#[derive(Clone, Copy, Debug)]
pub enum Resolved {
    Addr(u64),
    Tls { module: u64, offset: i64, value: u64 },
}

/// Резолвер внешних (неопределённых в объекте) символов по имени.
pub type Resolver<'a> = &'a dyn Fn(&[u8]) -> Option<Resolved>;

/// Копирует байты из образа цели через HHDM (страница за страницей).
fn read_from<T: LinkTarget + ?Sized>(target: &T, mut virt: u64, mut buf: &mut [u8]) -> Result<(), i64> {
    while !buf.is_empty() {
        let phys = target.phys(virt).ok_or(errno::EFAULT)?;
        let in_page = (PAGE_SIZE - (virt & (PAGE_SIZE - 1))) as usize;
        let n = in_page.min(buf.len());
        // SAFETY: phys — фрейм, отображённый в цели; HHDM покрывает всю RAM;
        // n не выходит за границу страницы.
        unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(phys) as *const u8, buf.as_mut_ptr(), n) };
        virt += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Копирует байты в образ цели через HHDM (в обход прав страниц — только
/// по адресам, проверенным [`Image::addr`]).
fn write_to<T: LinkTarget + ?Sized>(target: &T, mut virt: u64, mut data: &[u8]) -> Result<(), i64> {
    while !data.is_empty() {
        let phys = target.phys(virt).ok_or(errno::EFAULT)?;
        let in_page = (PAGE_SIZE - (virt & (PAGE_SIZE - 1))) as usize;
        let n = in_page.min(data.len());
        // SAFETY: см. read_from; фрейм принадлежит загружаемому образу.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), phys_to_virt(phys) as *mut u8, n) };
        virt += n as u64;
        data = &data[n..];
    }
    Ok(())
}

/// Читает POD-структуру ELF из образа.
fn read_pod<T: Pod, L: LinkTarget + ?Sized>(target: &L, virt: u64) -> Result<T, i64> {
    let mut raw = [0u8; 64];
    let size = size_of::<T>();
    debug_assert!(size <= raw.len());
    read_from(target, virt, &mut raw[..size])?;
    // SAFETY: T — POD из целых чисел (любой битовый шаблон допустим), буфер
    // содержит size_of::<T>() байт; read_unaligned не требует выравнивания.
    Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const T) })
}

fn read_u32<L: LinkTarget + ?Sized>(target: &L, virt: u64) -> Result<u32, i64> {
    let mut raw = [0u8; 4];
    read_from(target, virt, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

/// WP9.5: добавляет имя зависимости с проверкой длины и без повторов.
fn push_needed(list: &mut Vec<String>, name: &str) -> Result<(), i64> {
    if name.is_empty() || name.len() > MAX_NEEDED_NAME {
        return Err(errno::ENOEXEC);
    }
    if list.iter().any(|n| n == name) {
        return Ok(());
    }
    if list.len() >= MAX_NEEDED {
        return Err(errno::ENOEXEC);
    }
    list.push(String::from(name));
    Ok(())
}

/// WP9.5: имена DT_NEEDED из файла ET_DYN до компоновки — `lkm.rs` по ним
/// проверяет и закрепляет зависимости до линковки зависимого модуля.
/// Все смещения из файла проверяются по границам сегментов и `.dynstr`;
/// битый DT_NEEDED — ENOEXEC, а не молчаливое игнорирование.
pub fn needed_libraries(data: &[u8]) -> Result<Vec<String>, i64> {
    let elf = ElfFile::parse_shared(data).map_err(|_| errno::ENOEXEC)?;
    let dyn_ph = elf.dynamic_segment().ok_or(errno::ENOEXEC)?;
    let count = (dyn_ph.p_filesz / DYN_SIZE).min(MAX_DYN_ENTRIES);
    let dyn_off = usize::try_from(dyn_ph.p_offset).map_err(|_| errno::ENOEXEC)?;
    let dyn_end = dyn_off
        .checked_add((count * DYN_SIZE) as usize)
        .filter(|&end| end <= data.len())
        .ok_or(errno::ENOEXEC)?;
    let mut offsets: Vec<u64> = Vec::new();
    let mut strtab = 0u64;
    let mut strsz = 0u64;
    for i in 0..count as usize {
        let at = dyn_off + i * DYN_SIZE as usize;
        debug_assert!(at + DYN_SIZE as usize <= dyn_end);
        let tag = i64::from_le_bytes(data[at..at + 8].try_into().map_err(|_| errno::ENOEXEC)?);
        let val = u64::from_le_bytes(data[at + 8..at + 16].try_into().map_err(|_| errno::ENOEXEC)?);
        match tag {
            DT_NULL => break,
            DT_NEEDED => {
                if offsets.len() >= MAX_NEEDED {
                    return Err(errno::ENOEXEC);
                }
                offsets.push(val);
            }
            DT_STRTAB => strtab = val,
            DT_STRSZ => strsz = val,
            _ => {}
        }
    }
    if offsets.is_empty() {
        return Ok(Vec::new());
    }
    // DT_STRTAB — виртуальный адрес файла: переводим в смещение по PT_LOAD,
    // таблица строк целиком обязана лежать в файловых байтах сегмента.
    let str_off = elf
        .load_segments()
        .find_map(|ph| {
            let rel = strtab.checked_sub(ph.p_vaddr)?;
            if rel <= ph.p_filesz && strsz <= ph.p_filesz - rel {
                usize::try_from(ph.p_offset.checked_add(rel)?).ok()
            } else {
                None
            }
        })
        .ok_or(errno::ENOEXEC)?;
    let str_end = str_off
        .checked_add(usize::try_from(strsz).map_err(|_| errno::ENOEXEC)?)
        .filter(|&end| end <= data.len())
        .ok_or(errno::ENOEXEC)?;
    let strings = &data[str_off..str_end];
    let mut needed = Vec::new();
    for off in offsets {
        let at = usize::try_from(off).map_err(|_| errno::ENOEXEC)?;
        let tail = strings.get(at..).ok_or(errno::ENOEXEC)?;
        let len = tail.iter().position(|&b| b == 0).ok_or(errno::ENOEXEC)?;
        let name = core::str::from_utf8(&tail[..len]).map_err(|_| errno::ENOEXEC)?;
        push_needed(&mut needed, name)?;
    }
    Ok(needed)
}

/// WP11.1.1: компонует пакет пользовательских `.so` в адресное пространство
/// процесса. `batch` — (путь, байты файла) в порядке «зависимости раньше
/// зависимых, запрошенная библиотека последней»; порядок и отсутствие
/// циклов гарантирует `sys_load_so`, прочитавший файлы до замка (INV-3).
/// Уже загруженные пути пропускаются. Неопределённые символы каждой
/// библиотеки разрешаются по экспортам библиотек, загруженных раньше неё
/// (порядок загрузки; собственное определение всегда побеждает — см.
/// [`symbol_value`]). Возвращает сводки вновь загруженных библиотек в том
/// же порядке; при любой ошибке весь пакет откатывается (страницы сняты,
/// VMA вырезаны, записи удалены), ранее загруженные не трогаются.
/// WP11.1.3: `tls` — состояние процесса; модули пакета назначаются в
/// порядке загрузки, при ошибке назначение откатывается вместе с пакетом.
/// Блок текущего потока здесь не переставляется — это делает вызывающий
/// ([`load_batch_install_tls`] для `load_so`, [`load_pie`] при exec).
pub fn load_batch(
    batch: &[(String, Vec<u8>)],
    libs: &mut Vec<LoadedSo>,
    space: &mut AddressSpace,
    vmas: &mut VmaList,
    tls: &mut TlsState,
) -> Result<Vec<LoadedSo>, i64> {
    let already = libs.len();
    let tls_snapshot = tls.snapshot();
    // WP11.1.3: страница __tls_get_addr нужна до компоновки, если в
    // процессе уже есть TLS-модули или пакет их приносит (global-dynamic
    // может ссылаться на переменную зависимости или главного образа).
    let batch_has_tls = batch.iter().any(|(_, data)| image_has_tls(data));
    let helper = if tls.has_modules() || batch_has_tls {
        match ensure_tls_helper(space, tls) {
            Ok(helper) => helper,
            Err(e) => {
                tls.rollback(tls_snapshot);
                return Err(e);
            }
        }
    } else {
        0
    };
    // 15.5 строка 7: страница-резолвер ленивого PLT нужна до компоновки
    // пакета (GOT[2] ленивых библиотек пишется при линковке). Отображается
    // один раз на процесс и остаётся ему, как страница __tls_get_addr.
    if let Err(e) = ensure_plt_helper(space, tls) {
        tls.rollback(tls_snapshot);
        return Err(e);
    }
    let mut loaded: Vec<LoadedSo> = Vec::new();
    for (path, data) in batch {
        if libs.iter().any(|lib| &lib.path == path) {
            continue;
        }
        // Снимок экспортов до компоновки: резолвер не должен держать ссылку
        // на адресное пространство, которое link_image меняет.
        let exports = match collect_exports(space, libs) {
            Ok(exports) => exports,
            Err(e) => {
                rollback_batch(libs, already, space, vmas);
                tls.rollback(tls_snapshot);
                return Err(e);
            }
        };
        let resolve = |name: &[u8]| resolve_export(&exports, helper, name);
        let lib = match link_image(data, space, |span| place_so(vmas, span), &resolve, path, Some(tls), None) {
            Ok(lib) => lib,
            Err(e) => {
                rollback_batch(libs, already, space, vmas);
                tls.rollback(tls_snapshot);
                return Err(e);
            }
        };
        vmas.insert(Vma {
            start: lib.start,
            end: lib.end,
            // 15.5 строка 18: VMA .so не заявляет W+X; страницы резидентны,
            // точные права — в PTE сегментов, VMA грубая (данные).
            prot: mman::PROT_READ | mman::PROT_WRITE,
            ..Default::default()
        });
        loaded.push(lib.clone());
        libs.push(lib);
    }
    Ok(loaded)
}

/// WP11.1.3: резолвер пакета/главного образа: экспорт уже загруженной
/// библиотеки побеждает, `__tls_get_addr` без экспорта даёт страницу
/// помощника ядра (если она отображена — в процессе есть TLS-модули).
fn resolve_export(exports: &[(Vec<u8>, Resolved)], helper: u64, name: &[u8]) -> Option<Resolved> {
    if let Some((_, resolved)) = exports.iter().find(|(export, _)| export.as_slice() == name) {
        return Some(*resolved);
    }
    if helper != 0 && name == b"__tls_get_addr" {
        return Some(Resolved::Addr(helper));
    }
    None
}

/// WP11.1.3: есть ли в образе `PT_TLS` с данными (предпросмотр пакета для
/// страницы `__tls_get_addr`; битый образ честно отклонит `link_image`).
fn image_has_tls(data: &[u8]) -> bool {
    ElfFile::parse_shared(data)
        .ok()
        .and_then(|elf| elf.tls_segment())
        .is_some_and(|ph| ph.p_memsz != 0)
}

/// WP11.1.3: `load_so`-путь целиком: пакет [`load_batch`] и, если пакет
/// принёс новые TLS-модули, новый блок текущего потока с сохранением
/// значений старых модулей. Ошибка установки блока откатывает и пакет:
/// частично загруженных библиотек и назначенных модулей не остаётся,
/// старый блок и FS вызывающего не тронуты. Возвращает сводки пакета и
/// блок потока (`old_block`, если новых модулей нет).
pub fn load_batch_install_tls(
    batch: &[(String, Vec<u8>)],
    libs: &mut Vec<LoadedSo>,
    space: &mut AddressSpace,
    vmas: &mut VmaList,
    tls: &mut TlsState,
    old_block: Option<TlsBlock>,
) -> Result<(Vec<LoadedSo>, Option<TlsBlock>), i64> {
    let already = libs.len();
    let modules_before = tls.module_count();
    let tls_snapshot = tls.snapshot();
    let loaded = load_batch(batch, libs, space, vmas, tls)?;
    if tls.module_count() == modules_before {
        return Ok((loaded, old_block));
    }
    match install_tls_block(space, tls, old_block, modules_before) {
        Ok(block) => Ok((loaded, block)),
        Err(e) => {
            rollback_batch(libs, already, space, vmas);
            tls.rollback(tls_snapshot);
            Err(e)
        }
    }
}

/// WP10.2: случайная база `.so` в окне `abi::aslr::SO_WINDOW`. Коллизия с
/// уже занятым диапазоном (VMA покрывает все пользовательские отображения
/// окна: `.so`, `mmap` в т.ч. `MAP_FIXED`) — повтор с новым случайным
/// числом; после [`ASLR_TRIES`] попыток — детерминированный поиск свободного
/// места по окну (энтропия деградирует только при плотном окне), нет места —
/// честный ENOMEM. Чужие окна не используются никогда.
fn place_so(vmas: &VmaList, span: u64) -> Result<u64, i64> {
    let window = abi::aslr::SO_WINDOW;
    for _ in 0..ASLR_TRIES {
        let base = crate::aslr::pick_base(window, span).ok_or(errno::ENOMEM)?;
        if !vmas.overlaps(base, base + span) {
            return Ok(base);
        }
    }
    vmas.find_free(span, window.0, window.1).ok_or(errno::ENOMEM)
}

/// Откат пакета WP11.1.1: снимает всё, что [`load_batch`] добавил поверх
/// первых `keep` библиотек. Страницы пакета никем не исполнялись (конструкторы
/// ещё не дренированы), поэтому снятие — как откат в [`link_image`].
fn rollback_batch(libs: &mut Vec<LoadedSo>, keep: usize, space: &mut AddressSpace, vmas: &mut VmaList) {
    while libs.len() > keep {
        let lib = libs.pop().expect("len checked");
        let mut page = lib.start;
        while page < lib.end {
            if space.phys(page).is_some() {
                space.unmap_free(page);
            }
            page += PAGE_SIZE;
        }
        vmas.carve(lib.start, lib.end);
    }
}

/// Снимок экспортов загруженных библиотек для резолвера: определённые
/// нелокальные символы в порядке загрузки, первое определение побеждает.
/// WP11.1.3: TLS-экспорт несёт модуль и смещение, а не адрес.
fn collect_exports(space: &AddressSpace, libs: &[LoadedSo]) -> Result<Vec<(Vec<u8>, Resolved)>, i64> {
    let mut exports: Vec<(Vec<u8>, Resolved)> = Vec::new();
    let mut buf = [0u8; 128];
    for lib in libs {
        for idx in 1..lib.nchain {
            let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE)?;
            // 15.5 строка 7: hidden/internal наружу не экспортируются.
            if !s.is_exported() {
                continue;
            }
            let Some(name) = read_name(space, lib, s.st_name, &mut buf) else {
                continue;
            };
            if exports.iter().any(|(export, _)| export.as_slice() == name) {
                continue;
            }
            if exports.len() >= MAX_EXPORTS {
                return Err(errno::ENOMEM);
            }
            let resolved = if s.typ() == STT_TLS {
                // TLS-символ без назначенного модуля — битая библиотека:
                // адрес из st_value был бы молчаливой порчей.
                let info = lib.tls.ok_or(errno::ENOEXEC)?;
                if s.st_value > info.memsz {
                    return Err(errno::ENOEXEC);
                }
                Resolved::Tls { module: info.id, offset: info.offset, value: s.st_value }
            } else if s.st_shndx == SHN_ABS {
                Resolved::Addr(s.st_value)
            } else {
                Resolved::Addr(lib.base.wrapping_add(s.st_value))
            };
            exports.push((Vec::from(name), resolved));
        }
    }
    Ok(exports)
}

/// WP11.1.1: следующий ожидающий конструктор в порядке загрузки библиотек
/// (зависимости раньше зависимых), 0 — очередь пуста. Адрес удаляется из
/// очереди до вызова в ring 3: повторный `load_so` конструкторы не повторяет.
pub fn next_init(libs: &mut [LoadedSo]) -> u64 {
    for lib in libs {
        if !lib.inits.is_empty() {
            return lib.inits.remove(0);
        }
    }
    0
}

/// 15.5 строка 7: следующий ожидающий IFUNC-слот в порядке загрузки
/// библиотек (зависимости раньше зависимых): (slot, resolver). Пара
/// удаляется из очереди до вызова резолвера в ring 3, как конструкторы;
/// слот запоминается для записи результата через [`store_irelative`].
pub fn next_irelative(libs: &mut [LoadedSo]) -> Option<(u64, u64)> {
    for lib in libs {
        if !lib.irelatives.is_empty() {
            let (slot, resolver) = lib.irelatives.remove(0);
            lib.irelative_stores.push(slot);
            return Some((slot, resolver));
        }
    }
    None
}

/// 15.5 строка 7: запись результата IFUNC-резолвера в выданный слот
/// (`SYS_SO_STORE_IRELATIVE`). Пишет ядро через HHDM: при `-z now`
/// слот в PT_GNU_RELRO, страница уже read-only. Слот обязан быть
/// выданным [`next_irelative`] и ещё не записанным (повтор — EINVAL),
/// значение — внутри того же образа. Разделяемый COW-фрейм сначала
/// копируется (права страницы не меняются: RELRO остаётся read-only),
/// чтобы запись не ушла в чужой процесс после fork.
pub fn store_irelative(
    libs: &mut [LoadedSo],
    space: &AddressSpace,
    slot: u64,
    value: u64,
) -> Result<(), i64> {
    let lib = libs
        .iter_mut()
        .find(|lib| lib.irelative_stores.contains(&slot))
        .ok_or(errno::EINVAL)?;
    if value < lib.start || value >= lib.end {
        return Err(errno::EINVAL);
    }
    lib.irelative_stores.retain(|&s| s != slot);
    let _cow = space.cow.lock();
    if let Some((phys, page_flags)) = space.translate(slot) {
        let phys = phys & !(PAGE_SIZE - 1);
        if page_flags & flags::COW != 0 || crate::memory::frame::ref_count(phys) > 1 {
            let new_phys = crate::memory::frame::alloc().ok_or(errno::ENOMEM)?;
            // SAFETY: оба фрейма отображены в HHDM (phys_to_virt покрывает RAM).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(phys) as *const u8,
                    phys_to_virt(new_phys) as *mut u8,
                    PAGE_SIZE as usize,
                );
            }
            if space.remap(slot, new_phys, page_flags & !flags::COW).is_err() {
                crate::memory::frame::free(new_phys);
                return Err(errno::ENOMEM);
            }
            crate::memory::frame::ref_dec(phys);
        }
    }
    write_to(space, slot, &value.to_le_bytes())
}

/// 15.5 строка 7: разрешение ленивого JUMP_SLOT по запросу
/// страницы-резолвера (`SYS_SO_RESOLVE_PLT`): библиотека по базе (GOT[1]),
/// запись .rela.plt по индексу из PLT. Возвращает (resolved, slot); слот
/// заполняет страница-резолвер в ring 3, ядро GOT не пишет (COW после
/// fork и RELRO честно работают правами страниц). Собственное определение
/// побеждает, слабое определённое уступает экспорту зависимости (как при
/// немедленном связывании), слабый неопределённый — 0, сильный
/// отсутствующий — ENOEXEC (резолвер завершит процесс, как glibc).
/// Чужая база, индекс вне таблицы и не-JUMP_SLOT запись — EINVAL: PLT
/// честной библиотеки такого не попросит.
pub fn resolve_plt(
    libs: &[LoadedSo],
    space: &AddressSpace,
    base: u64,
    index: u64,
    tls_helper: u64,
) -> Result<(u64, u64), i64> {
    let lib = libs.iter().find(|lib| lib.base == base).ok_or(errno::EINVAL)?;
    if index >= lib.jmprel_count {
        return Err(errno::EINVAL);
    }
    let r: Elf64Rela = read_pod(space, lib.jmprel + index * RELA_SIZE)?;
    if r.typ() != R_X86_64_JUMP_SLOT {
        return Err(errno::EINVAL);
    }
    let slot = lib.base.wrapping_add(r.r_offset);
    if slot < lib.start || slot + 8 > lib.end {
        return Err(errno::EINVAL);
    }
    // Экспорты всех библиотек в порядке загрузки — тот же снимок, что у
    // немедленного связывания пакета; собственное слабое определение в
    // нём не первое, если зависимость определила символ раньше.
    let exports = collect_exports(space, libs)?;
    let resolve = |name: &[u8]| resolve_export(&exports, tls_helper, name);
    let value = symbol_value(space, lib, &resolve, r.sym())?;
    Ok((value, slot))
}

/// WP11.1.4: идёт ли каскад выгрузки (пока идёт, `load_so`/`unload_so`
/// дают `EBUSY`: рекурсия из fini отклоняется, очередь не портится).
pub fn unloading(libs: &[LoadedSo]) -> bool {
    libs.iter().any(|lib| lib.unloading)
}

/// WP11.1.4: следующий финализатор каскада: библиотеки в обратном
/// порядке загрузки (зависимые раньше зависимостей — зависимости
/// компоновались раньше), внутри библиотеки — порядок [`LoadedSo::finis`]
/// (FINI_ARRAY обратный, DT_FINI последним). 0 — очередь пуста. Адрес
/// удаляется до вызова в ring 3, как у конструкторов.
pub fn next_fini(libs: &mut [LoadedSo]) -> u64 {
    for lib in libs.iter_mut().rev() {
        if !lib.fini_queue.is_empty() {
            return lib.fini_queue.remove(0);
        }
    }
    0
}

/// WP11.1.4: зависимость по имени файла: `DT_NEEDED` — простое имя,
/// библиотека удовлетворяет его тем же именем файла пути (как
/// `collect_so` при загрузке).
fn satisfies(lib: &LoadedSo, needed_name: &str) -> bool {
    lib.path.rsplit('/').next() == Some(needed_name)
}

/// WP11.1.4: начало выгрузки библиотеки с базой `base` (dlclose):
/// уменьшает явный счётчик и, если каскад по `abi::unload` непуст,
/// помечает его библиотеки `unloading` и ставит их fini в очередь.
/// Возвращает `true`, если каскад начался (обёртка дренирует fini и
/// вызывает [`finish_unload`]), `false` — ссылки остались, библиотека
/// и зависимости живы. Ошибки: `EINVAL` — нет библиотеки с такой базой,
/// главный образ (`pinned`) или явных ссылок нет (повторный dlclose,
/// зависимость без явной загрузки, зависимость exec без `load_so`);
/// `EBUSY` — каскад уже идёт. Эксклюзивность адресного пространства
/// проверяет вызывающий (`sys_unload_so`): при живых потоках clone
/// другой поток мог бы исполнять код выгружаемой библиотеки.
pub fn begin_unload(libs: &mut [LoadedSo], base: u64) -> Result<bool, i64> {
    if unloading(libs) {
        return Err(errno::EBUSY);
    }
    let target = libs.iter().position(|lib| lib.base == base).ok_or(errno::EINVAL)?;
    if libs[target].pinned || libs[target].explicit_refs == 0 {
        return Err(errno::EINVAL);
    }
    libs[target].explicit_refs -= 1;
    let snapshot: Vec<abi::unload::LibRef> = libs
        .iter()
        .map(|lib| abi::unload::LibRef { explicit_refs: lib.explicit_refs, pinned: lib.pinned })
        .collect();
    let mut set = alloc::vec![false; libs.len()];
    let depends_on = |lib: usize, dep: usize| {
        lib != dep && libs[lib].needed.iter().any(|name| satisfies(&libs[dep], name))
    };
    if !abi::unload::unload_set(&snapshot, target, depends_on, &mut set) {
        return Ok(false);
    }
    for (lib, &in_set) in libs.iter_mut().zip(&set) {
        if in_set {
            lib.unloading = true;
            lib.fini_queue = lib.finis.clone();
        }
    }
    Ok(true)
}

/// WP11.1.4: подготовка выхода процесса (`unload_so(0)` из обёртки
/// `exit`): fini всех библиотек в обратном порядке загрузки — главный
/// образ раньше зависимостей exec, позже загруженные раньше ранее
/// загруженных. Возвращает `true`, если есть fini для дренирования;
/// без fini ничего не помечается. `EBUSY`, если каскад уже идёт (exit
/// из fini: обёртка просто продолжает выход). Завершение выгрузки при
/// выходе не требуется: пространство разбирает `exit_current`.
pub fn begin_exit_finis(libs: &mut [LoadedSo]) -> Result<bool, i64> {
    if unloading(libs) {
        return Err(errno::EBUSY);
    }
    if libs.iter().all(|lib| lib.finis.is_empty()) {
        return Ok(false);
    }
    for lib in libs.iter_mut() {
        lib.unloading = true;
        lib.fini_queue = lib.finis.clone();
    }
    Ok(true)
}

/// WP11.1.4: завершение каскада после дренирования fini: снимает
/// страницы библиотек каскада (фреймы возвращаются), вырезает их VMA,
/// освобождает TLS-модули (надгробия) и переставляет блок TLS текущего
/// потока с сохранением значений живых модулей; записи удаляются, базы
/// перестают существовать для `dlsym`/`unload_so`. Возвращает сводки
/// выгруженных библиотек (для журнала) и блок потока. Ошибки: `EINVAL` —
/// каскад не идёт; `EBUSY` — fini ещё не дренированы (пропустить fini
/// завершением нельзя). Эксклюзивность пространства — у вызывающего.
pub fn finish_unload(
    libs: &mut Vec<LoadedSo>,
    space: &mut AddressSpace,
    vmas: &mut VmaList,
    tls: &mut TlsState,
    old_block: Option<TlsBlock>,
) -> Result<(Vec<LoadedSo>, Option<TlsBlock>), i64> {
    if !unloading(libs) {
        return Err(errno::EINVAL);
    }
    if libs.iter().any(|lib| !lib.fini_queue.is_empty()) {
        return Err(errno::EBUSY);
    }
    if libs.iter().any(|lib| lib.unloading && lib.pinned) {
        // Подготовка выхода (begin_exit_finis): завершение выгрузки не
        // предусмотрено — главный образ снимается только с пространством.
        return Err(errno::EINVAL);
    }
    let mut removed: Vec<LoadedSo> = Vec::new();
    let mut tls_touched = false;
    let mut i = 0;
    while i < libs.len() {
        if !libs[i].unloading {
            i += 1;
            continue;
        }
        let lib = libs.remove(i);
        let mut page = lib.start;
        while page < lib.end {
            if space.phys(page).is_some() {
                space.unmap_free(page);
            }
            page += PAGE_SIZE;
        }
        vmas.carve(lib.start, lib.end);
        if let Some(info) = lib.tls {
            tls.release_module(info.id);
            tls_touched = true;
        }
        removed.push(lib);
    }
    // Блок потока переставляется только если каскад освободил TLS-модуль:
    // значения живых модулей копируются по тем же смещениям, DTV-запись
    // надгробия — 0. Ошибка установки блока здесь не откатывает выгрузку
    // (страницы уже сняты): честный errno, старый блок при этом цел
    // (install_tls_block освобождает его только после записи нового).
    let block = if tls_touched {
        install_tls_block(space, tls, old_block, u64::MAX)?
    } else {
        old_block
    };
    Ok((removed, block))
}

/// WP11.2.2: результат загрузки PIE в exec-пути: точка входа (настоящий
/// entry либо трамплин конструкторов), библиотеки процесса (зависимости
/// в порядке загрузки, главный образ последним — его конструкторы в
/// очереди [`next_init`] после зависимостей) и VMA зависимостей.
/// WP11.1.3: состояние TLS процесса и блок главного потока (FS при входе).
pub struct PieImage {
    pub entry: u64,
    pub libs: Vec<LoadedSo>,
    pub vmas: VmaList,
    pub tls_state: SharedTlsState,
    pub tls_block: Option<TlsBlock>,
}

/// WP11.2.1/WP11.2.2: загружает PIE-программу (ET_DYN) в свежее адресное
/// пространство процесса; WP10.2: база случайна в окне
/// `abi::aslr::PIE_WINDOW` (зависимости — в окне `.so`, окна не пересекаются).
/// `dep_batch` — зависимости главного образа из `/lib` в порядке
/// «зависимости раньше зависимых» (собирает `process.rs`: цикл — ELOOP,
/// отсутствующая зависимость — ENOEXEC до вызова сюда); компонуются тем
/// же [`load_batch`], что `load_so`. Главный образ компонуется последним:
/// его импорты (R_X86_64_64/GLOB_DAT/JUMP_SLOT, COPY) разрешаются по
/// экспортам зависимостей, собственные определения побеждают, сильный
/// неопределённый символ без определения — ENOEXEC, слабый — 0 по ABI.
///
/// Конструкторы: зависимости и главный образ лежат в одной очереди
/// [`next_init`] в порядке загрузки. Если очередь непуста, entry
/// подменяется трамплином (страница сразу ниже базы главного образа;
/// при базе в начале окна — резерв 0x07FF_F000), который в ring 3
/// дренирует очередь через `SYS_SO_NEXT_INIT` (ядро код ring 3 само не
/// вызывает) и прыгает на настоящий entry с исходными argc/argv; без
/// конструкторов entry — настоящий, путь PIE-без-зависимостей 11.2.1 не
/// меняется. PT_INTERP допустим только [`PIE_INTERP`] (см. шапку модуля);
/// образ без PT_DYNAMIC/хэш-таблицы, entry вне исполняемого
/// PT_LOAD и битые таблицы/релокации/`PT_TLS` — ENOEXEC. При ошибке пространство
/// выбрасывает вызывающий (оно свежее), частичного образа не запускается.
/// WP11.1.3: TLS-модуль главного образа назначается раньше зависимостей
/// (блок примыкает к TP — local-exec), блок главного потока устанавливается
/// до трамплина конструкторов: конструкторы видят свои thread_local.
pub fn load_pie(
    data: &[u8],
    path: &str,
    dep_batch: &[(String, Vec<u8>)],
    space: &mut AddressSpace,
) -> Result<PieImage, i64> {
    let elf = ElfFile::parse_shared(data).map_err(|_| errno::ENOEXEC)?;
    let entry_vaddr = elf.pie_entry().map_err(|_| errno::ENOEXEC)?;
    match elf.interp_path().map_err(|_| errno::ENOEXEC)? {
        None | Some(PIE_INTERP) => {}
        Some(_) => return Err(errno::ENOEXEC),
    }
    let tls_state = new_tls_state();
    let mut tls = tls_state.lock();
    // WP11.1.3: главный образ — первый TLS-модуль (local-exec: блок сразу
    // под TP), зависимости назначаются следом в load_batch.
    let main_tls = reserve_tls(&elf, data, &mut tls)?;
    let mut libs: Vec<LoadedSo> = Vec::new();
    let mut vmas = VmaList::new();
    // 15.5 строка 7: резолвер ленивого PLT — до зависимостей и главного
    // образа (ленивый PIE пишет его в GOT[2] при линковке).
    ensure_plt_helper(space, &mut tls)?;
    load_batch(dep_batch, &mut libs, space, &mut vmas, &mut tls)?;
    // Снимок экспортов зависимостей: резолвер главного образа (как в пакете).
    let exports = collect_exports(space, &libs)?;
    let helper = tls.helper;
    let resolve = |name: &[u8]| resolve_export(&exports, helper, name);
    // WP10.2: случайная база в PIE-окне. Пространство свежее, зависимости в
    // окне .so, поэтому коллизии быть не должно; ENOMEM всё же повторяем с
    // новой базой (link_image откатывает свои страницы), а не падаем сразу.
    let mut attempt = 0;
    let main = loop {
        attempt += 1;
        match link_image(
            data,
            space,
            |span| crate::aslr::pick_base(abi::aslr::PIE_WINDOW, span).ok_or(errno::ENOMEM),
            &resolve,
            path,
            Some(&mut tls),
            main_tls,
        ) {
            Ok(main) => break main,
            Err(errno::ENOMEM) if attempt < ASLR_TRIES => continue,
            Err(e) => return Err(e),
        }
    };
    // WP11.1.3: блок главного потока до конструкторов и entry.
    let tls_block = install_tls_block(space, &mut tls, None, 0)?;
    drop(tls);
    let mut main = main;
    // WP11.1.4: главный образ закреплён: unload_so по его базе — EINVAL,
    // зависимости exec держит его DT_NEEDED (явный dlclose зависимости
    // после load_so её не выгрузит, пока жив главный образ).
    main.pinned = true;
    let entry = main.base.wrapping_add(entry_vaddr);
    let entry_ok = space
        .translate(entry)
        .is_some_and(|(_, f)| f & flags::NO_EXECUTE == 0);
    if !entry_ok {
        return Err(errno::ENOEXEC);
    }
    let trampoline = main.start - PAGE_SIZE;
    libs.push(main);
    // 15.5 строка 7: трамплин нужен и без конструкторов, если есть
    // IFUNC-слоты: резолверы вызываются до entry, раньше конструкторов.
    let entry = if libs.iter().any(|lib| !lib.inits.is_empty() || !lib.irelatives.is_empty()) {
        install_ctor_trampoline(space, trampoline, entry)?;
        trampoline
    } else {
        entry
    };
    Ok(PieImage { entry, libs, vmas, tls_state, tls_block })
}

/// WP11.2.2/WP10.2: отображает страницу трамплина конструкторов по `at`
/// (сразу ниже случайной базы PIE, R+X) и пишет в
/// неё код: сохранить argc/argv (rdi/rsi), в цикле забирать адреса через
/// `SYS_SO_NEXT_INIT` и вызывать (0/ошибка — очередь пуста), затем
/// восстановить argc/argv и прыгнуть на настоящий entry. На входе RSP
/// ≡ 8 (mod 16) (фиктивный адрес возврата `setup_stack`); два push и
/// `sub rsp, 8` дают RSP ≡ 0 перед `call`, т.е. конструктор видит
/// RSP ≡ 8, как после обычного вызова. Entry держит r13 (callee-saved:
/// конструкторы и `int 0x80` его сохраняют; сохранять/восстанавливать
/// его нельзя — pop затёр бы entry исходным мусором кадра).
fn install_ctor_trampoline(space: &mut AddressSpace, at: u64, entry: u64) -> Result<(), i64> {
    if space.phys(at).is_some() {
        return Err(errno::ENOMEM);
    }
    space.map_new(at, space.page_flags(false, true))?;
    // push rbx; push r12; sub rsp,24; mov rbx,rdi; mov r12,rsi;
    // movabs r13,entry;
    // irel: mov eax,SYS_SO_NEXT_IRELATIVE; lea rdi,[rsp]; int 0x80;
    //       test rax,rax; jle ctors; mov rax,[rsp+8]; call rax;
    //       mov rsi,rax; mov rdi,[rsp]; mov eax,SYS_SO_STORE_IRELATIVE;
    //       int 0x80; jmp irel; (пишет ядро: слот может быть в RELRO)
    // ctors: mov eax,SYS_SO_NEXT_INIT; int 0x80; test rax,rax; jle done;
    //       call rax; jmp ctors;
    // done: mov rdi,rbx; mov rsi,r12; add rsp,24; pop r12; pop rbx; jmp r13
    // 15.5 строка 7: IFUNC-резолверы дренируются раньше конструкторов:
    // конструктор вправе вызывать ifunc-функцию через уже заполненный слот.
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x53, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x18]);
    code.extend_from_slice(&[0x48, 0x89, 0xFB, 0x49, 0x89, 0xF4]);
    code.extend_from_slice(&[0x49, 0xBD]);
    code.extend_from_slice(&entry.to_le_bytes());
    let irel = code.len();
    code.push(0xB8);
    code.extend_from_slice(&(SYS_SO_NEXT_IRELATIVE as u32).to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8D, 0x3C, 0x24, 0xCD, 0x80, 0x48, 0x85, 0xC0]);
    let jle_irel = code.len();
    code.extend_from_slice(&[0x7E, 0x00]); // jle ctors (смещение ниже)
    code.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x08, 0xFF, 0xD0]);
    code.extend_from_slice(&[0x48, 0x89, 0xC6, 0x48, 0x8B, 0x3C, 0x24]);
    code.push(0xB8);
    code.extend_from_slice(&(abi::sys::SYS_SO_STORE_IRELATIVE as u32).to_le_bytes());
    code.extend_from_slice(&[0xCD, 0x80]);
    let jmp_irel = code.len();
    code.extend_from_slice(&[0xEB, 0x00]); // jmp irel
    code[jmp_irel + 1] = (irel as i64 - (jmp_irel as i64 + 2)) as i8 as u8;
    let ctors = code.len();
    code[jle_irel + 1] = (ctors as i64 - (jle_irel as i64 + 2)) as i8 as u8;
    let ctor_loop = code.len();
    code.push(0xB8);
    code.extend_from_slice(&(SYS_SO_NEXT_INIT as u32).to_le_bytes());
    code.extend_from_slice(&[0xCD, 0x80, 0x48, 0x85, 0xC0]);
    let jle_ctor = code.len();
    code.extend_from_slice(&[0x7E, 0x00]); // jle done
    code.extend_from_slice(&[0xFF, 0xD0]);
    let jmp_ctor = code.len();
    code.extend_from_slice(&[0xEB, 0x00]); // jmp ctor_loop
    code[jmp_ctor + 1] = (ctor_loop as i64 - (jmp_ctor as i64 + 2)) as i8 as u8;
    let done = code.len();
    code[jle_ctor + 1] = (done as i64 - (jle_ctor as i64 + 2)) as i8 as u8;
    code.extend_from_slice(&[
        0x48, 0x89, 0xDF, 0x4C, 0x89, 0xE6, 0x48, 0x83, 0xC4, 0x18, 0x41, 0x5C, 0x5B, 0x41, 0xFF, 0xE5,
    ]);
    write_to(space, at, &code).inspect_err(|_| space.unmap_free(at))
}


/// WP11.1.3: разбирает и валидирует `PT_TLS` образа: не больше одного
/// сегмента, поля по `abi::tls::Segment::validate` (`filesz > memsz`,
/// выравнивание не степень двойки или больше страницы, гигантский
/// `memsz` — битый файл), без `PF_X`, конгруэнтность `p_vaddr`/`p_offset`
/// по выравниванию, шаблон внутри файловых байт `PT_LOAD`, весь блок —
/// внутри его `p_memsz` (`.tbss` в `.bss`). `Ok(None)` — сегмента нет или
/// он пуст; битый — `ENOEXEC`, не паника.
fn parse_tls(elf: &ElfFile) -> Result<Option<(TlsSegment, Vec<u8>)>, i64> {
    let mut found = None;
    for ph in elf.program_headers() {
        if ph.p_type != PT_TLS {
            continue;
        }
        if found.is_some() {
            return Err(errno::ENOEXEC);
        }
        found = Some(ph);
    }
    let Some(ph) = found else {
        return Ok(None);
    };
    let seg = TlsSegment::validate(ph.p_filesz, ph.p_memsz, ph.p_align, ph.p_vaddr)
        .ok_or(errno::ENOEXEC)?;
    if seg.memsz == 0 {
        return Ok(None);
    }
    if ph.p_flags & PF_X != 0 {
        return Err(errno::ENOEXEC);
    }
    let align = seg.effective_align();
    if align > 1 && ph.p_vaddr % align != ph.p_offset % align {
        return Err(errno::ENOEXEC);
    }
    let inside_load = elf.load_segments().any(|load| {
        let Some(rel) = ph.p_vaddr.checked_sub(load.p_vaddr) else {
            return false;
        };
        rel.checked_add(seg.memsz).is_some_and(|end| end <= load.p_memsz)
            && rel.checked_add(seg.filesz).is_some_and(|end| end <= load.p_filesz)
    });
    if !inside_load {
        return Err(errno::ENOEXEC);
    }
    let template = Vec::from(elf.segment_data(&ph).map_err(|_| errno::ENOEXEC)?);
    debug_assert_eq!(template.len() as u64, seg.filesz);
    Ok(Some((seg, template)))
}

/// WP11.1.3: назначает TLS-модуль образа в состоянии процесса (главный
/// образ — до зависимостей, см. [`load_pie`]; ET_EXEC — `process.rs`).
/// Возвращает назначение для последующей сверки в `link`; образ без
/// `PT_TLS` с данными — `Ok(None)`, битый — `ENOEXEC`, суммарный предел
/// статического TLS — `ENOMEM`.
pub fn reserve_tls(elf: &ElfFile, _data: &[u8], tls: &mut TlsState) -> Result<Option<TlsModuleInfo>, i64> {
    let Some((seg, template)) = parse_tls(elf)? else {
        return Ok(None);
    };
    let module = tls.layout.assign(&seg).ok_or(errno::ENOMEM)?;
    let info = TlsModuleInfo { id: module.id, offset: module.offset, memsz: seg.memsz };
    tls.modules.push(TlsTemplate { info, template, live: true });
    Ok(Some(info))
}

/// WP11.1.3: отображает страницу `__tls_get_addr` в окне TLS процесса
/// (один раз; адрес хранит состояние). Код в ring 3: аргумент `rdi` —
/// указатель на пару `{модуль, смещение}` из GOT (DTPMOD/DTPOFF), результат
/// `rax` — адрес переменной в блоке текущего потока; сохраняет все
/// регистры, кроме `rax`/`rcx` (контракт `__tls_get_addr`). Модуль 0
/// (слабый неопределённый символ) возвращает смещение как есть, модуль
/// вне DTV — 0, а не чтение чужой памяти.
fn ensure_tls_helper(space: &AddressSpace, tls: &mut TlsState) -> Result<u64, i64> {
    if tls.helper != 0 {
        return Ok(tls.helper);
    }
    let at = tls.alloc_range(PAGE_SIZE).ok_or(errno::ENOMEM)?;
    // R+X, без записи: страница помощника — код ядра для ring 3.
    let flags = flags::PRESENT | flags::USER;
    if let Err(e) = space.alloc_and_map_shared(at, flags) {
        tls.free_range(at, at + PAGE_SIZE);
        return Err(map_err(e));
    }
    // mov rax,[rdi]; test rax,rax; jz weak; mov rcx,fs:[8];
    // cmp rax,[rcx]; ja zero; mov rax,[rcx+rax*8]; add rax,[rdi+8]; ret;
    // weak: mov rax,[rdi+8]; ret; zero: xor eax,eax; ret
    let code: &[u8] = &[
        0x48, 0x8B, 0x07, // mov rax, [rdi]
        0x48, 0x85, 0xC0, // test rax, rax
        0x74, 0x17, // jz weak (+23)
        0x64, 0x48, 0x8B, 0x0C, 0x25, 0x08, 0x00, 0x00, 0x00, // mov rcx, fs:[8]
        0x48, 0x3B, 0x01, // cmp rax, [rcx]  (dtv[0] — число модулей)
        0x77, 0x0E, // ja zero (+14)
        0x48, 0x8B, 0x04, 0xC1, // mov rax, [rcx + rax*8]
        0x48, 0x03, 0x47, 0x08, // add rax, [rdi + 8]
        0xC3, // ret
        0x48, 0x8B, 0x47, 0x08, // weak: mov rax, [rdi + 8]
        0xC3, // ret
        0x31, 0xC0, // zero: xor eax, eax
        0xC3, // ret
    ];
    if let Err(e) = write_to(space, at, code) {
        space.unmap_shared(at);
        tls.free_range(at, at + PAGE_SIZE);
        return Err(e);
    }
    tls.helper = at;
    Ok(at)
}

/// 15.5 строка 7: отображает страницу-резолвер ленивого PLT в окне TLS
/// процесса (один раз; адрес хранит состояние, fork наследует страницу
/// COW и адрес). Код в ring 3 входит из PLT0: на стеке
/// `[base][index][адрес возврата]`, аргументы вызова — в rdi/rsi/rdx/rcx/
/// r8/r9/r10/rax(al), ядро (soft-float, int 0x80) xmm не трогает. Резолвер
/// сохраняет аргументные регистры, спрашивает ядро
/// (`SYS_SO_RESOLVE_PLT`: [resolved, slot]), сам пишет слот GOT (COW после
/// fork и RELRO — правами страниц), восстанавливает регистры и прыгает на
/// разрешённую функцию с исходным адресом возврата. Отсутствующий сильный
/// символ (ошибка ядра) и слабый нулевой — ud2: процесс завершается
/// диагностируемым фолтом, как abort glibc при ленивом связывании.
fn ensure_plt_helper(space: &AddressSpace, tls: &mut TlsState) -> Result<u64, i64> {
    if tls.plt_helper != 0 {
        return Ok(tls.plt_helper);
    }
    let at = tls.alloc_range(PAGE_SIZE).ok_or(errno::ENOMEM)?;
    // R+X, без записи: страница помощника — код ядра для ring 3.
    let flags = flags::PRESENT | flags::USER;
    if let Err(e) = space.alloc_and_map_shared(at, flags) {
        tls.free_range(at, at + PAGE_SIZE);
        return Err(map_err(e));
    }
    // push rdi/rsi/rdx/rcx/r8/r9/r10/rax; sub rsp,24;
    // mov rdi,[rsp+88] (base); mov rsi,[rsp+96] (index); lea rdx,[rsp];
    // mov eax,SYS_SO_RESOLVE_PLT; int 0x80; test rax,rax; jl fail;
    // mov r11,[rsp]; test r11,r11; jz fail; mov rcx,[rsp+8]; mov [rcx],r11;
    // add rsp,24; pop rax/r10/r9/r8/rcx/rdx/rsi/rdi; add rsp,16; jmp r11;
    // fail: ud2
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x57, 0x56, 0x52, 0x51, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x50]);
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x18]);
    code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x58, 0x48, 0x8B, 0x74, 0x24, 0x60]);
    code.extend_from_slice(&[0x48, 0x8D, 0x14, 0x24]);
    code.push(0xB8);
    code.extend_from_slice(&(abi::sys::SYS_SO_RESOLVE_PLT as u32).to_le_bytes());
    code.extend_from_slice(&[0xCD, 0x80, 0x48, 0x85, 0xC0]);
    let jle_fail = code.len();
    code.extend_from_slice(&[0x7C, 0x00]); // jl fail (успех — rax=0)
    code.extend_from_slice(&[0x4C, 0x8B, 0x1C, 0x24, 0x4D, 0x85, 0xDB]);
    let jz_fail = code.len();
    code.extend_from_slice(&[0x74, 0x00]); // jz fail
    code.extend_from_slice(&[0x48, 0x8B, 0x4C, 0x24, 0x08, 0x4C, 0x89, 0x19]); // mov [rcx],r11
    code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x18]);
    code.extend_from_slice(&[0x58, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x59, 0x5A, 0x5E, 0x5F]);
    code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x10, 0x41, 0xFF, 0xE3]);
    let fail = code.len();
    code[jle_fail + 1] = (fail as i64 - (jle_fail as i64 + 2)) as i8 as u8;
    code[jz_fail + 1] = (fail as i64 - (jz_fail as i64 + 2)) as i8 as u8;
    code.extend_from_slice(&[0x0F, 0x0B]); // ud2
    if let Err(e) = write_to(space, at, &code) {
        space.unmap_shared(at);
        tls.free_range(at, at + PAGE_SIZE);
        return Err(e);
    }
    tls.plt_helper = at;
    Ok(at)
}

/// WP11.1.3: устанавливает блок TLS потока: отображает страницы в окне
/// TLS, копирует шаблоны модулей (`.tbss` — нули), пишет TCB
/// (`fs:[0]` — TP, `fs:[8]` — DTV) и DTV. Модули с `id <= preserve_modules`
/// при живом `old` копируются из старого блока (расширение при `load_so`:
/// значения потока не теряются), остальные получают шаблон. Старый блок
/// освобождается после записи нового; при ошибке новый откатывается,
/// старый цел. Без модулей возвращает `old` как есть.
pub fn install_tls_block(
    space: &AddressSpace,
    tls: &mut TlsState,
    old: Option<TlsBlock>,
    preserve_modules: u64,
) -> Result<Option<TlsBlock>, i64> {
    if tls.modules.is_empty() {
        return Ok(old);
    }
    let total = tls.layout.total();
    let tp_off = align_up(total, tls.layout.tp_align());
    let dtv_size = (tls.module_count() + 1) * 8;
    let size = align_up(tp_off + TCB_SIZE + dtv_size, PAGE_SIZE);
    let start = tls.alloc_range(size).ok_or(errno::ENOMEM)?;
    let end = start + size;
    let page_flags = flags::PRESENT | flags::WRITABLE | flags::USER | paging::nx();
    let mut mapped = start;
    let result = (|| -> Result<TlsBlock, i64> {
        while mapped < end {
            space.alloc_and_map_shared(mapped, page_flags).map_err(map_err)?;
            mapped += PAGE_SIZE;
        }
        let tp = start + tp_off;
        for module in &tls.modules {
            if !module.live {
                continue;
            }
            let at = tp.wrapping_add(module.info.offset as u64);
            if module.info.id <= preserve_modules {
                if let Some(old) = old {
                    // Значения уже живого потока по тому же смещению.
                    let mut buf = alloc::vec![0u8; module.info.memsz as usize];
                    read_from(space, old.tp.wrapping_add(module.info.offset as u64), &mut buf)?;
                    write_to(space, at, &buf)?;
                    continue;
                }
            }
            write_to(space, at, &module.template)?;
        }
        let dtv = tp + TCB_SIZE;
        write_to(space, tp, &tp.to_le_bytes())?;
        write_to(space, tp + 8, &dtv.to_le_bytes())?;
        write_to(space, dtv, &tls.module_count().to_le_bytes())?;
        for module in &tls.modules {
            if !module.live {
                // Надгробие выгруженного модуля: DTV-запись остаётся 0.
                continue;
            }
            let block = tp.wrapping_add(module.info.offset as u64);
            write_to(space, dtv + module.info.id * 8, &block.to_le_bytes())?;
        }
        Ok(TlsBlock { start, end, tp })
    })();
    match result {
        Ok(block) => {
            if let Some(old) = old {
                release_tls_block(space, tls, old);
            }
            Ok(Some(block))
        }
        Err(e) => {
            let mut page = start;
            while page < mapped {
                space.unmap_shared(page);
                page += PAGE_SIZE;
            }
            tls.free_range(start, end);
            Err(e)
        }
    }
}

/// WP11.1.3: освобождает блок TLS завершившегося потока: страницы сняты
/// (фреймы возвращены, TLB сброшен на всех CPU), диапазон окна — в
/// свободные состояния процесса для следующего потока.
pub fn release_tls_block(space: &AddressSpace, tls: &mut TlsState, block: TlsBlock) {
    let mut page = block.start;
    while page < block.end {
        space.unmap_shared(page);
        page += PAGE_SIZE;
    }
    tls.free_range(block.start, block.end);
}

/// Отображает и компонует ET_DYN-образ в цели `target`.
/// `place(span)` выбирает начало образа размером `span` байт; диапазон обязан
/// быть пустым. При любой ошибке всё отображённое снимается.
/// WP11.1.3: `tls` — состояние процесса для назначения модуля образа
/// (`None` — модули ядра: `PT_TLS` с данными отклоняется); `preassigned` —
/// модуль главного образа, назначенный до зависимостей ([`reserve_tls`]),
/// сверяется с сегментом файла. Назначение при ошибке откатывает
/// вызывающий (пакет — снимком состояния, exec — выбросом пространства).
pub fn link_image<T: LinkTarget>(
    data: &[u8],
    target: &mut T,
    place: impl FnOnce(u64) -> Result<u64, i64>,
    resolve: Resolver,
    path: &str,
    tls: Option<&mut TlsState>,
    preassigned: Option<TlsModuleInfo>,
) -> Result<LoadedSo, i64> {
    let elf = ElfFile::parse_shared(data).map_err(|_| errno::ENOEXEC)?;
    let (min_vaddr, max_vaddr) = elf.load_span().ok_or(errno::ENOEXEC)?;
    let lo = align_down(min_vaddr, PAGE_SIZE);
    let hi = max_vaddr.checked_add(PAGE_SIZE - 1).ok_or(errno::ENOEXEC)? & !(PAGE_SIZE - 1);
    let span = hi - lo;
    if span > MAX_SO_SPAN {
        return Err(errno::ENOMEM);
    }
    let start = place(span)?;
    // Для процесса VMA учитывает только mmap-области (образа программы и стека
    // в списке нет), поэтому проверяем сами таблицы — диапазон обязан быть пустым.
    let mut page = start;
    while page < start + span {
        if target.phys(page).is_some() {
            return Err(errno::ENOMEM);
        }
        page += PAGE_SIZE;
    }
    let img = Image { base: start.wrapping_sub(lo), start, lo, span };
    link(&elf, target, img, resolve, path, tls, preassigned).inspect_err(|_| {
        // Откат: весь диапазон был пуст до загрузки — всё отображённое наше.
        let mut page = start;
        while page < start + span {
            if target.phys(page).is_some() {
                target.unmap_free(page);
            }
            page += PAGE_SIZE;
        }
    })
}

/// Отображение сегментов, разбор `.dynamic`, релокации и RELRO.
fn link<T: LinkTarget>(
    elf: &ElfFile,
    space: &mut T,
    img: Image,
    resolve: Resolver,
    path: &str,
    tls: Option<&mut TlsState>,
    preassigned: Option<TlsModuleInfo>,
) -> Result<LoadedSo, i64> {
    let base = img.base;
    // 15.5 строка 7: исполняемый стек (PT_GNU_STACK с PF_X) против W^X —
    // честный отказ, а не молчаливое игнорирование запроса образа.
    if elf
        .program_headers()
        .any(|ph| ph.p_type == PT_GNU_STACK && ph.p_flags & PF_X != 0)
    {
        return Err(errno::ENOEXEC);
    }
    // Страница-резолвер ленивого PLT процесса (0 — модули ядра: у них
    // связывание всегда немедленное, резолвера в ядре нет и не нужно).
    let plt_helper = tls.as_ref().map_or(0, |state| state.plt_helper);
    let user_image = tls.is_some();
    // WP11.1.3: PT_TLS валидируется до отображения сегментов; модуль
    // назначается здесь (или сверяется с preassigned главного образа),
    // чтобы релокации TPOFF/DTPMOD знали смещение. Без состояния TLS
    // (модули ядра) сегмент с данными честно отклоняется.
    let tls_info = match (parse_tls(elf)?, tls, preassigned) {
        (None, _, None) => None,
        (None, _, Some(_)) => return Err(errno::ENOEXEC),
        (Some(_), None, _) => return Err(errno::ENOEXEC),
        (Some((seg, _template)), Some(_), Some(info)) => {
            if info.memsz != seg.memsz {
                return Err(errno::ENOEXEC);
            }
            Some(info)
        }
        (Some((seg, template)), Some(state), None) => {
            let module = state.layout.assign(&seg).ok_or(errno::ENOMEM)?;
            let info = TlsModuleInfo { id: module.id, offset: module.offset, memsz: seg.memsz };
            state.modules.push(TlsTemplate { info, template, live: true });
            Some(info)
        }
    };
    let mut pages = 0u64;
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        let vaddr = img.addr(ph.p_vaddr, ph.p_memsz)?;
        let end = vaddr + ph.p_memsz;
        let writable = ph.p_flags & PF_W != 0;
        let executable = ph.p_flags & PF_X != 0;
        // 15.5 строка 18 (W^X): записываемый+исполняемый сегмент (.so и
        // модуль ядра) не компонуется.
        if writable && executable {
            return Err(errno::ENOEXEC);
        }
        let page_flags = space.page_flags(writable, executable);
        let mut page = align_down(vaddr, PAGE_SIZE);
        while page < align_up(end, PAGE_SIZE) {
            if let Some(existing) = space.flags_at(page) {
                // 15.5 строка 18 (W^X): общая страница не становится W+X.
                if (writable && existing & flags::NO_EXECUTE == 0)
                    || (executable && existing & flags::WRITABLE != 0)
                {
                    return Err(errno::ENOEXEC);
                }
                // Страница общая с предыдущим сегментом этого же объекта: объединяем права.
                let set = if writable { flags::WRITABLE } else { 0 };
                let clear = if executable { flags::NO_EXECUTE } else { 0 };
                space.update_flags(page, set, clear);
            } else {
                space.map_new(page, page_flags)?;
                pages += 1;
            }
            page += PAGE_SIZE;
        }
        let bytes = elf.segment_data(&ph).map_err(|_| errno::ENOEXEC)?;
        write_to(space, vaddr, bytes)?;
    }

    // ─── .dynamic ───
    let dyn_ph = elf.dynamic_segment().ok_or(errno::ENOEXEC)?;
    let count = (dyn_ph.p_memsz / DYN_SIZE).min(MAX_DYN_ENTRIES);
    let dyn_addr = img.addr(dyn_ph.p_vaddr, count * DYN_SIZE)?;
    let mut info = DynInfo::default();
    for i in 0..count {
        let d: Elf64Dyn = read_pod(space, dyn_addr + i * DYN_SIZE)?;
        match d.d_tag {
            DT_NULL => break,
            DT_RELA => info.rela = d.d_val,
            DT_RELASZ => info.relasz = d.d_val,
            DT_RELAENT => info.relaent = d.d_val,
            DT_JMPREL => info.jmprel = d.d_val,
            DT_PLTRELSZ => info.pltrelsz = d.d_val,
            DT_PLTREL => info.pltrel = d.d_val,
            DT_SYMTAB => info.symtab = d.d_val,
            DT_SYMENT => info.syment = d.d_val,
            DT_STRTAB => info.strtab = d.d_val,
            DT_STRSZ => info.strsz = d.d_val,
            DT_HASH => info.hash = d.d_val,
            DT_GNU_HASH => info.gnu_hash = d.d_val,
            DT_REL => info.has_rel = true,
            DT_NEEDED => {
                if info.needed_offsets.len() >= MAX_NEEDED {
                    return Err(errno::ENOEXEC);
                }
                info.needed_offsets.push(d.d_val);
            }
            DT_INIT => info.init = d.d_val,
            DT_INIT_ARRAY => info.init_array = d.d_val,
            DT_INIT_ARRAYSZ => info.init_arraysz = d.d_val,
            DT_FINI => info.fini = d.d_val,
            DT_FINI_ARRAY => info.fini_array = d.d_val,
            DT_FINI_ARRAYSZ => info.fini_arraysz = d.d_val,
            // 15.5 строка 7: режим связывания и флаги.
            DT_PLTGOT => info.pltgot = d.d_val,
            DT_FLAGS => info.flags = d.d_val,
            DT_FLAGS_1 => info.flags_1 = d.d_val,
            DT_BIND_NOW => info.bind_now_tag = true,
            // 15.5 строка 7: неподдерживаемая семантика .dynamic (RPATH/
            // RUNPATH, версии символов, RELR, TEXTREL, preinit, фильтры)
            // — честный ENOEXEC, а не молчаливый пропуск тега. Понимаемые
            // и безвредные теги (SONAME, DEBUG, RELACOUNT) пропускаются.
            tag if !dynamic_tag_supported(tag) => return Err(errno::ENOEXEC),
            _ => {}
        }
    }
    // 15.5 строка 7: биты DT_FLAGS/DT_FLAGS_1 вне поддерживаемых
    // (SYMBOLIC, TEXTREL, NODELETE, NOOPEN, DIRECT...) — ENOEXEC.
    if !dynamic_flags_supported(info.flags, info.flags_1) {
        return Err(errno::ENOEXEC);
    }
    // Режим связывания: модули ядра всегда немедленные; пользовательский
    // образ — по DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW, иначе ленивый PLT.
    let bind_now = !user_image || bind_now(info.flags, info.flags_1, info.bind_now_tag);
    // x86_64 использует только RELA; нужна хотя бы одна хэш-таблица:
    // DT_GNU_HASH (--hash-style=gnu, WP11.1.2) и/или SysV DT_HASH (sysv/both).
    let bad_rela = info.relaent != 0 && info.relaent != RELA_SIZE;
    let bad_plt = info.pltrelsz != 0 && info.pltrel != DT_RELA as u64;
    let bad_sym = info.syment != 0 && info.syment != SYM_SIZE;
    if info.has_rel
        || bad_rela
        || bad_plt
        || bad_sym
        || info.symtab == 0
        || info.strtab == 0
        || (info.hash == 0 && info.gnu_hash == 0)
    {
        return Err(errno::ENOEXEC);
    }
    let (hash, nbucket, sysv_nchain) = if info.hash != 0 {
        let hash = img.addr(info.hash, 8)?;
        let nbucket = read_u32(space, hash)?;
        let nchain = read_u32(space, hash + 4)?;
        if nbucket == 0 || nchain == 0 {
            return Err(errno::ENOEXEC);
        }
        img.addr(info.hash, 8 + (u64::from(nbucket) + u64::from(nchain)) * 4)?;
        (hash, nbucket, Some(nchain))
    } else {
        (0, 0, None)
    };
    // WP11.1.2: GNU-таблица валидируется целиком при загрузке (границы
    // образа, корзины, завершение цепочек, хэши имён — ниже, после lib);
    // битая таблица — ENOEXEC здесь, а не паника/чтение вне образа в dlsym.
    let (gnu, nchain) = if info.gnu_hash != 0 {
        let (gnu, count) = parse_gnu_hash(space, img, info.gnu_hash, sysv_nchain)?;
        (Some(gnu), count)
    } else {
        (None, sysv_nchain.expect("hash or gnu_hash checked above"))
    };
    let mut lib = LoadedSo {
        path: String::from(path),
        base,
        start: img.start,
        end: img.end(),
        pages,
        relocs: 0,
        relro_pages: 0,
        needed: Vec::new(),
        inits: Vec::new(),
        finis: Vec::new(),
        explicit_refs: 0,
        pinned: false,
        unloading: false,
        fini_queue: Vec::new(),
        tls: tls_info,
        bind_now,
        jmprel: 0,
        jmprel_count: 0,
        irelatives: Vec::new(),
        irelative_stores: Vec::new(),
        symtab: img.addr(info.symtab, u64::from(nchain) * SYM_SIZE)?,
        strtab: img.addr(info.strtab, info.strsz)?,
        strsz: info.strsz,
        hash,
        nbucket,
        nchain,
        gnu,
    };
    if let Some(gnu) = lib.gnu {
        check_gnu_hash_names(space, &lib, &gnu)?;
    }

    // ─── WP9.5: имена DT_NEEDED из отображённой `.dynstr` ───
    // Те же проверки, что в needed_libraries: смещение внутри таблицы,
    // NUL внутри неё, длина и UTF-8; битая зависимость — ENOEXEC.
    for off in &info.needed_offsets {
        let avail = lib.strsz.checked_sub(*off).ok_or(errno::ENOEXEC)?;
        let n = avail.min(MAX_NEEDED_NAME as u64 + 1) as usize;
        let mut buf = [0u8; MAX_NEEDED_NAME + 1];
        read_from(space, lib.strtab + off, &mut buf[..n])?;
        let len = buf[..n].iter().position(|&b| b == 0).ok_or(errno::ENOEXEC)?;
        let name = core::str::from_utf8(&buf[..len]).map_err(|_| errno::ENOEXEC)?;
        push_needed(&mut lib.needed, name)?;
    }

    // ─── Релокации: .rela.dyn сразу; .rela.plt — по режиму связывания ───
    // 15.5 строка 7: немедленное (bind_now) разрешает JUMP_SLOT при
    // загрузке; ленивое оставляет слоты на push в PLT и ставит GOT[1]/[2]
    // для страницы-резолвера. IRELATIVE в обеих таблицах — очередь для
    // ring 3 (резолвер IFUNC ядро не вызывает).
    if info.relasz != 0 {
        let (applied, mut queued) =
            relocate(space, img, &lib, resolve, info.rela, info.relasz, false)?;
        lib.relocs += applied;
        lib.irelatives.append(&mut queued);
    }
    if info.pltrelsz != 0 {
        if info.jmprel == 0 || info.pltrelsz % RELA_SIZE != 0 {
            return Err(errno::ENOEXEC);
        }
        lib.jmprel = img.addr(info.jmprel, info.pltrelsz)?;
        lib.jmprel_count = info.pltrelsz / RELA_SIZE;
        if !bind_now {
            // Ленивый PLT обязан иметь .got.plt и страницу-резолвер
            // процесса; без них первый вызов ушёл бы в никуда — ENOEXEC.
            if info.pltgot == 0 || plt_helper == 0 {
                return Err(errno::ENOEXEC);
            }
            let got = img.addr(info.pltgot, 24)?;
            // GOT[0] — адрес .dynamic (линковщик уже записал виртуальный
            // адрес файла; приводим к абсолютному), GOT[1] — база
            // библиотеки (дескриптор для SYS_SO_RESOLVE_PLT), GOT[2] —
            // страница-резолвер ядра в ring 3.
            write_to(space, got, &dyn_addr.to_le_bytes())?;
            write_to(space, got + 8, &base.to_le_bytes())?;
            write_to(space, got + 16, &plt_helper.to_le_bytes())?;
        }
        let (applied, mut queued) =
            relocate(space, img, &lib, resolve, info.jmprel, info.pltrelsz, !bind_now)?;
        lib.relocs += applied;
        lib.irelatives.append(&mut queued);
    }
    // Резолверы IFUNC обязаны лежать в исполняемом PT_LOAD своего образа
    // (как конструкторы): подделанная .so не заставит ring 3 вызвать
    // чужой код. Слоты уже проверены по образу в relocate.
    for &(_, resolver) in &lib.irelatives {
        check_ctor(elf, img, resolver.wrapping_sub(base))?;
    }
    if lib.irelatives.len() > 1024 {
        return Err(errno::ENOEXEC);
    }

    // ─── WP11.1.1: конструкторы DT_INIT, затем DT_INIT_ARRAY по порядку ───
    // Значения массива читаются после релокаций (RELATIVE/R_X86_64_64 уже
    // применены). Каждый адрес обязан лежать в исполняемом PT_LOAD этого же
    // образа: подделанная .so не заставит обёртку вызвать чужой код.
    if info.init != 0 {
        lib.inits.push(check_ctor(elf, img, info.init)?);
    }
    if info.init_arraysz != 0 {
        if info.init_array == 0 || info.init_arraysz % 8 != 0 || info.init_arraysz / 8 > MAX_INITS {
            return Err(errno::ENOEXEC);
        }
        let array = img.addr(info.init_array, info.init_arraysz)?;
        for i in 0..info.init_arraysz / 8 {
            let mut raw = [0u8; 8];
            read_from(space, array + i * 8, &mut raw)?;
            let addr = u64::from_le_bytes(raw);
            // 0 и -1 — пустые слоты по ABI, пропускаются как в glibc.
            if addr == 0 || addr == u64::MAX {
                continue;
            }
            let vaddr = addr.wrapping_sub(base);
            lib.inits.push(check_ctor(elf, img, vaddr)?);
        }
    }
    if lib.inits.len() as u64 > MAX_INITS {
        return Err(errno::ENOEXEC);
    }

    // ─── WP11.1.4: финализаторы FINI_ARRAY (обратный порядок), затем DT_FINI ───
    // Те же проверки, что у конструкторов: адрес внутри исполняемого
    // PT_LOAD своего образа, значения массива — после релокаций.
    if info.fini_arraysz != 0 {
        if info.fini_array == 0 || info.fini_arraysz % 8 != 0 || info.fini_arraysz / 8 > MAX_FINIS {
            return Err(errno::ENOEXEC);
        }
        let array = img.addr(info.fini_array, info.fini_arraysz)?;
        let mut entries: Vec<u64> = Vec::new();
        for i in 0..info.fini_arraysz / 8 {
            let mut raw = [0u8; 8];
            read_from(space, array + i * 8, &mut raw)?;
            let addr = u64::from_le_bytes(raw);
            if addr == 0 || addr == u64::MAX {
                continue;
            }
            entries.push(check_ctor(elf, img, addr.wrapping_sub(base))?);
        }
        lib.finis.extend(entries.iter().rev());
    }
    if info.fini != 0 {
        lib.finis.push(check_ctor(elf, img, info.fini)?);
    }
    if lib.finis.len() as u64 > MAX_FINIS {
        return Err(errno::ENOEXEC);
    }

    // ─── RELRO: после релокаций GOT и .data.rel.ro только для чтения ───
    if let Some(relro) = elf.relro_segment() {
        let from = img.addr(relro.p_vaddr, relro.p_memsz)?;
        let mut page = align_down(from, PAGE_SIZE);
        // Как в glibc: защищаем только страницы, целиком лежащие в диапазоне.
        while page < align_down(from + relro.p_memsz, PAGE_SIZE) {
            if space.update_flags(page, 0, flags::WRITABLE) {
                lib.relro_pages += 1;
            }
            page += PAGE_SIZE;
        }
    }
    Ok(lib)
}

/// WP11.1.1: проверяет виртуальный адрес конструктора из файла: внутри
/// образа и внутри исполняемого PT_LOAD. Возвращает абсолютный адрес.
fn check_ctor(elf: &ElfFile, img: Image, vaddr: u64) -> Result<u64, i64> {
    let addr = img.addr(vaddr, 1)?;
    let executable = elf
        .load_segments()
        .any(|ph| ph.p_flags & PF_X != 0 && vaddr >= ph.p_vaddr && vaddr - ph.p_vaddr < ph.p_memsz);
    if executable { Ok(addr) } else { Err(errno::ENOEXEC) }
}

/// Применяет таблицу Elf64_Rela; возвращает число применённых записей и
/// очередь IFUNC-слотов (slot, resolver) для ring 3. `lazy_plt` — таблица
/// .rela.plt ленивого образа (15.5 строка 7): JUMP_SLOT не разрешается
/// при загрузке, слот приводится к абсолютному адресу push в PLT
/// (значение из файла — виртуальный адрес), разрешение — при первом
/// вызове страницей-резолвером. Остальные типы в .rela.plt (IRELATIVE)
/// обрабатываются как обычно.
fn relocate<T: LinkTarget>(
    space: &mut T,
    img: Image,
    lib: &LoadedSo,
    resolve: Resolver,
    table: u64,
    size: u64,
    lazy_plt: bool,
) -> Result<(u64, Vec<(u64, u64)>), i64> {
    if size % RELA_SIZE != 0 {
        return Err(errno::ENOEXEC);
    }
    let count = size / RELA_SIZE;
    let table = img.addr(table, count * RELA_SIZE)?;
    let mut applied = 0;
    let mut irelatives: Vec<(u64, u64)> = Vec::new();
    for i in 0..count {
        let r: Elf64Rela = read_pod(space, table + i * RELA_SIZE)?;
        if r.typ() == R_X86_64_COPY {
            // WP11.2.2: не-PIC доступ главного образа к данным зависимости:
            // начальное значение объекта копируется в слот главного образа
            // (размер — st_size его символа). Дальнейшие записи зависимости
            // копию не обновляют — семантика psABI; интерпозиции (ссылки
            // зависимости на копию главного образа) нет, реестр ограничений
            // карточки WP11.2. Слабый неопределённый символ — нули.
            copy_reloc(space, img, lib, resolve, &r)?;
            applied += 1;
            continue;
        }
        // 15.5 строка 7: IRELATIVE — слот заполнит ring 3 результатом
        // резолвера (addend — его виртуальный адрес в образе, символ 0).
        // Ядро код ring 3 не вызывает: очередь дренирует обёртка load_so
        // или трамплин PIE до конструкторов.
        if r.typ() == R_X86_64_IRELATIVE {
            if r.sym() != 0 {
                return Err(errno::ENOEXEC);
            }
            let slot = img.addr(r.r_offset, 8)?;
            let resolver = img.addr(r.r_addend as u64, 1)?;
            irelatives.push((slot, resolver));
            applied += 1;
            continue;
        }
        // WP11.1.3: TLS-релокации пишут смещение/модуль, а не адрес;
        // 32-битные варианты — 4-байтовый слот с проверкой диапазона.
        match r.typ() {
            R_X86_64_TPOFF64 | R_X86_64_TPOFF32 | R_X86_64_GOTTPOFF
            | R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_DTPOFF32 => {
                tls_reloc(space, img, lib, resolve, &r)?;
                applied += 1;
                continue;
            }
            // Линковочные модели в динамических релокациях не встречаются:
            // честный отказ вместо молчаливой порчи GOT.
            R_X86_64_TLSGD | R_X86_64_TLSLD | R_X86_64_TLSDESC => {
                return Err(errno::ENOEXEC);
            }
            _ => {}
        }
        // 15.5 строка 7: ленивый JUMP_SLOT при загрузке не разрешается —
        // даже отсутствующий сильный символ не мешает загрузке (ошибка
        // будет при первом вызове, как в glibc). Слот в файле хранит
        // виртуальный адрес push-инструкции PLT; приводим к абсолютному
        // и проверяем, что он внутри образа.
        if lazy_plt && r.typ() == R_X86_64_JUMP_SLOT {
            let slot = img.addr(r.r_offset, 8)?;
            let mut raw = [0u8; 8];
            read_from(space, slot, &mut raw)?;
            let push_vaddr = u64::from_le_bytes(raw);
            let push = img.addr(push_vaddr, 1)?;
            write_to(space, slot, &push.to_le_bytes())?;
            applied += 1;
            continue;
        }
        // 15.5 строка 7: релокация на IFUNC-символ (rust-lld эмитит
        // JUMP_SLOT/R_X86_64_64 вместо IRELATIVE): st_value определённого
        // символа — адрес резолвера, а не реализации, поэтому слот идёт
        // в ту же очередь, что IRELATIVE. Неопределённый IFUNC из
        // зависимости — резолвер по экспорту; слабый отсутствующий — 0.
        if matches!(r.typ(), R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT)
            && r.sym() != 0
            && r.sym() < lib.nchain
        {
            let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(r.sym()) * SYM_SIZE)?;
            if sym.typ() == STT_GNU_IFUNC {
                if r.typ() == R_X86_64_64 && r.r_addend != 0 {
                    return Err(errno::ENOEXEC);
                }
                let slot = img.addr(r.r_offset, 8)?;
                match symbol_value(space, lib, resolve, r.sym())? {
                    0 => write_to(space, slot, &0u64.to_le_bytes())?,
                    resolver => irelatives.push((slot, resolver)),
                }
                applied += 1;
                continue;
            }
        }
        let value = match r.typ() {
            R_X86_64_NONE => continue,
            // B + A
            R_X86_64_RELATIVE => img.base.wrapping_add(r.r_addend as u64),
            // S + A
            R_X86_64_64 => symbol_value(space, lib, resolve, r.sym())?.wrapping_add(r.r_addend as u64),
            // S (psABI: addend не используется)
            R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => symbol_value(space, lib, resolve, r.sym())?,
            _ => return Err(errno::ENOEXEC),
        };
        let slot = img.addr(r.r_offset, 8)?;
        write_to(space, slot, &value.to_le_bytes())?;
        applied += 1;
    }
    Ok((applied, irelatives))
}


/// WP11.1.3: TLS-символ релокации: (номер модуля, смещение блока от TP,
/// `st_value` внутри сегмента). `Ok(None)` — слабый неопределённый символ
/// без определения. Символ 0 и определённый `STT_TLS` — собственный модуль
/// образа; неопределённый разрешается по экспортам зависимостей. Обычный
/// (не-TLS) символ в TLS-релокации и TLS-символ без модуля — `ENOEXEC`.
fn tls_symbol<T: LinkTarget>(
    space: &T,
    lib: &LoadedSo,
    resolve: Resolver,
    idx: u32,
) -> Result<Option<(u64, i64, u64)>, i64> {
    if idx == 0 {
        let info = lib.tls.ok_or(errno::ENOEXEC)?;
        return Ok(Some((info.id, info.offset, 0)));
    }
    if idx >= lib.nchain {
        return Err(errno::ENOEXEC);
    }
    let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE)?;
    if s.is_defined() {
        if s.typ() != STT_TLS {
            return Err(errno::ENOEXEC);
        }
        let info = lib.tls.ok_or(errno::ENOEXEC)?;
        if s.st_value > info.memsz {
            return Err(errno::ENOEXEC);
        }
        return Ok(Some((info.id, info.offset, s.st_value)));
    }
    let mut buf = [0u8; 128];
    let name = read_name(space, lib, s.st_name, &mut buf).ok_or(errno::ENOEXEC)?;
    match resolve(name) {
        Some(Resolved::Tls { module, offset, value }) => Ok(Some((module, offset, value))),
        Some(Resolved::Addr(_)) => Err(errno::ENOEXEC),
        None if s.bind() == STB_WEAK => Ok(None),
        None => Err(errno::ENOEXEC),
    }
}

/// WP11.1.3: применяет TLS-релокацию: `TPOFF64/32`/`GOTTPOFF` — смещение
/// от TP (initial-exec), `DTPMOD64` — номер модуля, `DTPOFF64/32` —
/// смещение внутри блока (пара global-dynamic для `__tls_get_addr`).
/// Слабый неопределённый: `DTPMOD` — 0, `DTPOFF` — addend (помощник
/// вернёт его как есть); `TPOFF` слабого не выражается смещением от TP
/// (адрес NULL) — честный `ENOEXEC`, реестр ограничений карточки.
fn tls_reloc<T: LinkTarget>(
    space: &mut T,
    img: Image,
    lib: &LoadedSo,
    resolve: Resolver,
    r: &Elf64Rela,
) -> Result<(), i64> {
    let symbol = tls_symbol(space, lib, resolve, r.sym())?;
    let value: i64 = match r.typ() {
        R_X86_64_TPOFF64 | R_X86_64_TPOFF32 | R_X86_64_GOTTPOFF => {
            let (_, offset, st_value) = symbol.ok_or(errno::ENOEXEC)?;
            abi::tls::tpoff(offset, st_value, r.r_addend).ok_or(errno::ENOEXEC)?
        }
        R_X86_64_DTPMOD64 => {
            let module = symbol.map(|(module, _, _)| module).unwrap_or(0);
            i64::try_from(module).map_err(|_| errno::ENOEXEC)?
        }
        R_X86_64_DTPOFF64 | R_X86_64_DTPOFF32 => {
            let st_value = symbol.map(|(_, _, value)| value).unwrap_or(0);
            abi::tls::dtpoff(st_value, r.r_addend).ok_or(errno::ENOEXEC)?
        }
        _ => return Err(errno::ENOEXEC),
    };
    match r.typ() {
        R_X86_64_TPOFF32 | R_X86_64_GOTTPOFF | R_X86_64_DTPOFF32 => {
            let value = i32::try_from(value).map_err(|_| errno::ENOEXEC)?;
            let slot = img.addr(r.r_offset, 4)?;
            write_to(space, slot, &value.to_le_bytes())
        }
        _ => {
            let slot = img.addr(r.r_offset, 8)?;
            write_to(space, slot, &value.to_le_bytes())
        }
    }
}

/// Значение символа `idx` для релокации.
fn symbol_value<T: LinkTarget>(space: &T, lib: &LoadedSo, resolve: Resolver, idx: u32) -> Result<u64, i64> {
    if idx >= lib.nchain {
        return Err(errno::ENOEXEC);
    }
    let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE)?;
    if s.is_defined() {
        // WP11.1.3: адрес TLS-переменной зависит от потока — обычная
        // релокация на неё не существует, честный отказ.
        if s.typ() == STT_TLS {
            return Err(errno::ENOEXEC);
        }
        // 15.5 строка 7: слабое определение уступает определению из
        // зависимости/ранее загруженной библиотеки (семантика weak:
        // собственное значение — только запасное). Hidden/internal и
        // protected не перехватываются: их собственное определение
        // побеждает всегда, как и сильное.
        if s.bind() == STB_WEAK && s.visibility() == STV_DEFAULT {
            let mut buf = [0u8; 128];
            if let Some(name) = read_name(space, lib, s.st_name, &mut buf) {
                match resolve(name) {
                    Some(Resolved::Addr(addr)) => return Ok(addr),
                    Some(Resolved::Tls { .. }) => return Err(errno::ENOEXEC),
                    None => {}
                }
            }
        }
        return Ok(if s.st_shndx == SHN_ABS { s.st_value } else { lib.base.wrapping_add(s.st_value) });
    }
    let mut buf = [0u8; 128];
    let name = read_name(space, lib, s.st_name, &mut buf).ok_or(errno::ENOEXEC)?;
    match resolve(name) {
        Some(Resolved::Addr(addr)) => return Ok(addr),
        Some(Resolved::Tls { .. }) => return Err(errno::ENOEXEC),
        None => {}
    }
    if s.bind() == STB_WEAK {
        // Отсутствующий слабый символ по ABI равен нулю.
        Ok(0)
    } else {
        // Сильный символ не нашёлся ни у резолвера (ядро/зависимости WP9.5),
        // ни в самом объекте.
        Err(errno::ENOEXEC)
    }
}

/// WP11.2.2: применяет R_X86_64_COPY: `st_size` байт из определения
/// символа в зависимости (через резолвер) в слот `r_offset` этого образа.
/// В `.dynsym` главного образа символ при этом определён (значение —
/// сам слот копии), поэтому собственное определение источником быть не
/// может: без определения в зависимости сильный символ — ENOEXEC,
/// слабый — нули. Слот проверяется по образу, источник читается
/// постранично и обязан быть отображён.
fn copy_reloc<T: LinkTarget>(
    space: &mut T,
    img: Image,
    lib: &LoadedSo,
    resolve: Resolver,
    r: &Elf64Rela,
) -> Result<(), i64> {
    if r.sym() >= lib.nchain {
        return Err(errno::ENOEXEC);
    }
    let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(r.sym()) * SYM_SIZE)?;
    let size = s.st_size;
    let slot = img.addr(r.r_offset, size)?;
    if s.typ() == STT_TLS {
        return Err(errno::ENOEXEC);
    }
    let mut buf = [0u8; 128];
    let name = read_name(space, lib, s.st_name, &mut buf).ok_or(errno::ENOEXEC)?;
    let src = match resolve(name) {
        Some(Resolved::Addr(addr)) => addr,
        // COPY TLS-переменной зависимости не существует (адрес — на поток).
        Some(Resolved::Tls { .. }) => return Err(errno::ENOEXEC),
        None if s.bind() == STB_WEAK => 0,
        None => return Err(errno::ENOEXEC),
    };
    let mut done = 0u64;
    let mut chunk = [0u8; 256];
    while done < size {
        let n = (size - done).min(chunk.len() as u64) as usize;
        if src == 0 {
            chunk[..n].fill(0);
        } else {
            read_from(space, src + done, &mut chunk[..n])?;
        }
        write_to(space, slot + done, &chunk[..n])?;
        done += n as u64;
    }
    Ok(())
}

/// Имя символа из `.dynstr` (без завершающего нуля) в буфере `buf`.
fn read_name<'b, T: LinkTarget + ?Sized>(space: &T, lib: &LoadedSo, st_name: u32, buf: &'b mut [u8]) -> Option<&'b [u8]> {
    let off = u64::from(st_name);
    let avail = lib.strsz.checked_sub(off)?;
    let n = (buf.len() as u64).min(avail) as usize;
    read_from(space, lib.strtab + off, &mut buf[..n]).ok()?;
    let len = buf[..n].iter().position(|&b| b == 0)?;
    Some(&buf[..len])
}

/// WP11.1.2: разбирает и валидирует `.gnu.hash` по виртуальному адресу
/// файла `vaddr`; возвращает таблицу и число символов `.dynsym`.
/// `sysv_nchain` — nchain из DT_HASH, если SysV-таблица тоже есть: выведенное
/// из GNU-цепочек число обязано с ним совпасть. Каждая граница проверяется
/// по образу ([`Image::addr`]), каждая корзина — 0 или индекс в
/// `[symoffset, count)`, каждая цепочка обязана завершиться битом конца
/// внутри таблицы; иначе ENOEXEC. Число символов без DT_HASH выводится как
/// в glibc: от максимальной корзины по её цепочке до бита конца.
fn parse_gnu_hash<T: LinkTarget>(
    space: &T,
    img: Image,
    vaddr: u64,
    sysv_nchain: Option<u32>,
) -> Result<(GnuHash, u32), i64> {
    let header = img.addr(vaddr, 16)?;
    let nbuckets = read_u32(space, header)?;
    let symoffset = read_u32(space, header + 4)?;
    let bloom_size = read_u32(space, header + 8)?;
    let bloom_shift = read_u32(space, header + 12)?;
    // bloom_shift — сдвиг внутри u64-слова фильтра; nbuckets=0 таблица
    // бессмысленна. bloom_size=0 допустим (фильтра нет, поиск без него).
    if nbuckets == 0 || bloom_shift >= 64 {
        return Err(errno::ENOEXEC);
    }
    let bloom_vaddr = vaddr.checked_add(16).ok_or(errno::ENOEXEC)?;
    let buckets_vaddr = bloom_vaddr
        .checked_add(u64::from(bloom_size) * 8)
        .ok_or(errno::ENOEXEC)?;
    let chain_vaddr = buckets_vaddr
        .checked_add(u64::from(nbuckets) * 4)
        .ok_or(errno::ENOEXEC)?;
    let gnu = GnuHash {
        nbuckets,
        symoffset,
        bloom_size,
        bloom_shift,
        bloom: img.addr(bloom_vaddr, u64::from(bloom_size) * 8)?,
        buckets: img.addr(buckets_vaddr, u64::from(nbuckets) * 4)?,
        chain: img.addr(chain_vaddr, 0)?,
    };
    let chain_word = |space: &T, idx: u32| -> Result<u32, i64> {
        // idx >= symoffset гарантирует вызывающий; адрес — внутри образа.
        let at = chain_vaddr
            .checked_add(u64::from(idx - symoffset) * 4)
            .ok_or(errno::ENOEXEC)?;
        read_u32(space, img.addr(at, 4)?)
    };
    let mut max_bucket = 0u32;
    for i in 0..nbuckets {
        let bucket = read_u32(space, gnu.buckets + u64::from(i) * 4)?;
        if bucket != 0 && bucket < symoffset {
            return Err(errno::ENOEXEC);
        }
        if let Some(count) = sysv_nchain
            && bucket >= count
        {
            return Err(errno::ENOEXEC);
        }
        max_bucket = max_bucket.max(bucket);
    }
    let count = if max_bucket == 0 {
        symoffset
    } else {
        // Ход по цепочке максимальной корзины; каждая запись — внутри
        // образа, поэтому битая таблица упирается в границу, а не в цикл.
        let mut idx = max_bucket;
        loop {
            let entry = chain_word(space, idx)?;
            idx = idx.checked_add(1).ok_or(errno::ENOEXEC)?;
            if entry & 1 != 0 {
                break idx;
            }
        }
    };
    if count < symoffset || sysv_nchain.is_some_and(|sysv| sysv != count) {
        return Err(errno::ENOEXEC);
    }
    // Вся область цепочек — внутри образа.
    img.addr(chain_vaddr, u64::from(count - symoffset) * 4)?;
    // Каждая цепочка завершается внутри таблицы (иначе dlsym ушёл бы за
    // count при поиске отсутствующего символа).
    for i in 0..nbuckets {
        let bucket = read_u32(space, gnu.buckets + u64::from(i) * 4)?;
        let mut idx = bucket;
        while idx != 0 {
            if idx >= count {
                return Err(errno::ENOEXEC);
            }
            if chain_word(space, idx)? & 1 != 0 {
                break;
            }
            idx += 1;
        }
    }
    Ok((gnu, count))
}

/// WP11.1.2: сверяет хэши цепочек с именами символов `[symoffset, nchain)`:
/// подделанная таблица, где цепочка не соответствует именам, отклоняется
/// при загрузке (ENOEXEC), а не даёт молча неверный dlsym. Имя длиннее
/// буфера не сверяется (dlsym его всё равно не найдёт по имени из ring 3 —
/// там свой предел), смещение имени за `.dynstr` — битый файл.
fn check_gnu_hash_names<T: LinkTarget>(space: &T, lib: &LoadedSo, gnu: &GnuHash) -> Result<(), i64> {
    let mut buf = [0u8; 512];
    for idx in gnu.symoffset..lib.nchain {
        let entry = read_u32(space, gnu.chain + u64::from(idx - gnu.symoffset) * 4)?;
        let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE)?;
        if u64::from(sym.st_name) >= lib.strsz {
            return Err(errno::ENOEXEC);
        }
        let Some(name) = read_name(space, lib, sym.st_name, &mut buf) else {
            continue;
        };
        if gnu_hash(name) & !1 != entry & !1 {
            return Err(errno::ENOEXEC);
        }
    }
    Ok(())
}

/// WP11.1.2: поиск экспорта по DT_GNU_HASH: bloom-фильтр (если есть),
/// корзина `h % nbuckets`, затем цепочка до бита конца; совпадение хэша
/// (`& !1`) ещё не совпадение имени — имя сверяется по `.dynstr`.
fn find_symbol_gnu<T: LinkTarget + ?Sized>(
    space: &T,
    lib: &LoadedSo,
    gnu: &GnuHash,
    name: &[u8],
) -> Option<(Resolved, u64)> {
    let h = gnu_hash(name);
    if gnu.bloom_size != 0 {
        // ELFCLASS64: слово (h / 64) % bloom_size, биты h % 64 и
        // (h >> bloom_shift) % 64; отсутствие любого — символа точно нет.
        let at = gnu.bloom + u64::from((h / 64) % gnu.bloom_size) * 8;
        let mut raw = [0u8; 8];
        read_from(space, at, &mut raw).ok()?;
        let word = u64::from_le_bytes(raw);
        if word >> (h % 64) & 1 == 0 || word >> ((h >> gnu.bloom_shift) % 64) & 1 == 0 {
            return None;
        }
    }
    let mut idx = read_u32(space, gnu.buckets + u64::from(h % gnu.nbuckets) * 4).ok()?;
    if idx == 0 || idx < gnu.symoffset || idx >= lib.nchain {
        return None;
    }
    let mut buf = [0u8; 256];
    loop {
        let entry = read_u32(space, gnu.chain + u64::from(idx - gnu.symoffset) * 4).ok()?;
        if entry & !1 == h & !1 {
            let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE).ok()?;
            if sym.is_exported()
                && read_name(space, lib, sym.st_name, &mut buf) == Some(name)
            {
                return Some((export_resolved(lib, &sym)?, sym.st_size));
            }
        }
        if entry & 1 != 0 {
            return None;
        }
        idx += 1;
        if idx >= lib.nchain {
            return None;
        }
    }
}

/// WP11.1.3: экспорт как [`Resolved`]: TLS-символ — модуль и смещение,
/// обычный — адрес. `None` — TLS-символ без назначенного модуля (битая
/// библиотека; модули ядра TLS не имеют и такой экспорт не получат).
fn export_resolved(lib: &LoadedSo, sym: &Elf64Sym) -> Option<Resolved> {
    if sym.typ() == STT_TLS {
        let info = lib.tls?;
        if sym.st_value > info.memsz {
            return None;
        }
        Some(Resolved::Tls { module: info.id, offset: info.offset, value: sym.st_value })
    } else if sym.st_shndx == SHN_ABS {
        Some(Resolved::Addr(sym.st_value))
    } else {
        Some(Resolved::Addr(lib.base.wrapping_add(sym.st_value)))
    }
}

/// Ищет экспорт `name` в одной библиотеке: DT_GNU_HASH, если есть
/// (WP11.1.2), иначе SysV DT_HASH. WP11.1.3: TLS-экспорт здесь адреса не
/// имеет (`None`) — его адрес на поток даёт только [`dlsym`] с TP.
pub fn find_symbol<T: LinkTarget + ?Sized>(space: &T, lib: &LoadedSo, name: &[u8]) -> Option<u64> {
    match find_symbol_sized(space, lib, name) {
        Some((Resolved::Addr(addr), _)) => Some(addr),
        _ => None,
    }
}

/// WP9.2: как [`find_symbol`], но с `st_size` — размер объекта нужен,
/// чтобы ограничить копию метаданных `.cos_patch` до чтения памяти модуля.
pub fn find_symbol_sized<T: LinkTarget + ?Sized>(
    space: &T,
    lib: &LoadedSo,
    name: &[u8],
) -> Option<(Resolved, u64)> {
    if let Some(gnu) = &lib.gnu {
        return find_symbol_gnu(space, lib, gnu, name);
    }
    if lib.nbucket == 0 {
        return None;
    }
    let buckets = lib.hash + 8;
    let chains = buckets + u64::from(lib.nbucket) * 4;
    let h = sysv_hash(name);
    let mut idx = read_u32(space, buckets + u64::from(h % lib.nbucket) * 4).ok()?;
    let mut buf = [0u8; 256];
    // Цепочка не длиннее числа символов: защита от зацикленной таблицы.
    for _ in 0..lib.nchain {
        if idx == 0 || idx >= lib.nchain {
            return None;
        }
        let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE).ok()?;
        if s.is_exported() && read_name(space, lib, s.st_name, &mut buf) == Some(name) {
            return Some((export_resolved(lib, &s)?, s.st_size));
        }
        idx = read_u32(space, chains + u64::from(idx) * 4).ok()?;
    }
    None
}

/// 15.5 строка 10: снимок определённых экспортов образа для символизации
/// адресов модуля (паника/дамп): `(имя, адрес, размер)`, сортировка по
/// адресу. Только `.dynsym`: локальные функции в образ не попадают и
/// честно покажутся смещением от ближайшего экспорта. Битые записи
/// (имя за `.dynstr`, адрес вне образа, TLS/ABS) пропускаются, а не
/// роняют загрузку: символизация — диагностика, не условие работы.
/// Потолок — 256 экспортов и 128 байт на имя: снимок живёт в ядре до
/// выгрузки модуля и не должен быть неограниченным.
pub fn defined_symbols<T: LinkTarget + ?Sized>(space: &T, lib: &LoadedSo) -> Vec<(String, u64, u64)> {
    let mut out: Vec<(String, u64, u64)> = Vec::new();
    let mut buf = [0u8; 128];
    for idx in 1..lib.nchain {
        if out.len() >= 256 {
            break;
        }
        let Ok(sym) = read_pod::<Elf64Sym, T>(space, lib.symtab + u64::from(idx) * SYM_SIZE) else {
            continue;
        };
        if !sym.is_defined() || sym.bind() == STB_LOCAL || sym.st_name == 0 || sym.typ() == STT_TLS {
            continue;
        }
        let Some(name) = read_name(space, lib, sym.st_name, &mut buf) else {
            continue;
        };
        let Ok(name) = core::str::from_utf8(name) else { continue };
        let addr = lib.base.wrapping_add(sym.st_value);
        if addr < lib.start || addr >= lib.end || out.iter().any(|(n, a, _)| n == name && *a == addr) {
            continue;
        }
        out.push((String::from(name), addr, sym.st_size));
    }
    out.sort_by_key(|(_, addr, _)| *addr);
    out
}

/// Уникальные объявления в уже скомпонованном образе. При выборе
/// версионной функции модуля не полагаемся на порядок цепочки хеш-таблицы.
#[cfg(feature = "wp94-module-heap")]
pub(crate) fn declared_symbols<T: LinkTarget, const N: usize>(
    space: &T, lib: &LoadedSo, policy: [&[u8]; N],
) -> Result<[Option<Elf64Sym>; N], i64> {
    let mut matched = [None; N];
    let mut buf = [0u8; 128];
    for index in 1..lib.nchain {
        let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(index) * SYM_SIZE)?;
        if !sym.is_defined() || sym.st_name == 0 { continue; }
        let Some(name) = read_name(space, lib, sym.st_name, &mut buf) else { continue; };
        if let Some(i) = policy.iter().position(|&reserved| name == reserved)
            && matched[i].replace(sym).is_some()
        {
            return Err(errno::ENOEXEC);
        }
    }
    Ok(matched)
}

/// 15.5 строка 11: обратный поиск символа по адресу внутри образа
/// (символизация кадров модуля в дампе). Только определённые нелокальные
/// символы с именем; адрес обязан лежать внутри `[value, value+size)`
/// при известном размере — ближайший предшествующий символ вне своего
/// размера именем не подставляется. Возвращает (имя, смещение).
pub fn reverse_symbol<T: LinkTarget + ?Sized>(
    space: &T, lib: &LoadedSo, addr: u64,
) -> Option<(alloc::string::String, u64)> {
    let mut best: Option<(u64, [u8; 128], usize)> = None;
    let mut buf = [0u8; 128];
    for idx in 1..lib.nchain {
        let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE).ok()?;
        if !sym.is_defined() || sym.bind() == STB_LOCAL || sym.st_name == 0
            || sym.typ() == STT_TLS || sym.st_shndx == SHN_ABS
        {
            continue;
        }
        let value = lib.base.wrapping_add(sym.st_value);
        if value > addr || (sym.st_size > 0 && addr - value >= sym.st_size) {
            continue;
        }
        if best.as_ref().is_some_and(|(at, _, _)| value <= *at) {
            continue;
        }
        let name = read_name(space, lib, sym.st_name, &mut buf)?;
        let mut stored = [0u8; 128];
        stored[..name.len()].copy_from_slice(name);
        best = Some((value, stored, name.len()));
    }
    let (value, stored, len) = best?;
    Some((alloc::string::String::from_utf8_lossy(&stored[..len]).into_owned(), addr - value))
}

/// `dlsym`: адрес экспорта `name` в библиотеке с базой `handle` (0 — во
/// всех по порядку загрузки). WP11.1.3: TLS-экспорт — адрес переменной в
/// блоке вызывающего потока (`tp` — его база FS; без блока — `None`,
/// вызывающий даст ESRCH, а не адрес шаблона в образе библиотеки).
pub fn dlsym(libs: &[LoadedSo], space: &AddressSpace, handle: u64, name: &str, tp: Option<u64>) -> Option<u64> {
    libs.iter()
        .filter(|lib| handle == 0 || lib.base == handle)
        .find_map(|lib| match find_symbol_sized(space, lib, name.as_bytes()) {
            Some((Resolved::Addr(addr), _)) => Some(addr),
            Some((Resolved::Tls { offset, value, .. }, _)) => {
                tp.map(|tp| tp.wrapping_add(offset as u64).wrapping_add(value))
            }
            None => None,
        })
}
