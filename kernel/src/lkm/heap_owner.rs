//! Явный владелец и область вызова для включаемого ABI WP9.4.
//! Учёт доверенных синхронных модулей, не песочница для ring 0.
use super::{KernelSpace, LkmError, MAX_MODULES};
use crate::arch::{cpu, percpu};
use crate::ld::{self, LoadedSo};
use crate::memory::{PAGE_SIZE, heap, paging, paging::flags};
use crate::sync::SpinLock;
use abi::elf::Elf64Sym;
use abi::module_alloc::{ModuleAllocation, Scope};
use abi::module_heap::{Allocation, Error, Ledger, Owner, Usage};
use abi::sys::errno;
use alloc::alloc::dealloc;
use alloc::{format, string::String};
use core::alloc::Layout;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

pub(super) const CALL: &str = "cos_module_call_heap_v1";
const INIT: &[u8] = b"cos_module_init_heap_v1";
const EXIT: &[u8] = b"cos_module_exit_heap_v1";

// Бюджет работы при локально замаскированных IRQ: куча не растёт.
// Это запрошенные байты, не округление аллокатора и не фреймы образа.
const MAX_SINGLE: usize = 64 * 1024;
const MAX_OWNER_BYTES: usize = 1024 * 1024;
const MAX_RECORDS: usize = 64;

#[derive(Clone, Copy)]
pub(super) struct Hooks {
    init: u64,
    call: u64,
    exit: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Owned {
    pub owner: Owner,
    hooks: Hooks,
}

/// Эти имена видны при компоновке LKM. До исполнения проверяются все три
/// функции модуля и допустимость его импортов ядра.
pub(super) fn export(name: &[u8]) -> Option<u64> {
    match name {
        b"cos_alloc" => Some(cos_alloc as *const () as u64),
        b"cos_free" => Some(cos_free as *const () as u64),
        _ => None,
    }
}

fn hook_layout(so: &LoadedSo, sym: Elf64Sym) -> Option<(u64, u64)> {
    // Определённая глобальная ELF-функция с обычной видимостью и секцией.
    // Проверяем весь диапазон, а не только первый исполняемый байт.
    if sym.st_info != 0x12
        || sym.st_other != 0
        || !(1..0xff00).contains(&sym.st_shndx)
        || sym.st_size == 0
        || paging::nx() == 0
    {
        return None;
    }
    let start = so.base.checked_add(sym.st_value)?;
    let end = start.checked_add(sym.st_size)?;
    if start < so.start || end > so.end {
        return None;
    }
    let mut page = start & !(PAGE_SIZE - 1);
    while page < end {
        let (_, rights) = paging::translate_in(paging::kernel_pml4(), page)?;
        if rights & (flags::USER | flags::WRITABLE | flags::NO_EXECUTE) != 0 {
            return None;
        }
        page = page.checked_add(PAGE_SIZE)?;
    }
    Some((start, end))
}

pub(super) fn hooks(
    so: &LoadedSo,
    imports_heap: bool,
    imports_legacy: bool,
) -> Result<Option<Hooks>, LkmError> {
    let [legacy_init, legacy_exit, init, call, exit] = ld::declared_symbols(
        &KernelSpace,
        so,
        [
            b"cos_module_init",
            b"cos_module_exit",
            INIT,
            CALL.as_bytes(),
            EXIT,
        ],
    )?;
    let invalid = |reason| LkmError::with_detail(errno::ENOEXEC, String::from(reason));
    if init.is_none() && call.is_none() && exit.is_none() {
        return if imports_heap {
            Err(invalid("cos_alloc/cos_free require module-heap-v1 hooks"))
        } else {
            Ok(None)
        };
    }
    if legacy_init.is_some() || legacy_exit.is_some() || imports_legacy {
        return Err(invalid("module-heap-v1 cannot mix legacy hooks or imports"));
    }
    let bad_hooks =
        || invalid("module-heap-v1 needs three distinct supervisor RX ELF function hooks");
    let i = init
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(bad_hooks)?;
    let c = call
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(bad_hooks)?;
    let e = exit
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(bad_hooks)?;
    let overlaps = |x: (u64, u64), y: (u64, u64)| x.0 < y.1 && y.0 < x.1;
    if overlaps(i, c) || overlaps(c, e) || overlaps(i, e) {
        return Err(bad_hooks());
    }
    Ok(Some(Hooks {
        init: i.0,
        call: c.0,
        exit: e.0,
    }))
}

struct Backing {
    pointer: NonNull<u8>,
    layout: Layout,
}

// SAFETY: запись владельца единолично владеет блоком. Передача записи
// между CPU не создаёт ссылок Rust и сохраняет исходный Layout.
unsafe impl Send for Backing {}

impl Drop for Backing {
    fn drop(&mut self) {
        // SAFETY: блок принадлежит записи, живых пользователей по синхронному
        // ABI нет; память возвращается в free-list один раз с прежним Layout.
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
    }
}

static LEDGER: SpinLock<Ledger<Backing, MAX_MODULES, MAX_RECORDS>> =
    SpinLock::new("lkm-heap-ledger", Ledger::new(MAX_OWNER_BYTES));

#[derive(Clone, Copy, Eq, PartialEq)]
struct Context {
    cpu: u32,
    pid: u32,
    switches: u64,
}

fn context() -> Option<Context> {
    if cpu::interrupts_enabled() || !percpu::ready() {
        return None;
    }
    let pc = percpu::current();
    let pid = pc.current_pid.load(Ordering::Relaxed);
    if pid == 0 || pid == pc.idle_pid.load(Ordering::Relaxed) {
        return None;
    }
    Some(Context {
        cpu: pc.cpu_id,
        pid,
        switches: pc.context_switches.load(Ordering::Relaxed),
    })
}

#[derive(Clone, Copy)]
struct Active {
    nonce: Scope,
    owner: Owner,
    context: Context,
}

struct Invocations {
    next: Scope,
    active: [Option<Active>; MAX_MODULES],
}

static INVOCATIONS: SpinLock<Invocations> = SpinLock::new(
    "lkm-heap-callback",
    Invocations {
        next: 1,
        active: [None; MAX_MODULES],
    },
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopeError {
    NotEntered,
    LostContext,
}

fn enter(owner: Owner, context: Context) -> Option<(usize, Scope)> {
    let mut state = INVOCATIONS.lock();
    if state
        .active
        .iter()
        .flatten()
        .any(|a| a.owner == owner || a.context.cpu == context.cpu)
    {
        return None;
    }
    let index = state.active.iter().position(Option::is_none)?;
    let nonce = state.next;
    state.next = nonce.checked_add(1)?;
    state.active[index] = Some(Active {
        nonce,
        owner,
        context,
    });
    Some((index, nonce))
}

fn invoke<T>(owner: Owner, callback: impl FnOnce(Scope) -> T) -> Result<T, ScopeError> {
    let was_enabled = cpu::irq_save();
    if !was_enabled {
        return Err(ScopeError::NotEntered);
    }
    let Some(entry) = context() else {
        cpu::irq_restore(was_enabled);
        return Err(ScopeError::NotEntered);
    };
    let Some((index, nonce)) = enter(owner, entry) else {
        cpu::irq_restore(was_enabled);
        return Err(ScopeError::NotEntered);
    };
    // Во время синхронного вызова модуля замки не удерживаются.
    let result = callback(nonce);
    // Проверяем вернувшуюся задачу при замаскированных IRQ, даже если
    // модуль ошибочно их включил. Восстанавливаем IF лишь своей задаче/CPU.
    // Расхождение IF, поколения переключения, CPU или PID сохраняет образ.
    let enabled_on_return = cpu::irq_save();
    let at_exit = context();
    let current = INVOCATIONS.lock().active[index].take();
    let same_task = at_exit.is_some_and(|at| at.cpu == entry.cpu && at.pid == entry.pid);
    cpu::irq_restore(if same_task {
        was_enabled
    } else {
        enabled_on_return
    });
    if enabled_on_return || at_exit != Some(entry) || !current.is_some_and(|a| a.nonce == nonce) {
        return Err(ScopeError::LostContext);
    }
    Ok(result)
}

fn checked_owner(nonce: Scope) -> Option<Owner> {
    let current = context()?;
    INVOCATIONS
        .lock()
        .active
        .iter()
        .flatten()
        .find(|a| a.nonce == nonce && a.context == current)
        .map(|a| a.owner)
}

extern "C" fn cos_alloc(nonce: Scope, size: usize, align: usize) -> ModuleAllocation {
    if size > MAX_SINGLE {
        return ModuleAllocation::NONE;
    }
    let Some(owner) = checked_owner(nonce) else {
        return ModuleAllocation::NONE;
    };
    let Ok(layout) = Layout::from_size_align(size, align) else {
        return ModuleAllocation::NONE;
    };
    let permit = { LEDGER.lock().reserve(owner, layout) };
    let Ok(permit) = permit else {
        return ModuleAllocation::NONE;
    };
    let layout = permit.layout();
    // При работе с реальной кучей ядра замок регистра отпущен.
    #[cfg(feature = "wp94-heap-witness")]
    let pointer = heap::module_alloc_existing(layout, owner.word());
    #[cfg(not(feature = "wp94-heap-witness"))]
    let pointer = heap::module_alloc_existing(layout);
    let Some(pointer) = pointer else {
        let _ = LEDGER.lock().cancel(permit);
        return ModuleAllocation::NONE;
    };
    let backing = Backing { pointer, layout };
    let commit = { LEDGER.lock().commit(permit, backing) };
    match commit {
        Ok(token) => ModuleAllocation {
            pointer: pointer.as_ptr(),
            token: token.word(),
        },
        Err((_, returned)) => {
            drop(returned);
            ModuleAllocation::NONE
        }
    }
}

extern "C" fn cos_free(nonce: Scope, token: u64) -> i32 {
    let Some(owner) = checked_owner(nonce) else {
        return errno::EPERM as i32;
    };
    let Some(id) = Allocation::from_word(token) else {
        return errno::EINVAL as i32;
    };
    let work = { LEDGER.lock().take_free(owner, id) };
    let Ok(work) = work else {
        return errno::EINVAL as i32;
    };
    let done = work.release();
    match LEDGER.lock().finish_free(done) {
        Ok(()) => 0,
        Err(_) => errno::EIO as i32,
    }
}

pub(super) fn usage(owner: Owner) -> Option<Usage> {
    LEDGER.lock().usage(owner).ok()
}

fn reclaim(owner: Owner) -> Result<Usage, Error> {
    let work = { LEDGER.lock().take_reclaim(owner)? };
    let done = work.release();
    LEDGER.lock().finish_reclaim(done)
}

fn rollback(owner: Owner) -> Result<Usage, LkmError> {
    #[cfg(feature = "wp94-heap-witness")]
    heap::module_witness_phase(owner.word(), heap::ModuleWitnessPhase::Rollback);
    let begun = { LEDGER.lock().begin_exit(owner) };
    begun.map_err(|_| retained("init rollback could not begin"))?;
    reclaim(owner).map_err(|_| retained("init reclaim did not complete"))
}

fn retained(reason: &str) -> LkmError {
    LkmError::retained(format!("module-heap-v1: {reason}; slot and image retained"))
}

fn unavailable() -> LkmError {
    LkmError::with_detail(
        errno::EBUSY,
        String::from("module-heap-v1 requires an available task context with IRQs enabled"),
    )
}

pub(super) fn init(slot: usize, hooks: Hooks, _name: &str) -> Result<Owned, LkmError> {
    let begun = { LEDGER.lock().begin_init(slot) };
    let owner = begun.map_err(|e| match e {
        Error::CounterExhausted => {
            LkmError::with_detail(errno::ENOMEM, String::from("module owner space exhausted"))
        }
        _ => retained("owner slot not empty"),
    })?;
    #[cfg(feature = "wp94-heap-witness")]
    heap::module_witness_arm(slot, owner.word(), _name);
    match invoke(owner, |nonce| {
        // SAFETY: уникальная объявленная RX-функция с C ABI module-heap-v1;
        // загрузчик удерживает образ, но не замок.
        let f = unsafe {
            core::mem::transmute::<usize, extern "C" fn(Scope) -> i32>(hooks.init as usize)
        };
        f(nonce)
    }) {
        Ok(0) => {
            let finished = { LEDGER.lock().finish_init(owner) };
            finished.map_err(|_| retained("init accounting did not settle"))?;
            Ok(Owned { owner, hooks })
        }
        Ok(rc) => {
            let released = rollback(owner)?;
            Err(LkmError::with_detail(
                errno::EIO,
                format!(
                    "cos_module_init_heap_v1 returned {rc}; reclaimed {} requested bytes",
                    released.bytes
                ),
            ))
        }
        Err(ScopeError::NotEntered) => {
            rollback(owner)?;
            Err(unavailable())
        }
        Err(ScopeError::LostContext) => Err(retained("init callback changed execution context")),
    }
}

pub(super) fn call(owned: Owned) -> Result<u64, LkmError> {
    #[cfg(feature = "wp94-heap-witness")]
    heap::module_witness_phase(owned.owner.word(), heap::ModuleWitnessPhase::Call);
    invoke(owned.owner, |nonce| {
        // SAFETY: уникальная объявленная RX-функция с C ABI module-heap-v1;
        // до возврата вызывающий удерживает закрепление этого поколения.
        let f = unsafe {
            core::mem::transmute::<usize, extern "C" fn(Scope) -> u64>(owned.hooks.call as usize)
        };
        f(nonce)
    })
    .map_err(|e| match e {
        ScopeError::NotEntered => unavailable(),
        ScopeError::LostContext => retained("call changed execution context"),
    })
}

pub(super) fn exit(owned: Owned) -> Result<Usage, LkmError> {
    match invoke(owned.owner, |nonce| {
        {
            LEDGER.lock().begin_exit(owned.owner)?;
        }
        #[cfg(feature = "wp94-heap-witness")]
        heap::module_witness_phase(owned.owner.word(), heap::ModuleWitnessPhase::Exit);
        // SAFETY: уникальная RX-функция с C ABI module-heap-v1. Выгрузка
        // запретила новые вызовы и проверила отсутствие живых закреплений.
        let f = unsafe {
            core::mem::transmute::<usize, extern "C" fn(Scope)>(owned.hooks.exit as usize)
        };
        f(nonce);
        Ok::<(), Error>(())
    }) {
        Err(ScopeError::NotEntered) => Err(unavailable()),
        Err(ScopeError::LostContext) => Err(retained("exit callback changed execution context")),
        Ok(Err(_)) => Err(retained("exit accounting did not settle")),
        Ok(Ok(())) => {
            #[cfg(feature = "wp94-heap-witness")]
            heap::module_witness_phase(owned.owner.word(), heap::ModuleWitnessPhase::Reclaim);
            reclaim(owned.owner).map_err(|_| retained("exit reclaim did not complete"))
        },
    }
}
