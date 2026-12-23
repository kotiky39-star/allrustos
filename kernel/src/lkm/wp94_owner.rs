//! An explicit, synchronous owner lease for trusted ring-0 modules. Not a
//! callback/DMA lifetime domain, and deliberately has no allocator exports.
use super::{KernelSpace, LkmError, MAX_MODULES};
use crate::ld::{self, LoadedSo};
use crate::memory::{PAGE_SIZE, paging, paging::flags};
use crate::sync::SpinLock;
use abi::elf::Elf64Sym;
use abi::module_heap::{Error, Ledger, Owner};
use abi::sys::errno;
use alloc::string::String;
use core::convert::Infallible;

pub(super) const CALL: &str = "cos_module_call_owned_v1";
const HOOKS: [&[u8]; 5] = [
    b"cos_module_init",
    b"cos_module_exit",
    b"cos_module_init_owned_v1",
    b"cos_module_exit_owned_v1",
    CALL.as_bytes(),
];

pub(super) struct Hooks {
    pub init: u64,
    pub exit: u64,
    pub call: u64,
}

fn failure(detail: &str) -> LkmError {
    LkmError {
        code: errno::ENOEXEC,
        detail: String::from(detail),
    }
}

fn hook_layout(so: &LoadedSo, sym: Elf64Sym) -> Option<(u64, u64)> {
    // STB_GLOBAL; STT_FUNC; STV_DEFAULT; regular section; nonzero full range.
    if sym.st_info != 0x12
        || sym.st_other != 0
        || !(1..0xff00).contains(&sym.st_shndx)
        || sym.st_size == 0
        || paging::nx() == 0
    {
        return None;
    }
    let start = so.base.wrapping_add(sym.st_value);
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

pub(super) fn select(
    rows: [Option<Elf64Sym>; 5],
    so: &LoadedSo,
) -> Result<Option<Hooks>, LkmError> {
    let [legacy_init, legacy_exit, init, exit, call] = rows;
    if init.is_none() && exit.is_none() && call.is_none() {
        return Ok(None);
    }
    if legacy_init.is_some() || legacy_exit.is_some() {
        return Err(failure("mixed legacy and owner-v1 hooks"));
    }
    let invalid = || failure("owner-v1 requires three distinct supervisor RX ELF function hooks");
    let a = init
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(invalid)?;
    let b = exit
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(invalid)?;
    let c = call
        .and_then(|symbol| hook_layout(so, symbol))
        .ok_or_else(invalid)?;
    let overlaps = |x: (u64, u64), y: (u64, u64)| x.0 < y.1 && y.0 < x.1;
    if overlaps(a, b) || overlaps(a, c) || overlaps(b, c) {
        return Err(invalid());
    }
    Ok(Some(Hooks {
        init: a.0,
        exit: b.0,
        call: c.0,
    }))
}

pub(super) fn hooks(so: &LoadedSo) -> Result<Option<Hooks>, LkmError> {
    select(ld::declared_symbols(&KernelSpace, so, HOOKS)?, so)
}

struct Book {
    ledger: Ledger<Infallible, MAX_MODULES, 0>,
    owners: [Option<Owner>; MAX_MODULES],
}

static BOOK: SpinLock<Book> = SpinLock::new(
    "lkm-owner",
    Book {
        ledger: Ledger::new(0),
        owners: [None; MAX_MODULES],
    },
);

fn ledger_error(error: Error) -> LkmError {
    let detail = match error {
        Error::InFlight => "owner-v1 allocation operation still in flight",
        Error::CounterExhausted => "owner-v1 generation space exhausted",
        _ => "owner-v1 invalid lifecycle; slot retained",
    };
    LkmError {
        code: errno::EBUSY,
        detail: String::from(detail),
    }
}

pub(super) fn occupied(slot: usize) -> bool {
    BOOK.lock().owners[slot].is_some()
}

pub(super) fn start(slot: usize) -> Result<Owner, LkmError> {
    let result = {
        let mut book = BOOK.lock();
        let owner = book.ledger.begin_init(slot);
        if let Ok(owner) = owner {
            book.owners[slot] = Some(owner);
        }
        owner
    };
    result.map_err(ledger_error)
}

pub(super) fn live(owner: Owner) -> Result<(), LkmError> {
    let result = BOOK.lock().ledger.finish_init(owner);
    result.map_err(ledger_error)
}

pub(super) fn exit(owner: Owner) -> Result<(), LkmError> {
    let result = BOOK.lock().ledger.begin_exit(owner);
    result.map_err(ledger_error)
}

pub(super) fn reclaim(slot: usize, owner: Owner) -> Result<(), LkmError> {
    let result = {
        let mut book = BOOK.lock();
        if book.owners[slot] != Some(owner) {
            Err(Error::Owner)
        } else {
            book.ledger.take_reclaim(owner)
        }
    };
    // Never hold LKM or owner book while dropping actual backing. The lease
    // stays occupied until the final acknowledgment, even in this zero-cap build.
    let done = result.map_err(ledger_error)?.release();
    let result = {
        let mut book = BOOK.lock();
        let result = book.ledger.finish_reclaim(done);
        if result.is_ok() {
            book.owners[slot] = None;
        }
        result
    };
    result.map(|_| ()).map_err(ledger_error)
}
