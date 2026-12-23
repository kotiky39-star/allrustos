// Куча ядра: сначала bump-аллокатор, затем free-list.
//
// 1. До настройки таблиц страниц работает bump-аллокатор над статической
//    ареной в .bss (освобождение — no-op, память арены не переиспользуется).
// 2. После `init()` включается free-list над регионом `HEAP_START`:
//    список свободных блоков упорядочен по адресу, соседние блоки сливаются,
//    любые выравнивания (aligned alloc) поддерживаются отщеплением префикса,
//    `realloc` уменьшает блок на месте или растёт на месте за счёт соседнего
//    свободного блока, иначе — перенос. Регион растёт по требованию
//    (новые фреймы отображаются в конец кучи).
//
// Все размеры и адреса блоков кратны 16, минимальный блок — 16 байт
// (заголовок свободного блока), поэтому «огрызков» не бывает и аллокатор
// может работать без заголовков у занятых блоков (размер приходит в Layout).

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

use super::{PAGE_SIZE, align_up, frame, paging};
use crate::sync::{SpinLock, StaticCell};

/// Начало виртуального региона кучи.
pub const HEAP_START: u64 = 0xFFFF_C000_0000_0000;
/// Максимальный размер кучи.
pub const HEAP_MAX: u64 = 512 * 1024 * 1024;
const HEAP_INITIAL: u64 = 32 * 1024 * 1024;
const HEAP_GROW_MIN: u64 = 256 * 1024;
const BUMP_SIZE: usize = 512 * 1024;
const MIN_BLOCK: usize = 16;

#[repr(C, align(4096))]
struct BumpArena([u8; BUMP_SIZE]);

static BUMP_ARENA: StaticCell<BumpArena> = StaticCell::new(BumpArena([0; BUMP_SIZE]));

struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

struct Heap {
    free_list_ready: bool,
    bump_next: usize,
    bump_allocs: usize,
    head: *mut FreeBlock,
    end: u64,
    used: usize,
    allocs: u64,
    frees: u64,
    reallocs_in_place: u64,
}

// SAFETY: указатели ведут в собственную память кучи; доступ сериализован замком HEAP.
unsafe impl Send for Heap {}

static HEAP: SpinLock<Heap> = SpinLock::new(
    "heap",
    Heap {
        free_list_ready: false,
        bump_next: 0,
        bump_allocs: 0,
        head: null_mut(),
        end: HEAP_START,
        used: 0,
        allocs: 0,
        frees: 0,
        reallocs_in_place: 0,
    },
);

/// Статистика кучи.
#[derive(Clone, Copy, Debug)]
pub struct HeapStats {
    pub bump_used: usize,
    pub bump_size: usize,
    pub mapped: u64,
    pub used: usize,
    pub free_blocks: usize,
    pub largest_free: usize,
    pub allocs: u64,
    pub frees: u64,
    pub reallocs_in_place: u64,
}

#[inline]
fn round16(size: usize) -> usize {
    (size.max(MIN_BLOCK) + 15) & !15
}

fn bump_base() -> usize {
    BUMP_ARENA.get() as usize
}

fn in_bump(ptr: *mut u8) -> bool {
    let p = ptr as usize;
    p >= bump_base() && p < bump_base() + BUMP_SIZE
}

impl Heap {
    fn bump_alloc(&mut self, layout: Layout) -> *mut u8 {
        let base = bump_base();
        let start = align_up((base + self.bump_next) as u64, layout.align() as u64) as usize;
        let end = start + layout.size();
        if end > base + BUMP_SIZE {
            return null_mut();
        }
        self.bump_next = end - base;
        self.bump_allocs += 1;
        start as *mut u8
    }

    /// Первый подходящий блок с учётом выравнивания.
    fn list_alloc(&mut self, size: usize, align: usize) -> *mut u8 {
        let size = round16(size);
        let align = align.max(16);
        let mut prev: *mut FreeBlock = null_mut();
        let mut cur = self.head;
        // SAFETY: все блоки списка лежат в отображённой памяти кучи и принадлежат
        // аллокатору; замок HEAP удерживается вызывающим.
        unsafe {
            while !cur.is_null() {
                let start = cur as usize;
                let end = start + (*cur).size;
                let next = (*cur).next;
                let mut aligned = align_up(start as u64, align as u64) as usize;
                if aligned != start && aligned - start < MIN_BLOCK {
                    aligned = align_up((start + MIN_BLOCK) as u64, align as u64) as usize;
                }
                if aligned + size <= end {
                    let front = aligned - start;
                    let back = end - (aligned + size);
                    let mut link = next;
                    if back >= MIN_BLOCK {
                        let tail = (aligned + size) as *mut FreeBlock;
                        (*tail).size = back;
                        (*tail).next = next;
                        link = tail;
                    }
                    if front >= MIN_BLOCK {
                        (*cur).size = front;
                        (*cur).next = link;
                    } else if prev.is_null() {
                        self.head = link;
                    } else {
                        (*prev).next = link;
                    }
                    self.used += size;
                    self.allocs += 1;
                    return aligned as *mut u8;
                }
                prev = cur;
                cur = next;
            }
        }
        null_mut()
    }

    /// Возвращает блок в список (с проверкой на двойное освобождение и слиянием).
    fn list_free(&mut self, ptr: usize, size: usize) {
        let size = round16(size);
        // SAFETY: блок [ptr, ptr + size) был выдан этим аллокатором; список
        // упорядочен по адресу; замок HEAP удерживается.
        unsafe {
            let mut prev: *mut FreeBlock = null_mut();
            let mut cur = self.head;
            while !cur.is_null() && (cur as usize) < ptr {
                prev = cur;
                cur = (*cur).next;
            }
            if !prev.is_null() && prev as usize + (*prev).size > ptr {
                panic!("heap: double free or corruption at {:#x}", ptr);
            }
            if !cur.is_null() && ptr + size > cur as usize {
                panic!("heap: double free or corruption at {:#x}", ptr);
            }
            let block = ptr as *mut FreeBlock;
            (*block).size = size;
            (*block).next = cur;
            if prev.is_null() {
                self.head = block;
            } else {
                (*prev).next = block;
            }
            if !cur.is_null() && ptr + size == cur as usize {
                (*block).size += (*cur).size;
                (*block).next = (*cur).next;
            }
            if !prev.is_null() && prev as usize + (*prev).size == ptr {
                (*prev).size += (*block).size;
                (*prev).next = (*block).next;
            }
        }
        self.used -= size;
        self.frees += 1;
    }

    /// Изменение размера на месте. Возвращает false, если нужен перенос.
    fn list_realloc_in_place(&mut self, ptr: usize, old_size: usize, new_size: usize) -> bool {
        let old = round16(old_size);
        let new = round16(new_size);
        if new <= old {
            if old - new >= MIN_BLOCK {
                self.list_free(ptr + new, old - new);
                self.frees -= 1;
            }
            self.reallocs_in_place += 1;
            return true;
        }
        let need = new - old;
        let target = ptr + old;
        // SAFETY: обход списка свободных блоков под замком HEAP.
        unsafe {
            let mut prev: *mut FreeBlock = null_mut();
            let mut cur = self.head;
            while !cur.is_null() && (cur as usize) < target {
                prev = cur;
                cur = (*cur).next;
            }
            if cur.is_null() || cur as usize != target || (*cur).size < need {
                return false;
            }
            let remaining = (*cur).size - need;
            let link = if remaining >= MIN_BLOCK {
                let rest = (target + need) as *mut FreeBlock;
                (*rest).size = remaining;
                (*rest).next = (*cur).next;
                rest
            } else {
                (*cur).next
            };
            if prev.is_null() {
                self.head = link;
            } else {
                (*prev).next = link;
            }
        }
        self.used += need;
        self.reallocs_in_place += 1;
        true
    }

    fn allocate_list(&mut self, layout: Layout) -> *mut u8 {
        let ptr = self.list_alloc(layout.size(), layout.align());
        if !ptr.is_null() {
            return ptr;
        }
        if self.grow(layout.size() + layout.align() + MIN_BLOCK) {
            return self.list_alloc(layout.size(), layout.align());
        }
        null_mut()
    }

    /// Расширяет регион кучи минимум на `min_bytes`.
    fn grow(&mut self, min_bytes: usize) -> bool {
        let bytes = align_up((min_bytes as u64).max(HEAP_GROW_MIN), PAGE_SIZE);
        if self.end + bytes > HEAP_START + HEAP_MAX {
            return false;
        }
        let start = self.end;
        let mut mapped = 0u64;
        while mapped < bytes {
            let Some(phys) = frame::alloc() else { break };
            let flags = paging::flags::WRITABLE | paging::flags::GLOBAL | paging::nx();
            if paging::kernel_map(start + mapped, phys, flags).is_err() {
                frame::free(phys);
                break;
            }
            mapped += PAGE_SIZE;
        }
        if mapped == 0 {
            return false;
        }
        self.end += mapped;
        // Новая память попадает в список как «освобождённый» блок (с слиянием).
        self.used += mapped as usize;
        self.list_free(start as usize, mapped as usize);
        self.frees -= 1;
        true
    }
}

/// Глобальный аллокатор ядра.
pub struct KernelAllocator;

// SAFETY: реализация соблюдает контракт GlobalAlloc: возвращает выровненные
// неперекрывающиеся блоки не меньше запрошенного размера или null; все
// операции сериализованы замком HEAP.
unsafe impl GlobalAlloc for KernelAllocator {
    // SAFETY: `layout` валиден (контракт GlobalAlloc); блоки возвращаются из
    // bump-области или free-list, все операции под замком HEAP — блоки не
    // пересекаются, null при нехватке памяти.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut heap = HEAP.lock();
        if !heap.free_list_ready {
            return heap.bump_alloc(layout);
        }
        heap.allocate_list(layout)
    }

    // SAFETY: блок принадлежит аллокатору и больше не используется вызывающим;
    // ссылка на следующий свободный блок вставляется в начало (free-list).
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if in_bump(ptr) {
            return;
        }
        HEAP.lock().list_free(ptr as usize, layout.size());
    }

    // SAFETY: `ptr` выделен этим аллокатором с `layout` (контракт realloc);
    // новый блок берётся у того же alloc, копирование — в пределах min(size, new_size).
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !in_bump(ptr) && HEAP.lock().list_realloc_in_place(ptr as usize, layout.size(), new_size) {
            return ptr;
        }
        // SAFETY: контракт realloc гарантирует корректный layout с тем же выравниванием.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: new_layout ненулевого размера (контракт realloc).
        let new_ptr = unsafe { self.alloc(new_layout) };
        if !new_ptr.is_null() {
            // SAFETY: обе области валидны, не перекрываются (новый блок только что выделен).
            unsafe {
                core::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}

static ALLOCATOR: KernelAllocator = KernelAllocator;

/// Переключает кучу с bump-арены на free-list (после включения таблиц ядра).
pub fn init() {
    let mut heap = HEAP.lock();
    heap.free_list_ready = true;
    assert!(heap.grow(HEAP_INITIAL as usize), "cannot map the initial kernel heap");
}

/// Статистика кучи.
pub fn stats() -> HeapStats {
    let heap = HEAP.lock();
    let mut free_blocks = 0;
    let mut largest = 0;
    let mut cur = heap.head;
    // SAFETY: обход списка под замком.
    unsafe {
        while !cur.is_null() {
            free_blocks += 1;
            largest = largest.max((*cur).size);
            cur = (*cur).next;
        }
    }
    HeapStats {
        bump_used: heap.bump_next,
        bump_size: BUMP_SIZE,
        mapped: heap.end - HEAP_START,
        used: heap.used,
        free_blocks,
        largest_free: largest,
        allocs: heap.allocs,
        frees: heap.frees,
        reallocs_in_place: heap.reallocs_in_place,
    }
}

/// Только ограниченные блоки самопроверки. Все успешно выделенные
/// адреса записываются до проверки, освобождаются и при ранней ошибке.
struct TestBlocks<'a> {
    heap: &'a mut Heap,
    blocks: [Option<(*mut u8, Layout)>; 6],
}

impl TestBlocks<'_> {
    fn allocate(&mut self, index: usize, layout: Layout) -> Result<*mut u8, &'static str> {
        let ptr = self.heap.allocate_list(layout);
        if ptr.is_null() {
            return Err("aligned allocation failed");
        }
        self.blocks[index] = Some((ptr, layout));
        if (ptr as usize) % layout.align() != 0 {
            return Err("aligned allocation failed");
        }
        Ok(ptr)
    }

    fn resize(&mut self, index: usize, size: usize) -> Result<*mut u8, &'static str> {
        let (old, layout) = self.blocks[index].ok_or("realloc without a block")?;
        let new_layout = Layout::from_size_align(size, layout.align()).map_err(|_| "layout")?;
        if self.heap.list_realloc_in_place(old as usize, layout.size(), size) {
            self.blocks[index] = Some((old, new_layout));
            return Ok(old);
        }

        let new = self.heap.allocate_list(new_layout);
        if new.is_null() {
            return Err("realloc allocation failed");
        }
        // SAFETY: оба блока выданы тем же HEAP, не пересекаются и доступны
        // до frees; копируем только общую длину обоих Layout.
        unsafe { core::ptr::copy_nonoverlapping(old, new, layout.size().min(size)) };
        self.heap.list_free(old as usize, layout.size());
        self.blocks[index] = Some((new, new_layout));
        Ok(new)
    }
}

impl Drop for TestBlocks<'_> {
    fn drop(&mut self) {
        for (ptr, layout) in self.blocks.iter_mut().filter_map(Option::take).skip(1) {
            self.heap.list_free(ptr as usize, layout.size());
        }
    }
}

fn check_test_blocks(heap: &mut Heap) -> Result<(), &'static str> {
    let mut test = TestBlocks { heap, blocks: [None; 6] };
    for (i, align) in [16usize, 64, 256, 4096, 32, 128].into_iter().enumerate() {
        let layout = Layout::from_size_align(100 + i * 77, align).map_err(|_| "layout")?;
        let ptr = test.allocate(i, layout)?;
        // SAFETY: allocate вернул живой блок длины layout.size().
        unsafe { core::ptr::write_bytes(ptr, i as u8 + 1, layout.size()) };
    }
    let grown = test.resize(0, 5000)?;
    // SAFETY: живой блок после grow не меньше 5000 байт, первые 100
    // байт были заполнены и принадлежат самопроверке.
    if unsafe { *grown != 1 || *grown.add(99) != 1 } {
        return Err("realloc lost data");
    }
    if test.resize(0, 40)? != grown {
        return Err("in-place shrink moved the block");
    }
    Ok(())
}

fn self_test_heap(heap: &mut Heap) -> Result<(), &'static str> {
    if !heap.free_list_ready {
        return Err("heap free list not ready");
    }
    let before = heap.used;
    let result = check_test_blocks(heap);
    // Drop вернул принадлежащие тесту блоки, включая все ветви ошибок.
    // Снимки сравниваются под одним HEAP: чужая задача не может ни
    // сымитировать утечку, ни компенсировать её освобождением своего блока.
    if heap.used != before {
        return Err("memory leak in self-test");
    }
    result
}

/// Самопроверка: выравнивания, realloc на месте и с переносом, возврат памяти.
/// Держит замок только для этой короткой серии заранее ограниченных операций.
pub fn self_test() -> Result<(), &'static str> {
    self_test_heap(&mut HEAP.lock())
}
#[cfg(test)]
mod host_cases {
    use super::*;
    use std::sync::Mutex;

    #[repr(align(4096))]
    struct Arena([u8; 16384]);

    fn with_heap(size: usize, run: impl FnOnce(Heap)) {
        let mut arena = Box::new(Arena([0; 16384]));
        let mut heap = Heap {
            free_list_ready: true,
            bump_next: 0,
            bump_allocs: 0,
            head: null_mut(),
            end: HEAP_START + HEAP_MAX,
            used: size,
            allocs: 0,
            frees: 0,
            reallocs_in_place: 0,
        };
        heap.list_free(arena.0.as_mut_ptr() as usize, size);
        run(heap);
        std::hint::black_box(&mut arena);
    }

    #[test]
    fn exact_business_self_test_restores_heap_and_coalesces() {
        with_heap(16384, |mut heap| {
            let head = heap.head;
            let uses = heap.used;
            assert_eq!(self_test_heap(&mut heap), Ok(()));
            assert_eq!(heap.used, uses);
            assert_eq!(heap.head, head);
            // SAFETY: head points into our still-live arena.
            assert_eq!(unsafe { (*heap.head).size }, 16384);
            assert!(heap.reallocs_in_place > 0);
            assert_eq!(self_test_heap(&mut heap), Ok(()));
        });
    }

    #[test]
    fn partial_setup_and_moving_realloc_failure_release_every_block() {
        for (capacity, expected) in [(1024, "aligned allocation failed"), (6144, "realloc allocation failed")] {
            with_heap(capacity, |mut heap| {
                assert_eq!(self_test_heap(&mut heap), Err(expected));
                assert!(heap.allocs > 0);
                assert_eq!(heap.used, 0);
                assert_eq!(heap.frees, heap.allocs + 1);
            });
        }
    }

    #[test]
    fn another_cpu_can_fool_old_snapshots_but_not_guarded_self_test() {
        with_heap(16384, |heap| {
            let shared = Mutex::new(heap);
            let before = shared.lock().unwrap().used;
            let layout = Layout::from_size_align(112, 16).unwrap();
            let other = std::thread::scope(|scope| {
                scope.spawn(|| shared.lock().unwrap().allocate_list(layout) as usize).join().unwrap()
            });
            assert_ne!(other, 0);
            let mut guard = shared.lock().unwrap();
            let before_test = guard.used;
            // Another thread cannot change the measured global state while the real test runs.
            std::thread::scope(|scope| {
                assert!(scope.spawn(|| shared.try_lock().is_err()).join().unwrap());
                assert_eq!(self_test_heap(&mut guard), Ok(()));
            });
            assert_eq!(guard.used, before_test);
            assert_ne!(guard.used, before);  // Old guard reports "leak" on balanced test.
            let own_leak = guard.allocate_list(layout);
            assert!(!own_leak.is_null());
            guard.list_free(other, layout.size());
            assert_eq!(guard.used, before_test); // An equal external free hides a real leak in old snapshots.
            guard.list_free(own_leak as usize, layout.size());
            assert_eq!(guard.used, before);
        });
    }
}
