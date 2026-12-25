//! WP13.3: хост-тесты AML-парсера/интерпретатора на синтетических байтах.
//! Модуль ядра включается напрямую: тот же код, что в госте.

#[allow(dead_code)]
#[path = "../kernel/src/acpi/aml.rs"]
mod aml;

use aml::{Namespace, ObjectKind, Value};

fn pkg_len(total: usize) -> Vec<u8> {
    // total включает байты самого pkg-length.
    if total < 64 {
        vec![total as u8]
    } else if total < 0x1000 {
        vec![0x40 | ((total & 0x0F) as u8), (total >> 4) as u8]
    } else {
        vec![0x80 | ((total & 0x0F) as u8), (total >> 4) as u8, (total >> 12) as u8]
    }
}

fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    // PkgLength считается от байта после опкода.
    let mut len = body.len() + 1;
    loop {
        let enc = pkg_len(len);
        if enc.len() + body.len() == len {
            let mut out = op.to_vec();
            out.extend(enc);
            out.extend(body);
            return out;
        }
        len = pkg_len(len).len() + body.len();
    }
}

fn seg(name: &str) -> Vec<u8> {
    assert_eq!(name.len(), 4);
    name.as_bytes().to_vec()
}

fn name_op(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08];
    out.extend(name);
    out.extend(value);
    out
}

fn byte_const(v: u8) -> Vec<u8> {
    vec![0x0A, v]
}

fn package(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![items.len() as u8];
    for item in items {
        body.extend(item);
    }
    pkg(&[0x12], &body)
}

fn method(name: &str, args: u8, body: &[u8]) -> Vec<u8> {
    let mut inner = seg(name);
    inner.push(args);
    inner.extend(body);
    pkg(&[0x14], &inner)
}

fn scope(name: &[u8], body: &[u8]) -> Vec<u8> {
    let mut inner = name.to_vec();
    inner.extend(body);
    pkg(&[0x10], &inner)
}

fn device(name: &str, body: &[u8]) -> Vec<u8> {
    let mut inner = seg(name);
    inner.extend(body);
    pkg(&[0x5B, 0x82], &inner)
}

#[test]
fn s5_package_from_namespace_not_byte_scan() {
    // Декой: строка с байтами _S5_ и вложенный _S5_ в устройстве не должны
    // подменять корневой пакет.
    let mut aml_bytes = Vec::new();
    aml_bytes.extend(name_op(&seg("FAKE"), &[0x0D, b'_', b'S', b'5', b'_', 0x12, 0]));
    let mut sb_body = device("DEV0", &name_op(&seg("_S5_"), &package(&[byte_const(7), byte_const(7)])));
    let _ = &mut sb_body;
    aml_bytes.extend(scope(&seg("_SB_"), &sb_body));
    aml_bytes.extend(name_op(&seg("_S5_"), &package(&[byte_const(5), byte_const(0)])));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    assert_eq!(ns.s5_sleep_types(), Some((5 << 10, 0)));
    assert!(ns.lookup("\\_SB_.DEV0._S5_").is_some());
}

#[test]
fn s5_rejects_out_of_range() {
    let aml_bytes = name_op(&seg("_S5_"), &package(&[byte_const(9), byte_const(0)]));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    assert_eq!(ns.s5_sleep_types(), None);
}

#[test]
fn scope_device_method_region_field() {
    // Scope(\_SB_) { Device(PCI0) { OperationRegion(PMIO, SystemIO, 0x600, 0x40)
    //   Field(PMIO, ByteAcc, NoLock, Preserve) { Offset(0x18), S3PT, 8, FLD1, 4, FLD2, 4 }
    //   Method(_PTS, 1) { Return(Arg0) } } }
    let mut region = vec![0x5B, 0x80];
    region.extend(seg("PMIO"));
    region.push(1); // SystemIO
    region.extend([0x0B, 0x00, 0x06]); // WordConst 0x600
    region.extend(byte_const(0x40));
    let mut field_body = seg("PMIO");
    field_body.push(0x01); // ByteAcc
    field_body.extend([0x00, 0x18]); // reserved 0x18 bits
    field_body.extend(seg("S3PT"));
    field_body.push(8);
    field_body.extend(seg("FLD1"));
    field_body.push(4);
    field_body.extend(seg("FLD2"));
    field_body.push(4);
    let field = pkg(&[0x5B, 0x81], &field_body);
    let pts = method("_PTS", 1, &[0xA4, 0x68]); // Return(Arg0)
    let mut dev_body = region;
    dev_body.extend(field);
    dev_body.extend(pts);
    let mut root_name = vec![0x5C];
    root_name.extend(seg("_SB_"));
    let aml_bytes = scope(&root_name, &device("PCI0", &dev_body));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    match &ns.lookup("\\_SB_.PCI0.PMIO").expect("region").kind {
        ObjectKind::Region { space, offset, length } => {
            assert_eq!((*space, *offset, *length), (1, 0x600, 0x40));
        }
        other => panic!("region kind: {other:?}"),
    }
    match &ns.lookup("\\_SB_.PCI0.S3PT").expect("field").kind {
        ObjectKind::Field { region, bit_offset, bit_width, access } => {
            assert_eq!(region, "\\_SB_.PCI0.PMIO");
            // PkgLength в FieldList — число бит: reserved здесь 24 бита
            // (ASL Offset(0x18) компилятор закодировал бы как 192 бита).
            assert_eq!((*bit_offset, *bit_width, *access), (24, 8, 1));
        }
        other => panic!("field kind: {other:?}"),
    }
    match &ns.lookup("\\_SB_.PCI0.FLD2").expect("field2").kind {
        ObjectKind::Field { bit_offset, bit_width, .. } => {
            assert_eq!((*bit_offset, *bit_width), (24 + 8 + 4, 4));
        }
        other => panic!("field2 kind: {other:?}"),
    }
    match &ns.lookup("\\_SB_.PCI0._PTS").expect("method").kind {
        ObjectKind::Method { arg_count, .. } => assert_eq!(*arg_count, 1),
        other => panic!("method kind: {other:?}"),
    }
}

#[test]
fn external_alias_and_second_table() {
    let mut dsdt = Vec::new();
    dsdt.extend([0x15]); // External(\_SB_.PCI0, DeviceObj, 0)
    dsdt.push(0x5C);
    dsdt.push(0x2E);
    dsdt.extend(seg("_SB_"));
    dsdt.extend(seg("PCI0"));
    dsdt.extend([6, 0]);
    dsdt.extend(name_op(&seg("VAL0"), &byte_const(42)));
    // Alias(VAL0, VAL1)
    dsdt.push(0x06);
    dsdt.extend(seg("VAL0"));
    dsdt.extend(seg("VAL1"));
    let mut ns = Namespace::new();
    ns.load_table(&dsdt).expect("dsdt");
    assert!(matches!(ns.lookup("\\_SB_.PCI0").map(|o| &o.kind),
        Some(ObjectKind::External { .. })));
    assert!(matches!(ns.lookup("\\VAL1").map(|o| &o.kind),
        Some(ObjectKind::Alias(p)) if p == "\\VAL0"));
    // SSDT добавляет объект в тот же namespace.
    let ssdt = scope(&seg("_SB_"), &name_op(&seg("SSDT"), &byte_const(1)));
    ns.load_table(&ssdt).expect("ssdt");
    assert!(matches!(ns.lookup("\\_SB_.SSDT").map(|o| &o.kind),
        Some(ObjectKind::Integer(1))));
}

#[test]
fn malformed_tables_error_not_panic() {
    // Обрезанный пакет, кривое имя, неизвестный опкод, pkg за родителем.
    let cases: Vec<Vec<u8>> = vec![
        vec![0x10, 0xFF, 0xFF],
        vec![0x08, b'1', b'2', b'3', b'4', 0x00],
        vec![0x77, 0x00, 0x00],
        pkg(&[0x12], &[2, 0x0A]), // пакет обрезан внутри
        vec![0x14, 0x03, b'_', b'P'], // метод обрезан
        vec![0x5B, 0x81, 0x05, b'P', b'M', b'I', b'O'], // field без флагов
    ];
    for case in cases {
        let mut ns = Namespace::new();
        let _ = ns.load_table(&case); // Err допустим, паника — нет
    }
    // Объекты до ошибки сохраняются.
    let mut bytes = name_op(&seg("_S5_"), &package(&[byte_const(5), byte_const(5)]));
    bytes.extend([0x77, 0x00]);
    let mut ns = Namespace::new();
    assert!(ns.load_table(&bytes).is_err());
    assert_eq!(ns.s5_sleep_types(), Some((5 << 10, 5 << 10)));
    assert_eq!(ns.parse_errors, 1);
}

#[test]
fn random_bytes_never_panic() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2000 {
        let len = (next() % 256) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let mut ns = Namespace::new();
        let _ = ns.load_table(&bytes);
        let _ = ns.s5_sleep_types();
    }
}

#[test]
fn package_values_nested() {
    let inner = package(&[byte_const(1), vec![0x0D, b'h', b'i', 0]]);
    let aml_bytes = name_op(&seg("PKG0"), &package(&[inner, byte_const(3)]));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    match &ns.lookup("\\PKG0").expect("pkg").kind {
        ObjectKind::Package(items) => {
            assert_eq!(items.len(), 2);
            assert_eq!(items[1], Value::Integer(3));
            match &items[0] {
                Value::Package(inner) => {
                    assert_eq!(inner[0], Value::Integer(1));
                    assert_eq!(inner[1], Value::String(b"hi".to_vec()));
                }
                other => panic!("inner: {other:?}"),
            }
        }
        other => panic!("kind: {other:?}"),
    }
}

// --- WP13.3.2: интерпретатор ---

struct MockIo {
    writes: Vec<(u8, u64, u32, u64)>,
    regs: std::collections::HashMap<(u8, u64), u64>,
    // Модель пары index/data регистров (WP13.3.4 IndexField): запись
    // в index_addr выбирает ячейку backing, data_addr её читает/пишет.
    index_addr: Option<u64>,
    data_addr: Option<u64>,
    index_sel: u64,
    backing: std::collections::HashMap<u64, u64>,
}

impl MockIo {
    fn new() -> Self {
        MockIo {
            writes: Vec::new(),
            regs: std::collections::HashMap::new(),
            index_addr: None,
            data_addr: None,
            index_sel: 0,
            backing: std::collections::HashMap::new(),
        }
    }
}

impl aml::RegionIo for MockIo {
    fn read(&mut self, space: u8, address: u64, _width: u32) -> Result<u64, aml::ExecError> {
        if self.data_addr == Some(address) {
            return Ok(*self.backing.get(&self.index_sel).unwrap_or(&0));
        }
        Ok(*self.regs.get(&(space, address)).unwrap_or(&0))
    }
    fn write(&mut self, space: u8, address: u64, width: u32, value: u64) -> Result<(), aml::ExecError> {
        self.writes.push((space, address, width, value));
        if self.index_addr == Some(address) {
            self.index_sel = value;
        } else if self.data_addr == Some(address) {
            self.backing.insert(self.index_sel, value);
        } else {
            self.regs.insert((space, address), value);
        }
        Ok(())
    }
}

fn if_op(pred: &[u8], body: &[u8]) -> Vec<u8> {
    let mut inner = pred.to_vec();
    inner.extend(body);
    pkg(&[0xA0], &inner)
}

fn else_op(body: &[u8]) -> Vec<u8> {
    pkg(&[0xA1], body)
}

#[test]
fn pts_writes_systemio_field() {
    // OperationRegion(PMIO, SystemIO, 0xB000, 0x40)
    // Field(PMIO, ByteAcc) { Offset(0x18*8 бит), S3PT, 8 }
    // Method(_PTS, 1) { If (LEqual(Arg0, 5)) { Store(0x5A, S3PT) } Else { Store(1, S3PT) } }
    let mut region = vec![0x5B, 0x80];
    region.extend(seg("PMIO"));
    region.push(1);
    region.extend([0x0B, 0x00, 0xB0]);
    region.extend(byte_const(0x40));
    let mut field_body = seg("PMIO");
    field_body.push(0x01);
    field_body.extend([0x00, 0x40, 0x0C]); // reserved 192 бита (pkglen: 0x40, 192>>4=12)
    field_body.extend(seg("S3PT"));
    field_body.push(8);
    let field = pkg(&[0x5B, 0x81], &field_body);
    let mut store5 = vec![0x70];
    store5.extend(byte_const(0x5A));
    store5.extend(seg("S3PT"));
    let mut store1 = vec![0x70];
    store1.extend(byte_const(1));
    store1.extend(seg("S3PT"));
    let mut pred = vec![0x93, 0x68];
    pred.extend(byte_const(5));
    let mut body = if_op(&pred, &store5);
    body.extend(else_op(&store1));
    let mut aml_bytes = region;
    aml_bytes.extend(field);
    aml_bytes.extend(method("_PTS", 1, &body));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    ns.call_method("\\_PTS", &[Value::Integer(5)], &mut io).expect("pts5");
    assert_eq!(io.writes, vec![(1, 0xB018, 8, 0x5A)]);
    ns.call_method("\\_PTS", &[Value::Integer(3)], &mut io).expect("pts3");
    assert_eq!(io.writes.last(), Some(&(1, 0xB018, 8, 1)));
}

#[test]
fn interpreter_arithmetic_loops_and_calls() {
    // Method(SUM_, 1) { Store(0, Local0) Store(1, Local1)
    //   While (LLess(Local1, Add(Arg0, 1, Local2))) {
    //     Add(Local0, Local1, Local0) Increment(Local1) }
    //   Return(Local0) }
    // Method(MAIN, 0) { Return(SUM_(10)) }
    let mut body = Vec::new();
    body.extend([0x70, 0x00, 0x60]); // Store(0, Local0)
    body.extend([0x70, 0x01, 0x61]); // Store(1, Local1)
    let mut pred = vec![0x95, 0x61, 0x72, 0x68, 0x01, 0x62]; // LLess(Local1, Add(Arg0,1,Local2))
    let _ = &mut pred;
    let mut loop_body = vec![0x72, 0x60, 0x61, 0x60]; // Add(Local0,Local1,Local0)
    loop_body.extend([0x75, 0x61]); // Increment(Local1)
    let mut while_inner = pred;
    while_inner.extend(loop_body);
    body.extend(pkg(&[0xA2], &while_inner));
    body.extend([0xA4, 0x60]); // Return(Local0)
    let mut aml_bytes = method("SUM_", 1, &body);
    let mut main_body = vec![0xA4];
    main_body.extend(seg("SUM_"));
    main_body.extend(byte_const(10));
    aml_bytes.extend(method("MAIN", 0, &main_body));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    assert_eq!(ns.call_method("\\MAIN", &[], &mut io).expect("main"), Value::Integer(55));
}

#[test]
fn interpreter_store_to_name_and_field_rmw() {
    // Name(CNT0, 0) Method(BUMP, 0) { Increment(CNT0) Return(CNT0) }
    // Поле 4 бита со сдвигом 4 в байте: RMW сохраняет соседний ниббл.
    let mut aml_bytes = name_op(&seg("CNT0"), &[0x00]);
    let mut body = seg("CNT0");
    body.insert(0, 0x75);
    body.extend([0xA4]);
    body.extend(seg("CNT0"));
    aml_bytes.extend(method("BUMP", 0, &body));
    let mut region = vec![0x5B, 0x80];
    region.extend(seg("PMIO"));
    region.push(1);
    region.extend([0x0B, 0x00, 0xB0]);
    region.extend(byte_const(0x40));
    aml_bytes.extend(region);
    let mut field_body = seg("PMIO");
    field_body.push(0x01);
    field_body.extend([0x00, 4]); // reserved 4 бита
    field_body.extend(seg("NIBL"));
    field_body.push(4);
    aml_bytes.extend(pkg(&[0x5B, 0x81], &field_body));
    let mut store = vec![0x70];
    store.extend(byte_const(0xA));
    store.extend(seg("NIBL"));
    aml_bytes.extend(method("SETN", 0, &store));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    io.regs.insert((1, 0xB000), 0x05);
    assert_eq!(ns.call_method("\\BUMP", &[], &mut io).expect("bump"), Value::Integer(1));
    assert_eq!(ns.call_method("\\BUMP", &[], &mut io).expect("bump2"), Value::Integer(2));
    ns.call_method("\\SETN", &[], &mut io).expect("setn");
    assert_eq!(io.writes.last(), Some(&(1, 0xB000, 8, 0xA5)));
}

#[test]
fn interpreter_refuses_unsupported_and_loops() {
    // Неподдерживаемый опкод Match (0x89) — отказ, не паника.
    let aml_bytes = method("BAD0", 0, &[0x89, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    assert!(ns.call_method("\\BAD0", &[], &mut io).is_err());
    // Бесконечный While упирается в бюджет шагов.
    let loop_body = pkg(&[0xA2], &[0x01, 0xA3]); // While(One) { Noop }
    let aml_bytes = method("LOOP", 0, &loop_body);
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let err = ns.call_method("\\LOOP", &[], &mut io).expect_err("budget");
    assert_eq!(err.reason, "AML step budget exceeded");
    // Деление на ноль — отказ.
    let aml_bytes = method("DIV0", 0, &[0x78, 0x01, 0x00, 0x60, 0x61]);
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    assert!(ns.call_method("\\DIV0", &[], &mut io).is_err());
    // Несуществующий метод — отказ.
    assert!(ns.call_method("\\NOPE", &[], &mut io).is_err());
}

// --- WP13.3.4: IndexField/BankField исполнение ---

fn region_op(name: &str, space: u8, offset: u16, len: u8) -> Vec<u8> {
    let mut out = vec![0x5B, 0x80];
    out.extend(seg(name));
    out.push(space);
    out.extend([0x0B, (offset & 0xFF) as u8, (offset >> 8) as u8]);
    out.extend(byte_const(len));
    out
}

#[test]
fn index_field_read_write_and_rmw() {
    // OperationRegion(PMIO, SystemIO, 0xB000, 0x40)
    // Field(PMIO, ByteAcc) { INDX, 8, DATA, 8 }
    // IndexField(INDX, DATA, ByteAcc) { Offset(2), VAL0, 8, NIB0, 4, NIB1, 4 }
    // Method(SETI) { Store(0x5A, VAL0) } Method(GETI) { Return(VAL0) }
    // Method(SETN) { Store(0xA, NIB1) }
    let mut aml_bytes = region_op("PMIO", 1, 0xB000, 0x40);
    let mut field_body = seg("PMIO");
    field_body.push(0x01);
    field_body.extend(seg("INDX"));
    field_body.push(8);
    field_body.extend(seg("DATA"));
    field_body.push(8);
    aml_bytes.extend(pkg(&[0x5B, 0x81], &field_body));
    let mut index_body = seg("INDX");
    index_body.extend(seg("DATA"));
    index_body.push(0x01); // ByteAcc
    index_body.extend([0x00, 16]); // reserved 16 бит = Offset(2)
    index_body.extend(seg("VAL0"));
    index_body.push(8);
    index_body.extend(seg("NIB0"));
    index_body.push(4);
    index_body.extend(seg("NIB1"));
    index_body.push(4);
    aml_bytes.extend(pkg(&[0x5B, 0x86], &index_body));
    let mut store = vec![0x70];
    store.extend(byte_const(0x5A));
    store.extend(seg("VAL0"));
    aml_bytes.extend(method("SETI", 0, &store));
    let mut get = vec![0xA4];
    get.extend(seg("VAL0"));
    aml_bytes.extend(method("GETI", 0, &get));
    let mut storen = vec![0x70];
    storen.extend(byte_const(0xA));
    storen.extend(seg("NIB1"));
    aml_bytes.extend(method("SETN", 0, &storen));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    match &ns.lookup("\\VAL0").expect("index field").kind {
        ObjectKind::IndexField { index, data, bit_offset, bit_width, access } => {
            assert_eq!((index.as_str(), data.as_str()), ("\\INDX", "\\DATA"));
            assert_eq!((*bit_offset, *bit_width, *access), (16, 8, 1));
        }
        other => panic!("index field kind: {other:?}"),
    }
    let mut io = MockIo::new();
    io.index_addr = Some(0xB000);
    io.data_addr = Some(0xB001);
    ns.call_method("\\SETI", &[], &mut io).expect("seti");
    // Сначала index=2, затем data=0x5A.
    assert_eq!(io.writes, vec![(1, 0xB000, 8, 2), (1, 0xB001, 8, 0x5A)]);
    assert_eq!(io.backing.get(&2), Some(&0x5A));
    assert_eq!(ns.call_method("\\GETI", &[], &mut io).expect("geti"), Value::Integer(0x5A));
    // NIB1 — старший ниббл байта 3: RMW сохраняет младший.
    io.backing.insert(3, 0x05);
    ns.call_method("\\SETN", &[], &mut io).expect("setn");
    assert_eq!(io.backing.get(&3), Some(&0xA5));
}

#[test]
fn bank_field_selects_bank_then_accesses() {
    // OperationRegion(BKIO, SystemIO, 0xC000, 0x40)
    // Field(BKIO, ByteAcc) { Offset(0x10), BANK, 8 }
    // BankField(BKIO, BANK, 3, ByteAcc) { BVAL, 8 }
    // Method(SETB) { Store(0x77, BVAL) } Method(GETB) { Return(BVAL) }
    let mut aml_bytes = region_op("BKIO", 1, 0xC000, 0x40);
    let mut field_body = seg("BKIO");
    field_body.push(0x01);
    field_body.extend([0x00, 0x40, 0x08]); // reserved 128 бит = Offset(0x10)
    field_body.extend(seg("BANK"));
    field_body.push(8);
    aml_bytes.extend(pkg(&[0x5B, 0x81], &field_body));
    let mut bank_body = seg("BKIO");
    bank_body.extend(seg("BANK"));
    bank_body.extend(byte_const(3));
    bank_body.push(0x01); // ByteAcc
    bank_body.extend(seg("BVAL"));
    bank_body.push(8);
    aml_bytes.extend(pkg(&[0x5B, 0x87], &bank_body));
    let mut store = vec![0x70];
    store.extend(byte_const(0x77));
    store.extend(seg("BVAL"));
    aml_bytes.extend(method("SETB", 0, &store));
    let mut get = vec![0xA4];
    get.extend(seg("BVAL"));
    aml_bytes.extend(method("GETB", 0, &get));
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    match &ns.lookup("\\BVAL").expect("bank field").kind {
        ObjectKind::BankField { region, bank, bank_value, bit_offset, bit_width, access } => {
            assert_eq!((region.as_str(), bank.as_str()), ("\\BKIO", "\\BANK"));
            assert_eq!((*bank_value, *bit_offset, *bit_width, *access), (3, 0, 8, 1));
        }
        other => panic!("bank field kind: {other:?}"),
    }
    let mut io = MockIo::new();
    ns.call_method("\\SETB", &[], &mut io).expect("setb");
    // Сначала выбор банка (BANK по 0xC010 = 3), затем BVAL по 0xC000.
    assert_eq!(io.writes, vec![(1, 0xC010, 8, 3), (1, 0xC000, 8, 0x77)]);
    assert_eq!(ns.call_method("\\GETB", &[], &mut io).expect("getb"), Value::Integer(0x77));
    // Банк перевыбирается перед каждым доступом.
    assert_eq!(io.writes.last(), Some(&(1, 0xC010, 8, 3)));
}

/// Реестр 15.5 строка 9: детерминированный фаззинг AML-парсера.
/// Мутирует валидную таблицу (Scope/Device/Name/Package/Method) с
/// фиксированным сидом; load_table + s5 + lookup не паникуют и не
/// зависают, часть мутаций обязана разбираться успешно.
#[test]
fn fuzz_aml_load_table_no_panic() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0 >> 11
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }
    let mut seed = Vec::new();
    let dev_body = name_op(&seg("_HID"), &[0x0D, b'P', b'N', b'P', b'0', b'C', b'0', b'2', 0]);
    seed.extend(scope(&seg("_SB_"), &device("PCI0", &dev_body)));
    seed.extend(name_op(&seg("_S5_"), &package(&[byte_const(5), byte_const(0)])));
    seed.extend(method("_PTS", 1, &[0xA4, 0x68])); // Return(Arg0)
    let mut clean = Namespace::new();
    clean.load_table(&seed).expect("seed parses");
    assert_eq!(clean.s5_sleep_types(), Some((5 << 10, 0)));

    let iters: u64 = std::env::var("ITER").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000);
    let mut rng = Rng(0x1550_0009_0A11_0001);
    let mut panics = 0u64;
    let mut loaded = 0u64;
    for _ in 0..iters {
        let mut data = seed.clone();
        for _ in 0..1 + rng.below(5) {
            if data.is_empty() {
                data.push(0);
            }
            match rng.below(4) {
                0 => {
                    let i = rng.below(data.len());
                    data[i] ^= 1 << rng.below(8);
                }
                1 => {
                    let i = rng.below(data.len());
                    data[i] = rng.next() as u8;
                }
                2 => {
                    let len = rng.below(data.len());
                    data.truncate(len);
                }
                _ => {
                    let pos = rng.below(data.len() + 1);
                    data.insert(pos, rng.next() as u8);
                }
            }
        }
        let result = std::panic::catch_unwind(|| {
            let mut ns = Namespace::new();
            let ok = ns.load_table(&data).is_ok();
            let _ = ns.s5_sleep_types();
            let _ = ns.lookup("\\_SB_.PCI0._HID");
            let _ = ns.count_kind(|_| true);
            ok
        });
        match result {
            Ok(true) => loaded += 1,
            Ok(false) => {}
            Err(_) => panics += 1,
        }
    }
    eprintln!("fuzz_aml: {iters} iterations, {loaded} loaded");
    assert_eq!(panics, 0, "fuzz_aml: {panics} panics over {iters} iterations");
    assert!(loaded > 0, "fuzz_aml: ни одна мутация не разобралась — фаззер вакуумен");
}
