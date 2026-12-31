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
    // PCI_Config mock (WP13.3.4): журнал (bus, dev, fn, offset, width,
    // value; value=None — чтение) и байтовое config-пространство по BDF.
    pci_log: Vec<(u8, u8, u8, u16, u32, Option<u64>)>,
    pci_space: std::collections::HashMap<(u8, u8, u8), [u8; 256]>,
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
            pci_log: Vec::new(),
            pci_space: std::collections::HashMap::new(),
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
    fn read_pci_config(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
        width: u32,
    ) -> Result<u64, aml::ExecError> {
        if usize::from(offset) + (width / 8) as usize > 256 {
            return Err(aml::ExecError { offset: 0, reason: "mock pci offset past 256" });
        }
        self.pci_log.push((bus, device, function, offset, width, None));
        let space = self.pci_space.entry((bus, device, function)).or_insert([0; 256]);
        let mut value = 0u64;
        for i in 0..(width / 8) as usize {
            value |= u64::from(space[offset as usize + i]) << (8 * i);
        }
        Ok(value)
    }
    fn write_pci_config(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
        width: u32,
        value: u64,
    ) -> Result<(), aml::ExecError> {
        if usize::from(offset) + (width / 8) as usize > 256 {
            return Err(aml::ExecError { offset: 0, reason: "mock pci offset past 256" });
        }
        self.pci_log.push((bus, device, function, offset, width, Some(value)));
        let space = self.pci_space.entry((bus, device, function)).or_insert([0; 256]);
        for i in 0..(width / 8) as usize {
            space[offset as usize + i] = (value >> (8 * i)) as u8;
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
    // Неподдерживаемый опкод LoadTable (0x5B 0x1F) — отказ, не паника.
    // (Match 0x89 поддержан с WP13.3.4, см. match_opcode_search.)
    let aml_bytes = method("BAD0", 0, &[0x5B, 0x1F, 0x00, 0x00, 0x00, 0x00, 0x00]);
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

// --- WP13.3.4 срез: _OSI, PCI_Config, Create*Field, Match,
// --- Store через Index, If верхнего уровня ---

fn str_const(s: &str) -> Vec<u8> {
    let mut out = vec![0x0D];
    out.extend(s.as_bytes());
    out.push(0);
    out
}

fn word_const(v: u16) -> Vec<u8> {
    vec![0x0B, (v & 0xFF) as u8, (v >> 8) as u8]
}

fn dword_const(v: u32) -> Vec<u8> {
    let mut out = vec![0x0C];
    out.extend(v.to_le_bytes());
    out
}

fn buffer_const(bytes: &[u8]) -> Vec<u8> {
    let mut body = byte_const(bytes.len() as u8);
    body.extend(bytes);
    pkg(&[0x11], &body)
}

fn store_op(value: &[u8], target: &[u8]) -> Vec<u8> {
    let mut out = vec![0x70];
    out.extend(value);
    out.extend(target);
    out
}

fn return_op(value: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA4];
    out.extend(value);
    out
}

#[test]
fn osi_builtin_windows_and_unknown() {
    // External(\_OSI, MethodObj, 1) не заменяет встроенный метод;
    // Method(_OSI) прошивки — тоже.
    let mut aml_bytes = vec![0x15, 0x5C];
    aml_bytes.extend(seg("_OSI"));
    aml_bytes.extend([8, 1]);
    aml_bytes.extend(method("_OSI", 1, &return_op(&[0x00])));
    let osi_call = |s: &str| {
        let mut call = seg("_OSI");
        call.extend(str_const(s));
        call
    };
    aml_bytes.extend(method("CHK0", 0, &return_op(&osi_call("Windows 2015"))));
    aml_bytes.extend(method("CHK1", 0, &return_op(&osi_call("Windows 2022"))));
    aml_bytes.extend(method("CHK2", 0, &return_op(&osi_call("Linux"))));
    // CondRefOf(\_OSI, Local0) -> ссылка в Local0, возврат Ones.
    let mut cond = vec![0x5B, 0x12, 0x5C];
    cond.extend(seg("_OSI"));
    cond.push(0x60);
    let mut chk3 = cond;
    chk3.extend(return_op(&[0x60]));
    aml_bytes.extend(method("CHK3", 0, &chk3));
    let mut ns = Namespace::new();
    assert!(ns.has_method("\\_OSI"));
    ns.load_table(&aml_bytes).expect("parse");
    assert!(matches!(
        ns.lookup("\\_OSI").map(|o| &o.kind),
        Some(ObjectKind::BuiltinMethod { arg_count: 1 })
    ));
    let mut io = MockIo::new();
    assert_eq!(ns.call_method("\\CHK0", &[], &mut io).expect("chk0"), Value::Integer(u64::MAX));
    assert_eq!(ns.call_method("\\CHK1", &[], &mut io).expect("chk1"), Value::Integer(0));
    assert_eq!(ns.call_method("\\CHK2", &[], &mut io).expect("chk2"), Value::Integer(0));
    assert_eq!(
        ns.call_method("\\CHK3", &[], &mut io).expect("chk3"),
        Value::Reference("\\_OSI".to_string())
    );
    // Прямой вызов и отказ на не-строке.
    assert_eq!(
        ns.call_method("\\_OSI", &[Value::String(b"Windows 2009".to_vec())], &mut io)
            .expect("osi direct"),
        Value::Integer(u64::MAX)
    );
    assert!(ns.call_method("\\_OSI", &[Value::Integer(2015)], &mut io).is_err());
}

#[test]
fn pci_config_via_bbn_adr() {
    // Scope(\_SB_) {
    //   Device(PCI0) { Name(_BBN, 2)
    //     Device(LPCB) { Name(_ADR, 0x001F0003)
    //       OperationRegion(PCIC, PCI_Config, 0x40, 0x40)
    //       Field(PCIC, ByteAcc) { CMD0, 8, , 8, HWRD, 16, NIB0, 4, NIB1, 4 }
    //       Method(SETP) { Store(0x5A, CMD0) } Method(GETP) { Return(CMD0) }
    //       Method(SETH) { Store(0x1234, HWRD) } Method(SETN) { Store(0xA, NIB1) } } }
    //   Device(PCI1) { Method(_BBN) { Return(5) }
    //     Device(DEV0) { Name(_ADR, 0x00080000)
    //       OperationRegion(PCID, PCI_Config, 0, 0x10)
    //       Field(PCID, ByteAcc) { VID0, 16 } Method(GETV) { Return(VID0) } } }
    //   Device(PCI2) { Name(_BBN, 7)
    //     OperationRegion(BRGC, PCI_Config, 0, 0x10)
    //     Field(BRGC, ByteAcc) { BCMD, 8 } Method(SETB) { Store(1, BCMD) } }
    //   Device(PCI3) { Device(ORPH) {
    //     OperationRegion(ORPC, PCI_Config, 0, 0x10)
    //     Field(ORPC, ByteAcc) { OCMD, 8 } Method(GETO) { Return(OCMD) } } }
    // }
    let field = |region: &str, fields: &[(&str, u8)]| {
        let mut body = seg(region);
        body.push(0x01); // ByteAcc
        for (name, bits) in fields {
            if name.is_empty() {
                body.extend([0x00, *bits]); // reserved
            } else {
                body.extend(seg(name));
                body.push(*bits);
            }
        }
        pkg(&[0x5B, 0x81], &body)
    };
    let mut lpcb = name_op(&seg("_ADR"), &dword_const(0x001F_0003));
    lpcb.extend(region_op("PCIC", 2, 0x40, 0x40));
    lpcb.extend(field("PCIC", &[("CMD0", 8), ("", 8), ("HWRD", 16), ("NIB0", 4), ("NIB1", 4)]));
    lpcb.extend(method("SETP", 0, &store_op(&byte_const(0x5A), &seg("CMD0"))));
    lpcb.extend(method("GETP", 0, &return_op(&seg("CMD0"))));
    lpcb.extend(method("SETH", 0, &store_op(&word_const(0x1234), &seg("HWRD"))));
    lpcb.extend(method("SETN", 0, &store_op(&byte_const(0xA), &seg("NIB1"))));
    let mut pci0 = name_op(&seg("_BBN"), &byte_const(2));
    pci0.extend(device("LPCB", &lpcb));

    let mut dev0 = name_op(&seg("_ADR"), &dword_const(0x0008_0000));
    dev0.extend(region_op("PCID", 2, 0, 0x10));
    dev0.extend(field("PCID", &[("VID0", 16)]));
    dev0.extend(method("GETV", 0, &return_op(&seg("VID0"))));
    let mut pci1 = method("_BBN", 0, &return_op(&byte_const(5)));
    pci1.extend(device("DEV0", &dev0));

    let mut pci2 = name_op(&seg("_BBN"), &byte_const(7));
    pci2.extend(region_op("BRGC", 2, 0, 0x10));
    pci2.extend(field("BRGC", &[("BCMD", 8)]));
    pci2.extend(method("SETB", 0, &store_op(&byte_const(1), &seg("BCMD"))));

    let mut orph = region_op("ORPC", 2, 0, 0x10);
    orph.extend(field("ORPC", &[("OCMD", 8)]));
    orph.extend(method("GETO", 0, &return_op(&seg("OCMD"))));
    let pci3 = device("ORPH", &orph);

    let mut sb = device("PCI0", &pci0);
    sb.extend(device("PCI1", &pci1));
    sb.extend(device("PCI2", &pci2));
    sb.extend(device("PCI3", &pci3));
    let mut root_name = vec![0x5C];
    root_name.extend(seg("_SB_"));
    let aml_bytes = scope(&root_name, &sb);

    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    io.pci_space.insert((2, 31, 3), {
        let mut space = [0u8; 256];
        space[0x44] = 0x05;
        space
    });
    io.pci_space.insert((5, 8, 0), {
        let mut space = [0u8; 256];
        space[0] = 0x86;
        space[1] = 0x80;
        space
    });
    ns.call_method("\\_SB_.PCI0.LPCB.SETP", &[], &mut io).expect("setp");
    assert_eq!(io.pci_log, vec![(2, 31, 3, 0x40, 8, Some(0x5A))]);
    assert_eq!(
        ns.call_method("\\_SB_.PCI0.LPCB.GETP", &[], &mut io).expect("getp"),
        Value::Integer(0x5A)
    );
    assert_eq!(io.pci_log.last(), Some(&(2, 31, 3, 0x40, 8, None)));
    // HWRD 16 бит при ByteAcc — две байтовые единицы, little-endian.
    io.pci_log.clear();
    ns.call_method("\\_SB_.PCI0.LPCB.SETH", &[], &mut io).expect("seth");
    assert_eq!(
        io.pci_log,
        vec![(2, 31, 3, 0x42, 8, Some(0x34)), (2, 31, 3, 0x43, 8, Some(0x12))]
    );
    // NIB1 — старший ниббл байта 0x44: RMW сохраняет младший.
    ns.call_method("\\_SB_.PCI0.LPCB.SETN", &[], &mut io).expect("setn");
    assert_eq!(io.pci_space[&(2, 31, 3)][0x44], 0xA5);
    // _BBN методом, _ADR устройством 8 функции 0.
    assert_eq!(
        ns.call_method("\\_SB_.PCI1.DEV0.GETV", &[], &mut io).expect("getv"),
        Value::Integer(0x8086)
    );
    // Регион в scope хост-моста без _ADR — устройство моста 0.0, шина _BBN.
    io.pci_log.clear();
    ns.call_method("\\_SB_.PCI2.SETB", &[], &mut io).expect("setb");
    assert_eq!(io.pci_log, vec![(7, 0, 0, 0, 8, Some(1))]);
    // Устройство без _ADR и без _BBN в его scope — отказ, не угадывание.
    let err = ns.call_method("\\_SB_.PCI3.ORPH.GETO", &[], &mut io).expect_err("orphan");
    assert_eq!(err.reason, "PCI_Config region device has no _ADR");

    // _ADR с устройством 32 и _BBN 300 — отказ по диапазону.
    for (bbn, adr) in [(byte_const(0), dword_const(0x0020_0000)), (word_const(300), dword_const(0))] {
        let mut dev = name_op(&seg("_ADR"), &adr);
        dev.extend(region_op("PCIX", 2, 0, 0x10));
        dev.extend(field("PCIX", &[("XCMD", 8)]));
        dev.extend(method("GETX", 0, &return_op(&seg("XCMD"))));
        let mut host = name_op(&seg("_BBN"), &bbn);
        host.extend(device("DEVX", &dev));
        let table = device("PCIX", &host);
        let mut ns = Namespace::new();
        ns.load_table(&table).expect("parse");
        assert!(ns.call_method("\\PCIX.DEVX.GETX", &[], &mut io).is_err());
    }
}

#[test]
fn create_fields_write_back_to_buffer() {
    // Name(BUF0, Buffer { FF FF FF FF }) Name(NUM0, 1)
    // Name(PKG0, Package { Buffer { 0, 0 } })
    // Method(MAKE) { CreateByteField(BUF0, 1, BYT0) Store(0x5A, BYT0)
    //   CreateBitField(BUF0, 0, BIT0) Store(0, BIT0)
    //   CreateField(BUF0, 20, 4, NIBF) Store(0xA, NIBF) Return(BUF0) }
    let mut aml_bytes = name_op(&seg("BUF0"), &buffer_const(&[0xFF, 0xFF, 0xFF, 0xFF]));
    aml_bytes.extend(name_op(&seg("NUM0"), &byte_const(1)));
    aml_bytes.extend(name_op(&seg("PKG0"), &package(&[buffer_const(&[0, 0])])));
    let mut make = vec![0x8C];
    make.extend(seg("BUF0"));
    make.extend(byte_const(1));
    make.extend(seg("BYT0"));
    make.extend(store_op(&byte_const(0x5A), &seg("BYT0")));
    make.push(0x8D);
    make.extend(seg("BUF0"));
    make.push(0x00);
    make.extend(seg("BIT0"));
    make.extend(store_op(&[0x00], &seg("BIT0")));
    make.extend([0x5B, 0x13]);
    make.extend(seg("BUF0"));
    make.extend(byte_const(20));
    make.extend(byte_const(4));
    make.extend(seg("NIBF"));
    make.extend(store_op(&byte_const(0xA), &seg("NIBF")));
    make.extend(return_op(&seg("BUF0")));
    aml_bytes.extend(method("MAKE", 0, &make));
    aml_bytes.extend(method("GETB", 0, &return_op(&seg("BYT0"))));
    aml_bytes.extend(method("GETN", 0, &return_op(&seg("NIBF"))));
    // Источник Local: CreateWordField(Local0, 0, WRD0).
    let mut locl = store_op(&[0x68], &[0x60]); // Store(Arg0, Local0)
    locl.push(0x8B);
    locl.push(0x60);
    locl.extend(byte_const(0));
    locl.extend(seg("WRD0"));
    locl.extend(store_op(&word_const(0x1234), &seg("WRD0")));
    locl.extend(return_op(&[0x60]));
    aml_bytes.extend(method("LOCL", 1, &locl));
    // Источник Arg напрямую: CreateDWordField(Arg0, 0, DWD0).
    let mut argf = vec![0x8A, 0x68];
    argf.extend(byte_const(0));
    argf.extend(seg("DWD0"));
    argf.extend(store_op(&dword_const(0xDEAD_BEEF), &seg("DWD0")));
    argf.extend(return_op(&[0x68]));
    aml_bytes.extend(method("ARGF", 1, &argf));
    // Источник-литерал: detached-копия, поле читается обратно.
    let mut detc = vec![0x8C];
    detc.extend(buffer_const(&[1, 2]));
    detc.extend(byte_const(0));
    detc.extend(seg("DTB0"));
    detc.extend(store_op(&byte_const(9), &seg("DTB0")));
    detc.extend(return_op(&seg("DTB0")));
    aml_bytes.extend(method("DETC", 0, &detc));
    // Источник — элемент пакета: CreateByteField(Index(PKG0, 0), 1, IXB0).
    let mut idxf = vec![0x8C, 0x88];
    idxf.extend(seg("PKG0"));
    idxf.extend(byte_const(0));
    idxf.extend(byte_const(1));
    idxf.extend(seg("IXB0"));
    idxf.extend(store_op(&byte_const(0x77), &seg("IXB0")));
    idxf.extend(return_op(&seg("PKG0")));
    aml_bytes.extend(method("IDXF", 0, &idxf));
    // Отказы: за концом буфера, ширина > 64, источник не буфер.
    let mut badf = vec![0x8C];
    badf.extend(seg("BUF0"));
    badf.extend(byte_const(99));
    badf.extend(seg("BAD0"));
    aml_bytes.extend(method("BADF", 0, &badf));
    let mut badw = vec![0x5B, 0x13];
    badw.extend(seg("BUF0"));
    badw.extend(byte_const(0));
    badw.extend(byte_const(65));
    badw.extend(seg("BAD1"));
    aml_bytes.extend(method("BADW", 0, &badw));
    let mut bads = vec![0x8C];
    bads.extend(seg("NUM0"));
    bads.extend(byte_const(0));
    bads.extend(seg("BAD2"));
    aml_bytes.extend(method("BADS", 0, &bads));

    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    assert_eq!(
        ns.call_method("\\MAKE", &[], &mut io).expect("make"),
        Value::Buffer(vec![0xFE, 0x5A, 0xAF, 0xFF])
    );
    match &ns.lookup("\\BYT0").expect("byte field").kind {
        ObjectKind::BufferField { source, bit_offset, bit_width } => {
            assert_eq!(*source, aml::Place::Name("\\BUF0".to_string()));
            assert_eq!((*bit_offset, *bit_width), (8, 8));
        }
        other => panic!("buffer field kind: {other:?}"),
    }
    assert_eq!(ns.call_method("\\GETB", &[], &mut io).expect("getb"), Value::Integer(0x5A));
    assert_eq!(ns.call_method("\\GETN", &[], &mut io).expect("getn"), Value::Integer(0xA));
    assert_eq!(
        ns.call_method("\\LOCL", &[Value::Buffer(vec![0, 0, 0, 0])], &mut io).expect("locl"),
        Value::Buffer(vec![0x34, 0x12, 0, 0])
    );
    assert_eq!(
        ns.call_method("\\ARGF", &[Value::Buffer(vec![0, 0, 0, 0])], &mut io).expect("argf"),
        Value::Buffer(vec![0xEF, 0xBE, 0xAD, 0xDE])
    );
    assert_eq!(ns.call_method("\\DETC", &[], &mut io).expect("detc"), Value::Integer(9));
    assert_eq!(
        ns.call_method("\\IDXF", &[], &mut io).expect("idxf"),
        Value::Package(vec![Value::Buffer(vec![0, 0x77])])
    );
    // Источник-строка сохраняет тип; поле 12 бит со сдвигом 4.
    let mut extra = name_op(&seg("STR0"), &str_const("abcd"));
    extra.extend(name_op(&seg("BUF1"), &buffer_const(&[0, 0])));
    let mut strf = vec![0x8C];
    strf.extend(seg("STR0"));
    strf.extend(byte_const(0));
    strf.extend(seg("STB0"));
    strf.extend(store_op(&byte_const(0x5A), &seg("STB0")));
    strf.extend(return_op(&seg("STR0")));
    extra.extend(method("STRF", 0, &strf));
    let mut widf = vec![0x5B, 0x13];
    widf.extend(seg("BUF1"));
    widf.extend(byte_const(4));
    widf.extend(byte_const(12));
    widf.extend(seg("WID0"));
    widf.extend(store_op(&word_const(0xABC), &seg("WID0")));
    widf.extend(return_op(&seg("BUF1")));
    extra.extend(method("WIDF", 0, &widf));
    ns.load_table(&extra).expect("parse extra");
    assert_eq!(
        ns.call_method("\\STRF", &[], &mut io).expect("strf"),
        Value::String(b"Zbcd".to_vec())
    );
    assert_eq!(
        ns.call_method("\\WIDF", &[], &mut io).expect("widf"),
        Value::Buffer(vec![0xC0, 0xAB])
    );
    assert!(ns.call_method("\\BADF", &[], &mut io).is_err());
    assert!(ns.call_method("\\BADW", &[], &mut io).is_err());
    assert!(ns.call_method("\\BADS", &[], &mut io).is_err());
}

#[test]
fn match_opcode_search() {
    // Name(PKG0, Package { 10, 20, 30, 20 }) Name(SPKG, Package { "aa", "bb" })
    let mut aml_bytes = name_op(
        &seg("PKG0"),
        &package(&[byte_const(10), byte_const(20), byte_const(30), byte_const(20)]),
    );
    aml_bytes.extend(name_op(&seg("SPKG"), &package(&[str_const("aa"), str_const("bb")])));
    aml_bytes.extend(name_op(&seg("VAL0"), &byte_const(20)));
    aml_bytes.extend(name_op(&seg("RPKG"), &package(&[seg("VAL0"), byte_const(30)])));
    let match_op = |pkg: &str, op1: u8, operand1: &[u8], op2: u8, operand2: &[u8], start: u8| {
        let mut out = vec![0x89];
        out.extend(seg(pkg));
        out.push(op1);
        out.extend(operand1);
        out.push(op2);
        out.extend(operand2);
        out.extend(byte_const(start));
        out
    };
    // MEQ 20 от 0 -> 1; MEQ 20 от 2 -> 3; MGT 15 и MLT 30 -> 1;
    // MEQ 99 -> Ones; строки MEQ "bb" -> 1.
    aml_bytes.extend(method("MEQ0", 0, &return_op(&match_op("PKG0", 1, &byte_const(20), 0, &[0x00], 0))));
    aml_bytes.extend(method("MEQ1", 0, &return_op(&match_op("PKG0", 1, &byte_const(20), 0, &[0x00], 2))));
    aml_bytes.extend(method("MGT0", 0, &return_op(&match_op("PKG0", 5, &byte_const(15), 3, &byte_const(30), 0))));
    aml_bytes.extend(method("NONE", 0, &return_op(&match_op("PKG0", 1, &byte_const(99), 0, &[0x00], 0))));
    aml_bytes.extend(method("STRM", 0, &return_op(&match_op("SPKG", 1, &str_const("bb"), 0, &[0x00], 0))));
    // Отказы: опкод вне 0..=5, поиск не по пакету.
    aml_bytes.extend(method("BADM", 0, &return_op(&match_op("PKG0", 9, &byte_const(20), 0, &[0x00], 0))));
    let mut badp = vec![0x89];
    badp.extend(byte_const(5));
    badp.extend([1]);
    badp.extend(byte_const(5));
    badp.extend([0, 0x00]);
    badp.extend(byte_const(0));
    aml_bytes.extend(method("BADP", 0, &return_op(&badp)));

    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    assert_eq!(ns.call_method("\\MEQ0", &[], &mut io).expect("meq0"), Value::Integer(1));
    assert_eq!(ns.call_method("\\MEQ1", &[], &mut io).expect("meq1"), Value::Integer(3));
    assert_eq!(ns.call_method("\\MGT0", &[], &mut io).expect("mgt0"), Value::Integer(1));
    assert_eq!(ns.call_method("\\NONE", &[], &mut io).expect("none"), Value::Integer(u64::MAX));
    assert_eq!(ns.call_method("\\STRM", &[], &mut io).expect("strm"), Value::Integer(1));
    let mut refm = Vec::new();
    refm.extend(return_op(&match_op("RPKG", 1, &byte_const(20), 0, &[0x00], 0)));
    let mut ns2 = Namespace::new();
    let mut table2 = name_op(&seg("VAL0"), &byte_const(20));
    table2.extend(name_op(&seg("RPKG"), &package(&[seg("VAL0"), byte_const(30)])));
    table2.extend(method("REFM", 0, &refm));
    ns2.load_table(&table2).expect("parse refm");
    assert_eq!(ns2.call_method("\\REFM", &[], &mut io).expect("refm"), Value::Integer(0));
    assert!(ns.call_method("\\BADM", &[], &mut io).is_err());
    assert!(ns.call_method("\\BADP", &[], &mut io).is_err());
}

#[test]
fn store_through_index() {
    // Name(PKG0, Package { 1, 2, 3 }) Name(BUF0, Buffer { 0, 0, 0 })
    // Name(NPKG, Package { Package { 1, 2 }, 3 }) Name(NUM0, 5)
    let mut aml_bytes = name_op(
        &seg("PKG0"),
        &package(&[byte_const(1), byte_const(2), byte_const(3)]),
    );
    aml_bytes.extend(name_op(&seg("BUF0"), &buffer_const(&[0, 0, 0])));
    aml_bytes.extend(name_op(
        &seg("NPKG"),
        &package(&[package(&[byte_const(1), byte_const(2)]), byte_const(3)]),
    ));
    aml_bytes.extend(name_op(&seg("NUM0"), &byte_const(5)));
    let index_target = |base: &[u8], index: u8| {
        let mut out = vec![0x88];
        out.extend(base);
        out.extend(byte_const(index));
        out
    };
    let mut setp = store_op(&byte_const(99), &index_target(&seg("PKG0"), 1));
    setp.extend(return_op(&seg("PKG0")));
    aml_bytes.extend(method("SETP", 0, &setp));
    // Байт буфера: 0x123 усекается до 0x23.
    let mut setb = store_op(&word_const(0x123), &index_target(&seg("BUF0"), 2));
    setb.extend(return_op(&seg("BUF0")));
    aml_bytes.extend(method("SETB", 0, &setb));
    // Пакет в Local + Increment через Index.
    let mut locp = store_op(&package(&[byte_const(1), byte_const(2)]), &[0x60]);
    locp.extend(store_op(&byte_const(7), &index_target(&[0x60], 0)));
    locp.push(0x75); // Increment(Index(Local0, 1))
    locp.extend(index_target(&[0x60], 1));
    locp.extend(return_op(&[0x60]));
    aml_bytes.extend(method("LOCP", 0, &locp));
    // Вложенный Index.
    let inner = index_target(&seg("NPKG"), 0);
    let mut nest = store_op(&byte_const(9), &index_target(&inner, 1));
    nest.extend(return_op(&seg("NPKG")));
    aml_bytes.extend(method("NEST", 0, &nest));
    // Отказы: индекс за концом, Index целого.
    aml_bytes.extend(method("BADI", 0, &store_op(&byte_const(1), &index_target(&seg("PKG0"), 9))));
    aml_bytes.extend(method("BADN", 0, &store_op(&byte_const(1), &index_target(&seg("NUM0"), 0))));

    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    assert_eq!(
        ns.call_method("\\SETP", &[], &mut io).expect("setp"),
        Value::Package(vec![Value::Integer(1), Value::Integer(99), Value::Integer(3)])
    );
    assert_eq!(
        ns.call_method("\\SETB", &[], &mut io).expect("setb"),
        Value::Buffer(vec![0, 0, 0x23])
    );
    assert_eq!(
        ns.call_method("\\LOCP", &[], &mut io).expect("locp"),
        Value::Package(vec![Value::Integer(7), Value::Integer(3)])
    );
    assert_eq!(
        ns.call_method("\\NEST", &[], &mut io).expect("nest"),
        Value::Package(vec![
            Value::Package(vec![Value::Integer(1), Value::Integer(9)]),
            Value::Integer(3),
        ])
    );
    assert!(ns.call_method("\\BADI", &[], &mut io).is_err());
    assert!(ns.call_method("\\BADN", &[], &mut io).is_err());
}

#[test]
fn top_level_if_osi_else_and_store() {
    // Name(OSYS, 0)
    // If (_OSI("Windows 2015")) { Store(2015, OSYS) } Else { Store(1, OSYS) }
    // If (_OSI("Windows 2022")) { Name(WIN2, 1) } Else { Name(WIN2, 0) }
    // If (LEqual(OSYS, 2015)) { Name(SEEN, 1) }
    // Scope(\_SB_) { If (CondRefOf(\_OSI)) { Name(HASO, 1) } }
    let mut aml_bytes = name_op(&seg("OSYS"), &[0x00]);
    let osi_pred = |s: &str| {
        let mut pred = seg("_OSI");
        pred.extend(str_const(s));
        pred
    };
    aml_bytes.extend(if_op(&osi_pred("Windows 2015"), &store_op(&word_const(2015), &seg("OSYS"))));
    aml_bytes.extend(else_op(&store_op(&byte_const(1), &seg("OSYS"))));
    aml_bytes.extend(if_op(&osi_pred("Windows 2022"), &name_op(&seg("WIN2"), &byte_const(1))));
    aml_bytes.extend(else_op(&name_op(&seg("WIN2"), &[0x00])));
    let mut pred = vec![0x93];
    pred.extend(seg("OSYS"));
    pred.extend(word_const(2015));
    aml_bytes.extend(if_op(&pred, &name_op(&seg("SEEN"), &byte_const(1))));
    let mut cond = vec![0x5B, 0x12, 0x5C];
    cond.extend(seg("_OSI"));
    cond.push(0x00); // target Null
    let sb_body = if_op(&cond, &name_op(&seg("HASO"), &byte_const(1)));
    let mut root_name = vec![0x5C];
    root_name.extend(seg("_SB_"));
    aml_bytes.extend(scope(&root_name, &sb_body));

    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    assert_eq!(ns.parse_errors, 0);
    assert!(matches!(ns.lookup("\\OSYS").map(|o| &o.kind), Some(ObjectKind::Integer(2015))));
    assert!(matches!(ns.lookup("\\WIN2").map(|o| &o.kind), Some(ObjectKind::Integer(0))));
    assert!(matches!(ns.lookup("\\SEEN").map(|o| &o.kind), Some(ObjectKind::Integer(1))));
    assert!(matches!(ns.lookup("\\_SB_.HASO").map(|o| &o.kind), Some(ObjectKind::Integer(1))));

    // Ошибка предиката: обе ветки пропущены, ошибка учтена, загрузка
    // продолжается после If/Else.
    let mut bad = if_op(&seg("UNDF"), &name_op(&seg("BAD0"), &byte_const(1)));
    bad.extend(else_op(&name_op(&seg("BAD0"), &byte_const(2))));
    bad.extend(name_op(&seg("AFTR"), &byte_const(3)));
    let mut ns = Namespace::new();
    ns.load_table(&bad).expect("load continues");
    assert_eq!(ns.parse_errors, 1);
    assert!(ns.lookup("\\BAD0").is_none());
    assert!(matches!(ns.lookup("\\AFTR").map(|o| &o.kind), Some(ObjectKind::Integer(3))));

    // Else без If: тело пропущено, ошибка учтена.
    let mut orphan = else_op(&name_op(&seg("ORPH"), &byte_const(1)));
    orphan.extend(name_op(&seg("AFTR"), &byte_const(1)));
    let mut ns = Namespace::new();
    ns.load_table(&orphan).expect("load continues");
    assert_eq!(ns.parse_errors, 1);
    assert!(ns.lookup("\\ORPH").is_none());
    assert!(ns.lookup("\\AFTR").is_some());

    // CreateByteField + Store на уровне namespace пишут в буфер-имя.
    let mut create = name_op(&seg("BUF0"), &buffer_const(&[0, 0]));
    create.push(0x8C);
    create.extend(seg("BUF0"));
    create.extend(byte_const(0));
    create.extend(seg("NSB0"));
    create.extend(store_op(&byte_const(0x42), &seg("NSB0")));
    let mut ns = Namespace::new();
    ns.load_table(&create).expect("parse");
    assert!(matches!(
        ns.lookup("\\BUF0").map(|o| &o.kind),
        Some(ObjectKind::Buffer(bytes)) if bytes == &vec![0x42, 0]
    ));
    assert!(matches!(
        ns.lookup("\\NSB0").map(|o| &o.kind),
        Some(ObjectKind::BufferField { .. })
    ));
}

#[test]
fn top_level_if_field_predicate_via_io() {
    // OperationRegion(PMIO, SystemIO, 0xB000, 0x40)
    // Field(PMIO, ByteAcc) { FLD0, 8 }
    // If (LEqual(FLD0, 1)) { Name(ON__, 1) } Else { Name(ON__, 0) }
    let mut aml_bytes = region_op("PMIO", 1, 0xB000, 0x40);
    let mut field_body = seg("PMIO");
    field_body.push(0x01);
    field_body.extend(seg("FLD0"));
    field_body.push(8);
    aml_bytes.extend(pkg(&[0x5B, 0x81], &field_body));
    let mut pred = vec![0x93];
    pred.extend(seg("FLD0"));
    pred.extend(byte_const(1));
    aml_bytes.extend(if_op(&pred, &name_op(&seg("ON__"), &byte_const(1))));
    aml_bytes.extend(else_op(&name_op(&seg("ON__"), &[0x00])));

    // С io ядра/mock предикат читает поле при загрузке.
    let mut ns = Namespace::new();
    let mut io = MockIo::new();
    io.regs.insert((1, 0xB000), 1);
    ns.load_table_with_io(&aml_bytes, &mut io).expect("parse with io");
    assert_eq!(ns.parse_errors, 0);
    assert!(matches!(ns.lookup("\\ON__").map(|o| &o.kind), Some(ObjectKind::Integer(1))));

    // Без io доступ к полю при загрузке — отказ предиката, ветки не
    // угадываются.
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("load continues");
    assert_eq!(ns.parse_errors, 1);
    assert!(ns.lookup("\\ON__").is_none());
}

#[test]
fn expression_nesting_refused_not_stack_overflow() {
    // Add(1, Add(1, Add(...))) глубиной 200: отказ по пределу
    // вложенности, а не переполнение стека.
    let mut body = Vec::new();
    for _ in 0..200 {
        body.extend([0x72, 0x01]); // Add(One, <nested>, Null)
    }
    body.push(0x01);
    body.extend([0x00; 200]);
    let aml_bytes = method("DEEP", 0, &body);
    let mut ns = Namespace::new();
    ns.load_table(&aml_bytes).expect("parse");
    let mut io = MockIo::new();
    let err = ns.call_method("\\DEEP", &[], &mut io).expect_err("depth");
    assert_eq!(err.reason, "AML expression nesting too deep");
}

#[test]
fn package_nesting_refused_not_stack_overflow() {
    // Package(Package(...)) глубиной 100 в Name: отказ разбора по
    // пределу вложенности DataObject, а не переполнение стека.
    let mut inner = byte_const(1);
    for _ in 0..100 {
        inner = package(&[inner]);
    }
    let aml_bytes = name_op(&seg("DEEP"), &inner);
    let mut ns = Namespace::new();
    assert!(ns.load_table(&aml_bytes).is_err());
}
