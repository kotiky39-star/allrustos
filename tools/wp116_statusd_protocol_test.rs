#[path = "../userland/services/status_protocol.rs"]
mod status_protocol;

use qah_status_v1::{DecodeError, V1_LEN};
use status_protocol::{
    Failure, INTERRUPT_LIMIT, Pair, RESPONSE_FD, RESPONSE_LEN, SNAPSHOT_FD, Transfer, serve,
};
use std::collections::VecDeque;
use std::io::{self, Read, Write};

const LEFT: &str = "COS [EN]  |  42 tasks  |  mem 500 / 1500 MiB  |  fg pid 109";
const RIGHT: &str = "2026-12-19 20:08:07  up 1:08:25";
const RU_LEFT: &str = "COS [RU]  |  42 tasks  |  mem 500 / 1500 MiB  |  fg pid 109 [SCROLL]";

fn sample(scrolled: bool) -> [u8; 56] {
    let mut b = [0; 56];
    b[..8].copy_from_slice(b"QAHS\x01\0\x38\0");
    if scrolled {
        b[8..10].copy_from_slice(&[1, 1]);
    }
    b[10..12].copy_from_slice(&2026u16.to_le_bytes());
    b[12..17].copy_from_slice(&[12, 19, 20, 8, 7]);
    b[20..24].copy_from_slice(&42u32.to_le_bytes());
    b[24..28].copy_from_slice(&109u32.to_le_bytes());
    b[32..40].copy_from_slice(&4_105_000u64.to_le_bytes());
    b[40..48].copy_from_slice(&(1500u64 * 256).to_le_bytes());
    b[48..56].copy_from_slice(&(1000u64 * 256).to_le_bytes());
    b
}
fn expect_response(data: &[u8], left: &str, right: &str) {
    // Independent offsets and literal header; do not reuse the writer's fields.
    assert_eq!(data.len(), 208);
    assert_eq!(&data[..8], b"QAHL\x01\0\xd0\0");
    assert_eq!(
        u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize,
        left.len()
    );
    assert_eq!(
        u16::from_le_bytes(data[10..12].try_into().unwrap()) as usize,
        right.len()
    );
    assert_eq!(&data[12..16], &[0; 4]);
    assert_eq!(&data[16..16 + left.len()], left.as_bytes());
    assert!(data[16 + left.len()..144].iter().all(|b| *b == 0));
    assert_eq!(&data[144..144 + right.len()], right.as_bytes());
    assert!(data[144 + right.len()..208].iter().all(|b| *b == 0));
}

#[derive(Clone, Copy)]
enum Step {
    Cap(usize),
    Report(Transfer),
}
struct Fake {
    in_open: bool,
    out_open: bool,
    checks: usize,
    reads: usize,
    writes: usize,
    input: Vec<u8>,
    progress: usize,
    output: Vec<u8>,
    read_script: VecDeque<Step>,
    write_script: VecDeque<Step>,
    read_chunk: usize,
    write_chunk: usize,
}
impl Fake {
    fn new(input: impl Into<Vec<u8>>) -> Self {
        Self {
            in_open: true,
            out_open: true,
            checks: 0,
            reads: 0,
            writes: 0,
            input: input.into(),
            progress: 0,
            output: Vec::new(),
            read_script: VecDeque::new(),
            write_script: VecDeque::new(),
            read_chunk: usize::MAX,
            write_chunk: usize::MAX,
        }
    }
    fn with_read(mut self, script: &[Step]) -> Self {
        self.read_script.extend(script);
        self
    }
    fn with_write(mut self, script: &[Step]) -> Self {
        self.write_script.extend(script);
        self
    }
}

impl Pair for Fake {
    fn has_pair(&mut self, source: u64, sink: u64) -> bool {
        assert_eq!((source, sink), (22, 23));
        self.checks += 1;
        self.in_open && self.out_open
    }

    fn read(&mut self, fd: u64, dst: &mut [u8]) -> Transfer {
        assert_eq!(fd, 22);
        assert!(self.in_open && self.out_open && !dst.is_empty() && dst.len() <= V1_LEN);
        self.reads += 1;
        let n = match self.read_script.pop_front() {
            Some(Step::Cap(n)) => n,
            Some(Step::Report(r)) => return r,
            None => self.read_chunk,
        };
        let count = n.min(dst.len()).min(self.input.len() - self.progress);
        dst[..count].copy_from_slice(&self.input[self.progress..][..count]);
        self.progress += count;
        Transfer::Count(count)
    }

    fn write(&mut self, fd: u64, src: &[u8]) -> Transfer {
        assert_eq!(fd, 23);
        assert!(self.in_open && self.out_open && !src.is_empty() && src.len() <= RESPONSE_LEN);
        self.writes += 1;
        let n = match self.write_script.pop_front() {
            Some(Step::Cap(n)) => n,
            Some(Step::Report(r)) => return r,
            None => self.write_chunk,
        };
        let count = n.min(src.len());
        self.output.extend_from_slice(&src[..count]);
        Transfer::Count(count)
    }
}

#[test]
fn exact_literal_lines_and_envelope_after_fragmented_transfer() {
    let mut x = Fake::new(sample(false))
        .with_read(&[Step::Cap(1), Step::Cap(17)])
        .with_write(&[Step::Cap(2), Step::Cap(29)]);
    assert_eq!(serve(&mut x), Ok(()));
    assert_eq!((x.checks, x.reads, x.writes, x.progress), (1, 4, 3, 56));
    expect_response(&x.output, LEFT, RIGHT);
}

#[test]
fn byte_at_a_time_complete_writes_keep_canonical_boundaries_across_records() {
    let mut x = Fake::new([sample(true), sample(false)].concat());
    x.read_chunk = 1;
    x.write_chunk = 1;
    assert_eq!(serve(&mut x), Ok(()));
    assert_eq!((x.reads, x.writes), (2 * 56 + 1, 2 * 208));
    assert_eq!(x.output.len(), 416);
    expect_response(&x.output[..208], RU_LEFT, RIGHT);
    expect_response(&x.output[208..], LEFT, RIGHT);
}

#[test]
fn bufferless_output_or_input_means_no_payload_calls() {
    for (i, o) in [(false, true), (true, false), (false, false)] {
        let mut x = Fake::new(sample(false));
        x.in_open = i;
        x.out_open = o;
        let err = serve(&mut x).unwrap_err();
        assert_eq!((err, err.exit_code()), (Failure::MissingPair, 69));
        assert_eq!((x.checks, x.reads, x.writes), (1, 0, 0));
    }
}

#[test]
fn empty_source_is_clean_but_every_partial_snapshot_is_rejected() {
    let mut empty = Fake::new(Vec::new());
    assert_eq!(serve(&mut empty), Ok(()));
    assert_eq!(empty.writes, 0);
    for n in 1..56 {
        let mut x = Fake::new(sample(false)[..n].to_vec());
        let err = serve(&mut x).unwrap_err();
        assert_eq!((err, err.exit_code()), (Failure::TruncatedSnapshot, 65));
        assert_eq!(x.writes, 0, "input size {n}");
    }
}

#[test]
fn second_truncated_frame_never_changes_previous_complete_reply() {
    let mut b = sample(false).to_vec();
    b.extend_from_slice(&sample(true)[..33]);
    let mut x = Fake::new(b);
    assert_eq!(serve(&mut x), Err(Failure::TruncatedSnapshot));
    assert_eq!(x.writes, 1);
    expect_response(&x.output, LEFT, RIGHT);
}

#[test]
fn malformed_complete_snapshot_never_writes_or_resynchronizes() {
    for (offset, value, why) in [
        (0, b'X', DecodeError::Magic),
        (4, 2, DecodeError::Version),
        (6, 64, DecodeError::DeclaredLength),
        (8, 2, DecodeError::Layout),
        (17, 1, DecodeError::Reserved),
        (13, 33, DecodeError::Calendar),
    ] {
        let mut bad = sample(false);
        bad[offset] = value;
        let mut x = Fake::new([bad, sample(true)].concat());
        let err = serve(&mut x).unwrap_err();
        assert_eq!((err, err.exit_code()), (Failure::InvalidSnapshot(why), 65));
        assert_eq!((x.progress, x.writes), (56, 0));
    }
}

#[test]
fn up_to_four_interruptions_per_direction_may_be_resumed() {
    let interrupted = Step::Report(Transfer::Interrupted);
    let mut x = Fake::new(sample(false))
        .with_read(&[interrupted; INTERRUPT_LIMIT])
        .with_write(&[interrupted; INTERRUPT_LIMIT]);
    assert_eq!(serve(&mut x), Ok(()));
    assert_eq!(
        (x.reads, x.writes),
        (INTERRUPT_LIMIT + 2, INTERRUPT_LIMIT + 1)
    );
    expect_response(&x.output, LEFT, RIGHT);
}

#[test]
fn interrupt_budget_counts_across_progress_within_each_direction() {
    let interrupted = Step::Report(Transfer::Interrupted);
    let sequence = [
        interrupted,
        Step::Cap(1),
        interrupted,
        Step::Cap(1),
        interrupted,
        Step::Cap(1),
        interrupted,
        Step::Cap(1),
        interrupted,
    ];
    let mut read = Fake::new(sample(false)).with_read(&sequence);
    assert_eq!(serve(&mut read), Err(Failure::ReadInterrupted));
    assert_eq!(
        (read.reads, read.progress, read.writes),
        (sequence.len(), 4, 0)
    );
    let mut write = Fake::new(sample(false)).with_write(&sequence);
    assert_eq!(serve(&mut write), Err(Failure::WriteInterrupted));
    assert_eq!((write.writes, write.output.len()), (sequence.len(), 4));
}

#[test]
fn interruption_budget_starts_again_at_next_framing_boundary() {
    let i = Step::Report(Transfer::Interrupted);
    let pattern = [i, i, i, i, Step::Cap(usize::MAX), i, i, i, i];
    let mut x = Fake::new([sample(false), sample(true)].concat());
    x = x.with_read(&pattern).with_write(&pattern);
    assert_eq!(serve(&mut x), Ok(()));
    expect_response(&x.output[..208], LEFT, RIGHT);
    expect_response(&x.output[208..], RU_LEFT, RIGHT);
}

#[test]
fn write_zero_stops_after_partial_and_does_not_read_next_snapshot() {
    let mut x = Fake::new([sample(true), sample(false)].concat())
        .with_write(&[Step::Cap(13), Step::Report(Transfer::Count(0))]);
    assert_eq!(serve(&mut x), Err(Failure::WriteZero));
    assert_eq!((x.progress, x.output.len(), x.writes), (56, 13, 2));
}

#[test]
fn positive_counts_cannot_jump_past_a_buffer_or_be_retried() {
    let mut a = Fake::new(sample(false)).with_read(&[Step::Report(Transfer::Count(57))]);
    assert_eq!(serve(&mut a), Err(Failure::InvalidReadCount));
    assert_eq!((a.reads, a.writes), (1, 0));
    let mut b = Fake::new(sample(false)).with_write(&[Step::Report(Transfer::Count(209))]);
    assert_eq!(serve(&mut b), Err(Failure::InvalidWriteCount));
    assert_eq!(b.writes, 1);
}

#[test]
fn noninterrupt_errors_stop_and_broken_pair_cannot_publish_partial_feedback() {
    let mut a = Fake::new(sample(false)).with_read(&[Step::Report(Transfer::Error(-11))]);
    assert_eq!(serve(&mut a), Err(Failure::Read(-11)));
    assert_eq!((a.reads, a.writes), (1, 0));
    let mut b = Fake::new([sample(true), sample(false)].concat())
        .with_write(&[Step::Cap(18), Step::Report(Transfer::Error(-32))]);
    let err = serve(&mut b).unwrap_err();
    assert_eq!((err, err.exit_code()), (Failure::Write(-32), 74));
    assert_eq!((b.progress, b.output.len(), b.writes), (56, 18, 2));
}

struct HostPipe {
    from: io::PipeReader,
    to: io::PipeWriter,
}
fn host_io(r: io::Result<usize>) -> Transfer {
    match r {
        Ok(n) => Transfer::Count(n),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Transfer::Interrupted,
        Err(e) => Transfer::Error(e.raw_os_error().map_or(-1, |code| -i64::from(code))),
    }
}
impl Pair for HostPipe {
    fn has_pair(&mut self, a: u64, b: u64) -> bool {
        (a, b) == (22, 23)
    }
    fn read(&mut self, fd: u64, d: &mut [u8]) -> Transfer {
        assert_eq!(fd, SNAPSHOT_FD);
        let n = d.len().min(7);
        host_io(self.from.read(&mut d[..n]))
    }
    fn write(&mut self, fd: u64, b: &[u8]) -> Transfer {
        assert_eq!(fd, RESPONSE_FD);
        host_io(self.to.write(&b[..b.len().min(11)]))
    }
}
#[test]
fn real_host_anonymous_pipes_transport_two_records_not_a_guest_run() {
    let (from, mut producer) = io::pipe().unwrap();
    let (mut consumer, to) = io::pipe().unwrap();
    let worker = std::thread::spawn(move || serve(&mut HostPipe { from, to }));
    producer.write_all(&sample(true)).unwrap();
    producer.write_all(&sample(false)).unwrap();
    drop(producer);
    let mut actual = Vec::new();
    consumer.read_to_end(&mut actual).unwrap();
    assert_eq!(worker.join().unwrap(), Ok(()));
    assert_eq!(actual.len(), 416);
    expect_response(&actual[..208], RU_LEFT, RIGHT);
    expect_response(&actual[208..], LEFT, RIGHT);
}
