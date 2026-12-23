//! Host tests link the exact Rust code compiled into native release-preflight.
#[path = "../../userland/src/release_preflight.rs"]
mod release_preflight;

use release_preflight::{Input, Reject, Sha256, read_policy, sha256, verify};

macro_rules! file {
    ($name:literal) => { include_bytes!(concat!("../../disk/relcheck/", $name)) };
}
const GOOD: &[u8] = file!("good.qrf");
const POLICY: &[u8] = file!("good.chk");

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    max_read: usize,
    fail_at: Option<usize>,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], max_read: usize) -> Self {
        Self { bytes, at: 0, max_read, fail_at: None }
    }
}
impl Input for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Reject> {
        if self.fail_at.is_some_and(|at| self.at >= at) { return Err(Reject::Io); }
        let count = self.max_read.min(out.len()).min(self.bytes.len() - self.at);
        out[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

fn hex(arr: &[u8]) -> String {
    arr.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn sha256_known_answers_and_stream_chunks() {
    // SHA-256 public test vectors; see NIST SHAVS and FIPS 180-4.
    for (input, expected) in [
        (&b""[..], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (&b"abc"[..], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (&b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ] {
        assert_eq!(hex(&sha256(input).unwrap()), expected);
        for size in [1, 2, 4, 17, 63, 64, 65] {
            let mut s = Sha256::new();
            for chunk in input.chunks(size) {
                s.update(chunk).unwrap();
                s.update(&[]).unwrap();
            }
            assert_eq!(hex(&s.finish()), expected);
        }
    }
    let piece = [b'a'; 1000];
    let mut repeated = Sha256::new();
    for _ in 0..1000 {
        repeated.update(&piece).unwrap();
    }
    assert_eq!(hex(&repeated.finish()), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

fn verify_case(pkg: &[u8], policy: &[u8], n: usize) -> (Result<u64, Reject>, usize) {
    let policy = read_policy(&mut Reader::new(policy, n)).unwrap();
    let mut input = Reader::new(pkg, n);
    (verify(&mut input, &policy), input.at)
}

fn payload_at(pkg: &[u8]) -> usize {
    12 + u32::from_le_bytes(pkg[8..12].try_into().unwrap()) as usize
}

#[test]
fn independent_correct_fixture_survives_actual_short_reads() {
    for max_read in [1, 2, 17, 63, 64, 65, 4095, 4096] {
        assert_eq!(verify_case(GOOD, POLICY, max_read), (Ok(42), GOOD.len()));
    }
}

#[test]
fn wrong_pin_rollbacks_compatibility_and_dependencies_stop_before_payload() {
    for (pkg, policy, want) in [
        (&GOOD[..], &file!("wrong.chk")[..], Reject::ManifestPin),
        (&GOOD[..], &file!("base.chk")[..], Reject::Base),
        (&GOOD[..], &file!("abi.chk")[..], Reject::Abi),
        (&GOOD[..], &file!("deps.chk")[..], Reject::Dependency),
        (&file!("old.qrf")[..], &file!("old.chk")[..], Reject::Rollback),
        (&file!("equal.qrf")[..], &file!("equal.chk")[..], Reject::Rollback),
        (&file!("platform.qrf")[..], &file!("platform.chk")[..], Reject::Platform),
        (&file!("badrole.qrf")[..], &file!("badrole.chk")[..], Reject::Format),
        (&file!("dupdep.qrf")[..], &file!("dupdep.chk")[..], Reject::Format),
        (&file!("bigpart.qrf")[..], &file!("bigpart.chk")[..], Reject::ComponentSize),
        (&file!("nohash.qrf")[..], &file!("nohash.chk")[..], Reject::Format),
        (&file!("zerorev.qrf")[..], &file!("zerorev.chk")[..], Reject::Format),
    ] {
        assert_eq!(verify_case(pkg, policy, 13), (Err(want), payload_at(pkg)));
    }
}

#[test]
fn refuses_mutated_truncated_extra_and_io_failed_payload() {
    for (pkg, want) in [
        (&file!("change.qrf")[..], Reject::ComponentDigest(3)),
        (&file!("short.qrf")[..], Reject::Short),
        (&file!("extra.qrf")[..], Reject::Trailing),
    ] {
        assert_eq!(verify_case(pkg, POLICY, 19).0, Err(want));
    }
    for end in [0, 7, 12, payload_at(GOOD) - 1, payload_at(GOOD) + 1] {
        assert_eq!(verify_case(&GOOD[..end], POLICY, 3).0, Err(Reject::Short));
    }
    let policy = read_policy(&mut Reader::new(POLICY, 11)).unwrap();
    let mut input = Reader::new(GOOD, 5);
    input.fail_at = Some(payload_at(GOOD) + 64);
    assert_eq!(verify(&mut input, &policy), Err(Reject::Io));
}

#[test]
fn caps_framing_policy_and_reader_contract() {
    let mut oversized = GOOD[..12].to_vec();
    oversized[8..12].copy_from_slice(&513u32.to_le_bytes());
    assert_eq!(verify_case(&oversized, POLICY, 13), (Err(Reject::ManifestSize), 12));
    let mut extra_policy = POLICY.to_vec();
    extra_policy.push(0);
    assert_eq!(read_policy(&mut Reader::new(&extra_policy, 8)).err(), Some(Reject::Format));
    assert_eq!(read_policy(&mut Reader::new(&[1; 257], 8)).err(), Some(Reject::PolicySize));
    assert_eq!(read_policy(&mut Reader::new(file!("badpol.chk"), 8)).err(), Some(Reject::Format));
    struct Contradictory;
    impl Input for Contradictory {
        fn read(&mut self, out: &mut [u8]) -> Result<usize, Reject> { Ok(out.len() + 1) }
    }
    let p = read_policy(&mut Reader::new(POLICY, 11)).unwrap();
    assert_eq!(verify(&mut Contradictory, &p), Err(Reject::InputContract));
}
