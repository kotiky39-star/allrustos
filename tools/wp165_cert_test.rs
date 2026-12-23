#![deny(warnings)]
#[path = "../userland/src/cert_metadata.rs"]
mod cert_metadata;

use cert_metadata::{DnsComparison, MAX_DER, Reject, dns_host, inspect, load};
const DNS: &[u8] = include_bytes!("fixtures/certcheck/dns.der");
const CN: &[u8] = include_bytes!("fixtures/certcheck/cn.der");
const OTHER: &[u8] = include_bytes!("fixtures/certcheck/other.der");
const BAD_TIME: &[u8] = include_bytes!("fixtures/certcheck/badtime.der");

fn dns(cert: &[u8], name: &str) -> Result<DnsComparison, Reject> {
    inspect(cert, name.as_bytes()).map(|m| m.dns)
}

fn replace(original: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len());
    let pos = original.windows(a.len()).position(|x| x == a).unwrap();
    let mut after = original.to_vec();
    after[pos..pos + a.len()].copy_from_slice(b);
    after
}

#[test]
fn actual_openssl_leaf_metadata_and_exact_case_independent_dns_name() {
    let result = inspect(DNS, b"API.Example.TeSt").unwrap();
    assert_eq!(result.dns, DnsComparison::Matches);
    assert_eq!(result.before.to_string(), "2026-01-02T03:04:05Z");
    assert_eq!(result.after.to_string(), "2050-02-28T12:34:56Z");
    assert_eq!(
        dns(DNS, "api.example.test.suffix.test"),
        Ok(DnsComparison::Differs)
    );
    assert_eq!(dns(DNS, "api-example.test"), Ok(DnsComparison::Differs));
    assert_eq!(dns(DNS, "cn-only.test"), Ok(DnsComparison::Differs));
    assert_eq!(DnsComparison::Matches.label(), "DNS SAN matches");
    assert_eq!(DnsComparison::Differs.label(), "DNS SAN does not match");
    assert_eq!(DnsComparison::NoDnsSan.label(), "no DNS SAN (CN not used)");
}

#[test]
fn wildcard_occupies_exactly_one_leftmost_label() {
    assert_eq!(
        dns(DNS, "one.wild.example.test"),
        Ok(DnsComparison::Matches)
    );
    assert_eq!(dns(DNS, "wild.example.test"), Ok(DnsComparison::Differs));
    assert_eq!(
        dns(DNS, "two.one.wild.example.test"),
        Ok(DnsComparison::Differs)
    );
    let damaged = replace(DNS, b"*.wild.example.test", b"w.*ild.example.test");
    assert_eq!(dns(&damaged, "one.wild.example.test"), Err(Reject::Names));
    let partly = replace(DNS, b"*.wild.example.test", b"**wild.example.test");
    assert_eq!(dns(&partly, "one.wild.example.test"), Err(Reject::Names));
}

#[test]
fn common_name_ip_and_uri_never_supply_dns_identity() {
    assert_eq!(dns(CN, "cn-only.test"), Ok(DnsComparison::NoDnsSan));
    assert_eq!(dns(OTHER, "uri-only.test"), Ok(DnsComparison::NoDnsSan));
    assert_eq!(dns(DNS, "uri-only.test"), Ok(DnsComparison::Differs));
    assert_eq!(dns(OTHER, "192.0.2.41"), Err(Reject::Host));
}

#[test]
fn strict_profile_rejects_urls_fqdn_alternatives_and_bad_labels() {
    for host in [
        "",
        "*.example.test",
        "api.example.test.",
        "https://api.example.test",
        "api.example.test:443",
        "@example.test",
        "sub..test",
        "-lead.test",
        "end-.test",
        "has space.test",
        "under_score.test",
        "127.0.0.1",
        "0x7f000001",
        "0x7f.0.0.0x01",
        "[::1]",
        "хост.test",
        "xn--e1albc.test",
        "prefix.123",
    ] {
        assert!(!dns_host(host.as_bytes()), "{host}");
        assert_eq!(dns(DNS, host), Err(Reject::Host));
    }
    assert!(dns_host(b"X9.ex-amPle.test"));
    assert!(!dns_host(format!("{}.test", "x".repeat(64)).as_bytes()));
    assert!(!dns_host(format!("{}z", "x.".repeat(127)).as_bytes()));
}

#[test]
fn definite_der_and_full_extent_required() {
    assert_eq!(inspect(&[], b"a.test"), Err(Reject::InputSize));
    assert_eq!(Reject::InputSize.label(), "size");
    for n in 1..DNS.len() {
        assert!(
            inspect(&DNS[..n], b"api.example.test").is_err(),
            "accepted truncated DER offset {n}"
        );
    }
    let mut extra = DNS.to_vec();
    extra.push(0);
    assert_eq!(inspect(&extra, b"a.test"), Err(Reject::Der));
    assert_eq!(
        inspect(&[0x30, 0x80, 0x00, 0x00], b"a.test"),
        Err(Reject::Der)
    );
    assert_eq!(inspect(&[0x30, 0x81, 0x01, 0], b"a.test"), Err(Reject::Der));
    assert_eq!(
        inspect(&[0x30, 0x82, 0x00, 0x81], b"a.test"),
        Err(Reject::Der)
    );
    assert_eq!(
        inspect(&vec![0; MAX_DER + 1], b"a.test"),
        Err(Reject::InputSize)
    );
}

#[test]
fn invalid_calendar_and_noncanonical_time_are_never_reported_as_match() {
    assert_eq!(dns(BAD_TIME, "api.example.test"), Err(Reject::Time));
    for raw in [
        b"20500229123456Z",
        b"20500228123460Z",
        b"20490228123456Z",
        b"20500228123456z",
    ] {
        let changed = replace(DNS, b"20500228123456Z", raw);
        assert_eq!(dns(&changed, "api.example.test"), Err(Reject::Time));
    }
    let reversed = replace(CN, b"260301120000Z", b"260201120000Z");
    assert_eq!(dns(&reversed, "cn-only.test"), Err(Reject::Time));
}

#[test]
fn duplicate_extension_wrong_algorithm_and_malformed_san_data_fail() {
    let mut duplicate = DNS.to_vec();
    let key_usage = [0x06, 0x03, 0x55, 0x1d, 0x0f];
    let at = duplicate.windows(5).position(|w| w == key_usage).unwrap();
    // A second BasicConstraints OID is not accepted.
    duplicate[at + 4] = 0x13;
    assert_eq!(dns(&duplicate, "api.example.test"), Err(Reject::Extensions));
    let mut invalid_oid = DNS.to_vec();
    let outer = invalid_oid
        .windows(5)
        .rposition(|w| w == [0x06, 0x03, 0x2b, 0x65, 0x70])
        .unwrap();
    invalid_oid[outer + 4] = 0x71;
    assert_eq!(
        dns(&invalid_oid, "api.example.test"),
        Err(Reject::Certificate)
    );
    let no_print = replace(DNS, b"api.example.test", b"api.examp\0e.test");
    assert_eq!(dns(&no_print, "api.example.test"), Err(Reject::Names));
}

#[test]
fn bounded_reader_handles_fragments_zero_and_limit_without_truncating() {
    let mut data = [0u8; MAX_DER];
    let mut at = 0;
    let leaf = load(&mut data, |out| {
        let n = out.len().min(7).min(DNS.len() - at);
        out[..n].copy_from_slice(&DNS[at..at + n]);
        at += n;
        Ok(n)
    })
    .unwrap();
    assert_eq!(leaf, DNS);
    assert_eq!(dns(leaf, "api.example.test"), Ok(DnsComparison::Matches));
    assert_eq!(load(&mut data, |_| Ok(0)), Err(Reject::InputSize));
    assert_eq!(load(&mut data, |buf| Ok(buf.len() + 1)), Err(Reject::Read));
    assert_eq!(load(&mut data, |buf| Ok(buf.len())), Err(Reject::InputSize));
    let mut calls = 0;
    assert_eq!(
        load(&mut data, |buf| {
            calls += 1;
            Ok(if calls == 1 { buf.len() } else { 0 })
        })
        .unwrap()
        .len(),
        MAX_DER
    );
}

#[test]
fn verified_reader_shape_is_independent_from_signature_trust() {
    let mut damaged = DNS.to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 1; // Synthetic fixture, no real certificate or network.
    assert_eq!(
        dns(&damaged, "api.example.test"),
        Ok(DnsComparison::Matches)
    );
    // The Rust result contains only DNS metadata + date strings, never an
    // authenticated state, public key handle, or connection authority.
}
