//! Offline leaf metadata viewer. No network or credential/source access.
#![no_std]
#![no_main]

#[path = "../cert_metadata.rs"]
mod cert_metadata;

use cert_metadata::{DnsComparison, MAX_DER, Reject};
use userland::{Args, entry, println};

entry!(main);

fn reject(error: Reject) -> i32 {
    println!(
        "cert-inspect: refused {}; not authenticated; no network",
        error.label()
    );
    2
}

fn main(args: Args) -> i32 {
    if args.count() != 3 {
        println!("usage: cert-inspect DNS-HOST DER-FILE");
        return reject(Reject::Host);
    }
    let (Some(host), Some(path)) = (args.get(1), args.get(2)) else {
        return reject(Reject::Host);
    };
    if !cert_metadata::dns_host(host.as_bytes()) {
        return reject(Reject::Host);
    }
    // WP11.4.2: io::File вместо ручных open/read/close; метки Reject прежние.
    let mut file = match userland::io::File::open(path, userland::open_flags::O_RDONLY) {
        Ok(file) => file,
        Err(_) => return reject(Reject::Read),
    };
    let mut bytes = [0u8; MAX_DER];
    let contents = cert_metadata::load(&mut bytes, |out| {
        file.read(out).map_err(|_| Reject::Read)
    });
    if file.close().is_err() {
        return reject(Reject::Read);
    }
    let metadata = match contents.and_then(|data| cert_metadata::inspect(data, host.as_bytes())) {
        Ok(value) => value,
        Err(e) => return reject(e),
    };
    println!(
        "cert-inspect: notBefore={} notAfter={}",
        metadata.before, metadata.after
    );
    println!(
        "cert-inspect: host={} {}; metadata only; not authenticated; no network",
        host,
        metadata.dns.label()
    );
    if metadata.dns == DnsComparison::Matches {
        0
    } else {
        3
    }
}
