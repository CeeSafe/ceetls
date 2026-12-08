//! rustls's half of the TLS 1.3 benchmark (tools/bench.py): the same scenarios as tools/bench/ceetls, a client and
//! a server in one thread, their records passed in memory, each side's calls timed on their own.
//!
//!     bench_rustls <certificates directory> <scenario> <seconds>

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

#[cfg(feature = "aws-lc-rs")]
use rustls::crypto::aws_lc_rs as provider;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use rustls::crypto::ring as provider;

#[cfg(feature = "aws-lc-rs")]
const IMPL: &str = "rustls (aws-lc-rs)";
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
const IMPL: &str = "rustls (ring)";

const CHUNK: usize = 16384;

fn die(what: &str) -> ! {
    eprintln!("bench_rustls: {what}");
    std::process::exit(2);
}

#[derive(Default)]
struct Clocks {
    client: Duration,
    server: Duration,
}

/// Moves each side's records to the other until neither has any, timing each side's calls.
fn pump(c: &mut ClientConnection, s: &mut ServerConnection, k: &mut Clocks, buf: &mut Vec<u8>) {
    loop {
        let mut moved = false;
        loop {
            buf.clear();
            let t = Instant::now();
            let n = c.write_tls(buf).unwrap();
            k.client += t.elapsed();
            if n == 0 {
                break;
            }
            moved = true;
            let t = Instant::now();
            let mut rest = &buf[..];
            while !rest.is_empty() {
                s.read_tls(&mut rest).unwrap();
                if s.process_new_packets().is_err() {
                    die("the server refused the client's records");
                }
            }
            k.server += t.elapsed();
        }
        loop {
            buf.clear();
            let t = Instant::now();
            let n = s.write_tls(buf).unwrap();
            k.server += t.elapsed();
            if n == 0 {
                break;
            }
            moved = true;
            let t = Instant::now();
            let mut rest = &buf[..];
            while !rest.is_empty() {
                c.read_tls(&mut rest).unwrap();
                if c.process_new_packets().is_err() {
                    die("the client refused the server's records");
                }
            }
            k.client += t.elapsed();
        }
        if !moved {
            return;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        die("usage: bench_rustls <certificates> <scenario> <seconds>");
    }
    let (dir, scenario) = (&args[1], args[2].as_str());
    let budget = Duration::from_secs(args[3].parse().unwrap_or_else(|_| die("seconds")));
    let rsa = scenario == "handshake-rsa";
    let file = |name: &str| format!("{dir}/{name}");

    // One group and, on the client, one suite, as in every implementation's run.
    // ring's provider is deprecated for having no post-quantum group; X25519 alone is what is measured.
    #[allow(deprecated)]
    let base = provider::default_provider();
    let suite = match scenario {
        "bulk-aes256" => provider::cipher_suite::TLS13_AES_256_GCM_SHA384,
        "bulk-chacha" => provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        _ => provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
    };
    let kx = vec![provider::kx_group::X25519];
    let server_provider = Arc::new(CryptoProvider { kx_groups: kx.clone(), ..base.clone() });
    let client_provider = Arc::new(CryptoProvider { kx_groups: kx, cipher_suites: vec![suite], ..base });

    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(file(if rsa { "rsa.pem" } else { "ecdsa.pem" }))
            .unwrap_or_else(|_| die("the chain"))
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_file(file(if rsa { "rsa.key" } else { "ecdsa.key" }))
        .unwrap_or_else(|_| die("the key"));
    let mut server = ServerConfig::builder_with_provider(server_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap_or_else(|_| die("the certificate"));
    // Stateless tickets, one a connection, as the others send.
    server.ticketer = provider::Ticketer::new().unwrap();
    server.send_tls13_tickets = 1;
    let server = Arc::new(server);

    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(file(if rsa { "rsa-ca.pem" } else { "ecdsa-ca.pem" })).unwrap() {
        roots.add(ca.unwrap()).unwrap_or_else(|_| die("the CA"));
    }
    let resume = scenario == "resume";
    let mut client = ClientConfig::builder_with_provider(client_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !resume {
        client.resumption = rustls::client::Resumption::disabled();
    }
    let client = Arc::new(client);
    let name = ServerName::try_from("localhost").unwrap();

    let mut k = Clocks::default();
    let mut buf = Vec::with_capacity(CHUNK + 4096);
    let (mut count, mut bytes) = (0u64, 0u64);
    let connect = |k: &mut Clocks, buf: &mut Vec<u8>| {
        let t = Instant::now();
        let mut c = ClientConnection::new(client.clone(), name.clone()).unwrap();
        k.client += t.elapsed();
        let t = Instant::now();
        let mut s = ServerConnection::new(server.clone()).unwrap();
        k.server += t.elapsed();
        pump(&mut c, &mut s, k, buf);
        if c.is_handshaking() || s.is_handshaking() {
            die("the handshake did not finish");
        }
        (c, s)
    };
    let start = Instant::now();
    match scenario {
        "handshake-ecdsa" | "handshake-rsa" | "resume" => {
            if resume {
                let _ = connect(&mut Clocks::default(), &mut buf);
            }
            while start.elapsed() < budget {
                let (c, s) = connect(&mut k, &mut buf);
                let resumed = c.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
                if resumed != resume {
                    die(if resume { "not resumed" } else { "a full handshake resumed" });
                }
                let t = Instant::now();
                drop(c);
                k.client += t.elapsed();
                let t = Instant::now();
                drop(s);
                k.server += t.elapsed();
                count += 1;
            }
        }
        "bulk-aes128" | "bulk-aes256" | "bulk-chacha" => {
            let (mut c, mut s) = connect(&mut Clocks::default(), &mut buf);
            if c.negotiated_cipher_suite().map(|s| s.suite()) != Some(suite.suite()) {
                die("another suite was negotiated");
            }
            let data = vec![0x5au8; CHUNK];
            let mut got = vec![0u8; CHUNK];
            let begin = Instant::now();
            while begin.elapsed() < budget {
                let t = Instant::now();
                c.writer().write_all(&data).unwrap();
                k.client += t.elapsed();
                pump(&mut c, &mut s, &mut k, &mut buf);
                let mut have = 0;
                while have < CHUNK {
                    let t = Instant::now();
                    let n = s.reader().read(&mut got).unwrap_or_else(|_| die("the server read"));
                    k.server += t.elapsed();
                    if n == 0 {
                        die("the server read less than was sent");
                    }
                    have += n;
                }
                count += 1;
                bytes += CHUNK as u64;
            }
        }
        _ => die("unknown scenario"),
    }
    println!(
        "{{\"impl\": \"{IMPL}\", \"scenario\": \"{scenario}\", \"count\": {count}, \"bytes\": {bytes}, \"client_ns\": {}, \"server_ns\": {}}}",
        k.client.as_nanos(),
        k.server.as_nanos()
    );
}
