#!/bin/sh
# ADR 0002 §3: ceetls against real clients, through ceetls_web and httpserver (web/examples/https).
# Needs OpenSSL 3 (s_client), curl built on it, and nghttp2's h2load; on macOS, Homebrew's openssl@3, curl and
# nghttp2. Run from the repository: tools/interop.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OPENSSL=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
CURL=${CURL:-$(ls /opt/homebrew/opt/curl/bin/curl 2>/dev/null || echo curl)}
H2LOAD=${H2LOAD:-h2load}
CA="$ROOT/tests/vectors/pem/default.crt"
PORT=${PORT:-8443}
WORK=$(mktemp -d)
trap 'kill $SERVER 2>/dev/null; rm -rf "$WORK"' EXIT

(cd "$ROOT/web/examples/https" && ceesafec build >/dev/null)
"$ROOT/web/examples/https/out/https" "$CA" "$ROOT/tests/vectors/pem/a.pkcs8.key" "$PORT" >/dev/null &
SERVER=$!
sleep 2
URL="https://localhost:$PORT"
fail() { echo "FAIL: $1"; exit 1; }

[ "$("$CURL" -s --http2 --cacert "$CA" "$URL/" -w '%{http_version}')" = "hello over ceetls
2" ] || fail "curl over HTTP/2"
[ "$("$CURL" -s --http1.1 --cacert "$CA" "$URL/" -w '%{http_version}')" = "hello over ceetls
1.1" ] || fail "curl over HTTP/1.1"
got=$("$CURL" -s --http2 --cacert "$CA" "$URL/bytes/5000000" | shasum | cut -c1-40)
want=$(python3 -I -c "import hashlib;print(hashlib.sha1(bytes(97+i%26 for i in range(5000000))).hexdigest())")
[ "$got" = "$want" ] || fail "a 5 MB body"
echo "curl: HTTP/2, HTTP/1.1 and a 5 MB body"

for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    for group in X25519 P-256; do
        echo | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -CAfile "$CA" \
            -ciphersuites "$suite" -groups "$group" 2>&1 | grep -q "Cipher is $suite" || fail "$suite on $group"
    done
done
echo "s_client: every suite on either group"

retry=$(echo | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -groups X448:X25519 -msg 2>&1 \
    | grep -c "ServerHello")
[ "$retry" = 2 ] || fail "a HelloRetryRequest"
echo "s_client: a HelloRetryRequest (a share for X448 only)"

(sleep 1; echo) | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -sess_out "$WORK/s" \
    >/dev/null 2>&1
(sleep 1; echo) | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -sess_in "$WORK/s" 2>&1 \
    | grep -q "^Reused, TLSv1.3" || fail "resumption"
echo "s_client: resumption with a ticket"

# ADR 0003 §2.4: a server with an RSA certificate (tests/vectors/pem/rsa.crt, self-signed for rsa.example.com) signs
# with RSA-PSS, under whichever of SHA-256, SHA-384 and SHA-512 the client allows.
RSA_PORT=$((PORT + 1))
"$ROOT/web/examples/https/out/https" "$ROOT/tests/vectors/pem/rsa.crt" "$ROOT/tests/vectors/pem/rsa.key" "$RSA_PORT" \
    >/dev/null &
RSA_SERVER=$!
trap 'kill $SERVER $RSA_SERVER 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 2
for sigalg in rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 rsa_pss_rsae_sha512; do
    echo | "$OPENSSL" s_client -connect "127.0.0.1:$RSA_PORT" -servername rsa.example.com \
        -CAfile "$ROOT/tests/vectors/pem/rsa.crt" -verify_return_error -sigalgs "$sigalg" 2>&1 \
        | grep -q "Verify return code: 0 (ok)" || fail "s_client with an RSA certificate, $sigalg"
done
echo "s_client: an RSA certificate, RSA-PSS with SHA-256, SHA-384 and SHA-512"

# ADR 0003 §2.8: TLS 1.2, every suite for either certificate, on either group; the RSA certificate signing the
# ServerKeyExchange with RSA-PSS and PKCS#1 v1.5; a resumption with a ticket; the refusals.
for cipher in ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305; do
    for group in X25519:P-256 P-256; do
        echo | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -CAfile "$CA" -tls1_2 \
            -cipher "$cipher" -groups "$group" -verify_return_error 2>&1 | grep -q "TLSv1.2, Cipher is $cipher" \
            || fail "TLS 1.2: $cipher on $group"
    done
done
for cipher in ECDHE-RSA-AES128-GCM-SHA256 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-CHACHA20-POLY1305; do
    for sigalg in rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 rsa_pss_rsae_sha512 RSA+SHA256 RSA+SHA384 RSA+SHA512; do
        echo | "$OPENSSL" s_client -connect "127.0.0.1:$RSA_PORT" -servername rsa.example.com \
            -CAfile "$ROOT/tests/vectors/pem/rsa.crt" -verify_return_error -tls1_2 -cipher "$cipher" -sigalgs "$sigalg" \
            2>&1 | grep -q "TLSv1.2, Cipher is $cipher" || fail "TLS 1.2: $cipher signed with $sigalg"
    done
done
[ "$("$CURL" -s --tlsv1.2 --tls-max 1.2 --http2 --cacert "$CA" "$URL/" -w '%{http_version}')" = "hello over ceetls
2" ] || fail "curl over TLS 1.2"
(sleep 1; echo) | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -tls1_2 -sess_out "$WORK/s12" \
    >/dev/null 2>&1
(sleep 1; echo) | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -servername localhost -tls1_2 -sess_in "$WORK/s12" \
    2>&1 | grep -q "^Reused, TLSv1.2" || fail "TLS 1.2 resumption"
echo | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -tls1_2 -fallback_scsv 2>&1 | grep -q "alert number 86" \
    || fail "TLS_FALLBACK_SCSV gets inappropriate_fallback"
# s_client has -no_ems from OpenSSL 3.1 on; Ubuntu 24.04's 3.0 does not, and the unit tests and tlsfuzzer cover it.
if "$OPENSSL" s_client -help 2>&1 | grep -q -- "-no_ems"; then
    NO_EMS=$(echo | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -tls1_2 -no_ems 2>&1 || true)  # it fails: refused
    echo "$NO_EMS" | grep -q "alert number 40" \
        || { echo "$NO_EMS" | tail -20; fail "no extended master secret gets handshake_failure"; }
    # ADR 0003 §2.8, amendment 1: a server with the extended master secret optional takes the client, with RFC
    # 5246's master secret, and gives it nothing to resume (no session ID, no ticket).
    EMS_PORT=$((PORT + 3))
    "$ROOT/web/examples/https/out/https" "$CA" "$ROOT/tests/vectors/pem/a.pkcs8.key" "$EMS_PORT" --ems-optional \
        >/dev/null &
    EMS_SERVER=$!
    sleep 2
    for cipher in ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305; do
        OPTIONAL=$( (sleep 1; echo) | "$OPENSSL" s_client -connect "127.0.0.1:$EMS_PORT" -servername localhost \
            -CAfile "$CA" -verify_return_error -tls1_2 -no_ems -cipher "$cipher" -sess_out "$WORK/noems" 2>&1 || true)
        echo "$OPTIONAL" | grep -q "Extended master secret: no" && echo "$OPTIONAL" | grep -q "Cipher is $cipher" \
            || { echo "$OPTIONAL" | tail -20; kill $EMS_SERVER; fail "$cipher without the extended master secret, when optional"; }
        [ ! -s "$WORK/noems" ] || { kill $EMS_SERVER; fail "a session without the extended master secret is resumable"; }
    done
    kill $EMS_SERVER
else
    echo "skipped: $("$OPENSSL" version) has no -no_ems"
fi
(sleep 1; echo R; sleep 1) | "$OPENSSL" s_client -connect "127.0.0.1:$PORT" -tls1_2 -msg 2>&1 \
    | grep -q "warning no_renegotiation" || fail "renegotiation gets no_renegotiation"
echo "TLS 1.2: every suite and signature, curl, resumption, and the refusals (fallback, no EMS, renegotiation), and no EMS when optional"

# ADR 0003 §2.6: a server that requires a client certificate from web_tls's test CA, in TLS 1.3 and 1.2.
MTLS_PORT=$((PORT + 2))
X509="$ROOT/tests/vectors/x509"
"$ROOT/web/examples/https/out/https" "$CA" "$ROOT/tests/vectors/pem/a.pkcs8.key" "$MTLS_PORT" "$X509/web-ca.pem" \
    >/dev/null &
MTLS_SERVER=$!
trap 'kill $SERVER $RSA_SERVER $MTLS_SERVER 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 2
for version in -tls1_3 -tls1_2; do
    printf 'GET / HTTP/1.0\r\n\r\n' | "$OPENSSL" s_client -connect "127.0.0.1:$MTLS_PORT" -servername localhost \
        -CAfile "$CA" $version -cert "$X509/web-client.pem" -key "$X509/web-client.key" -ign_eof 2>&1 \
        | grep -q "hello over ceetls" || fail "a client certificate, $version"
    printf 'GET / HTTP/1.0\r\n\r\n' | "$OPENSSL" s_client -connect "127.0.0.1:$MTLS_PORT" -servername localhost \
        -CAfile "$CA" $version -ign_eof 2>&1 | grep -q "hello over ceetls" && fail "no client certificate, $version"
done
echo "s_client: a required client certificate, in TLS 1.3 and 1.2; none refused"

out=$(printf '\026\003\001\000\005\001\000\000\001\000' | nc -w 2 127.0.0.1 "$PORT" | od -An -tx1 | tr -d ' \n')
[ "$out" = "15030300020232" ] || fail "a truncated ClientHello gets decode_error"
echo "a truncated ClientHello: decode_error"

if command -v "$H2LOAD" >/dev/null; then
    "$H2LOAD" -n 10000 -c 1 -m 100 "$URL/" 2>&1 | grep -q "10000 succeeded, 0 failed, 0 errored" || fail "h2load"
    "$H2LOAD" -n 2000 -c 20 -m 100 "$URL/bytes/65536" 2>&1 | grep -q "2000 succeeded, 0 failed" || fail "h2load bodies"
    echo "h2load: 10 000 requests on 100 streams; 2 000 64 KiB bodies on 20 connections"
fi
echo "interop: all passed"
