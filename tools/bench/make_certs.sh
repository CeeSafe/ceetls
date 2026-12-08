#!/bin/sh
# The benchmark's certificates (test keys, for nothing else): a P-256 CA with a P-256 leaf, and an RSA-2048 CA with
# an RSA-2048 leaf, each leaf for "localhost", valid for ten years. Every implementation loads these same files; the
# CAs' keys are thrown away.
set -eu
O=${OPENSSL:-openssl}
cd "$(dirname "$0")/certs"
gen() { # name, then genpkey's options
    n=$1
    shift
    $O genpkey "$@" -out "$n-ca.key"
    $O req -x509 -new -key "$n-ca.key" -out "$n-ca.pem" -days 3650 -subj "/CN=ceetls bench $n CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    $O genpkey "$@" -out "$n.key"
    $O req -new -key "$n.key" -out "$n.csr" -subj "/CN=localhost"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > ext.cnf
    $O x509 -req -in "$n.csr" -CA "$n-ca.pem" -CAkey "$n-ca.key" -CAcreateserial -out "$n.pem" -days 3650 \
        -extfile ext.cnf
    rm -f "$n.csr" "$n-ca.key" "$n-ca.srl" ext.cnf
}
gen ecdsa -algorithm EC -pkeyopt ec_paramgen_curve:P-256
gen rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
# The RSA key in DER as well, for the ceetls harness's primitives (ceetls's PEM reader is not public).
$O pkey -in rsa.key -outform DER -out rsa.key.der
