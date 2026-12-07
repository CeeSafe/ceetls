#!/bin/sh
# Makes the chains of tests/vectors/x509/chain-*.pem with OpenSSL 3 (P-256 keys, valid for 100 years from the day
# they are made; the keys are not kept). Run from the package's directory, then tools/x509_certs_to_cee.py.
set -eu
O=${OPENSSL:-openssl}
OUT=tests/vectors/x509
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

key() { "$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$1.key" 2>/dev/null; }

# root NAME CN
root() {
    key "$1"
    "$O" req -x509 -key "$T/$1.key" -sha256 -days 36500 -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" -out "$OUT/chain-$1.pem" 2>/dev/null
}

# issue NAME CN ISSUER KEYNAME EXTENSIONS: a certificate for key KEYNAME (made if missing), signed by ISSUER
issue() {
    [ -f "$T/$4.key" ] || key "$4"
    "$O" req -new -key "$T/$4.key" -subj "/CN=$2" -out "$T/$1.csr" 2>/dev/null
    printf '%b' "$5" > "$T/$1.ext"
    "$O" x509 -req -in "$T/$1.csr" -CA "$OUT/chain-$3.pem" -CAkey "$T/$3.key" -set_serial "0x$(openssl rand -hex 8)" \
        -days 36500 -sha256 -extfile "$T/$1.ext" -out "$OUT/chain-$1.pem" 2>/dev/null
    [ "$1" = "$4" ] || cp "$T/$4.key" "$T/$1.key"
}

CA='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
leaf() { printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nauthorityKeyIdentifier=keyid\n' "$1"; }

root root "ceetls chain root"
root root2 "ceetls second root"
issue int "ceetls intermediate" root int "$CA"
issue leaf "leaf.chain.test" int leaf "$(leaf leaf.chain.test)"
# The same subject and key as `int`, signed by the second root: a cross-signed intermediate.
issue int-cross "ceetls intermediate" root2 int "$CA"
# pathLen 0, then a CA under it, then a leaf: one intermediate too many.
issue int-pl0 "ceetls pathlen 0" root int-pl0 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
issue int-under-pl0 "ceetls under pathlen 0" int-pl0 int-under-pl0 "$CA"
issue leaf-under-pl0 "deep.chain.test" int-under-pl0 leaf-under-pl0 "$(leaf deep.chain.test)"
# Name constraints: only names under good.test.
issue int-nc "ceetls constrained" root int-nc 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nnameConstraints=critical,permitted;DNS:good.test\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
issue leaf-nc-good "a.good.test" int-nc leaf-nc-good "$(leaf a.good.test)"
issue leaf-nc-bad "a.bad.test" int-nc leaf-nc-bad "$(leaf a.bad.test)"
# An issuer that is not a CA.
issue notca "ceetls not a CA" root notca 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyCertSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n'
issue leaf-under-notca "x.chain.test" notca leaf-under-notca "$(leaf x.chain.test)"
# A self-signed server certificate, to be trusted as it is.
key self
"$O" req -x509 -key "$T/self.key" -sha256 -days 36500 -subj "/CN=self.chain.test" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=DNS:self.chain.test" -out "$OUT/chain-self.pem" 2>/dev/null
