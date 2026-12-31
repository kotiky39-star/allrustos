#!/bin/sh
# WP16.5.3: generate X.509 validation test fixtures on the HOST with
# OpenSSL and store them as base64 TEXT in abi/tests/fixtures/x509/
# (the repository is pushed through a UTF-8-only channel, so no binary
# .der files). Private keys are throwaway, live in a temp dir and are
# deleted; only public certificates are committed. QAH itself has no
# openssl and never runs this script.
#
# All certificates are valid 2026-01-01..2036-01-01 UTC unless noted;
# host tests validate at now=2028-06-01T00:00:00Z (1843430400).
set -eu
cd "$(dirname "$0")/.."
OUT=abi/tests/fixtures/x509
mkdir -p "$OUT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
touch index.txt
echo 1000 > serial.txt
mkdir newcerts
cat > ca.cnf <<'EOF'
[ca]
default_ca = ca_default
[ca_default]
database = index.txt
serial = serial.txt
new_certs_dir = newcerts
default_md = sha256
policy = policy_any
unique_subject = no
copy_extensions = none
[policy_any]
commonName = supplied
EOF

START=260101000000Z
END=360101000000Z

ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" 2>/dev/null; }
ec_key384() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" 2>/dev/null; }
csr() { openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null; }

# extfile <name> <lines...>
extfile() {
    name=$1; shift
    { echo "[ext]"; for line in "$@"; do echo "$line"; done; } > "$name.ext"
}

CA_BC="basicConstraints=critical,CA:true"
CA_KU="keyUsage=critical,keyCertSign,cRLSign"
LEAF_BC="basicConstraints=critical,CA:false"
LEAF_KU="keyUsage=critical,digitalSignature"
LEAF_EKU="extendedKeyUsage=serverAuth"
SAN_API="subjectAltName=DNS:api.example.test,DNS:*.wild.example.test"

# sign <out> <issuer> <csr> <extname> [start] [end] [extra ca args...]
sign() {
    out=$1; issuer=$2; req=$3; ext=$4; start=${5:-$START}; end=${6:-$END}
    if [ $# -gt 6 ]; then shift 6; else set --; fi
    openssl ca -batch -notext -config ca.cnf -cert "$issuer.crt" \
        -keyfile "$issuer.key" -in "$req.csr" -out "$out.crt" \
        -startdate "$start" -enddate "$end" \
        -extfile "$ext.ext" -extensions ext "$@" >/dev/null 2>&1
}
# selfsign <name> <cn> <extname> [extra ca args...]
selfsign() {
    name=$1; cn=$2; ext=$3; shift 3
    csr "$name" "$cn"
    openssl ca -batch -notext -selfsign -config ca.cnf -keyfile "$name.key" \
        -in "$name.csr" -out "$name.crt" -startdate "$START" -enddate "$END" \
        -extfile "$ext.ext" -extensions ext "$@" >/dev/null 2>&1
}

# --- main EC chain: root -> inter(pathlen:0) -> leaf -----------------
extfile ca "$CA_BC" "$CA_KU" "subjectKeyIdentifier=hash"
extfile ca_pl0 "basicConstraints=critical,CA:true,pathlen:0" "$CA_KU" \
    "subjectKeyIdentifier=hash"
extfile leaf "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" "$SAN_API" \
    "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid"
ec_key root;    selfsign root "QAH Test Root" ca
ec_key inter;   csr inter "QAH Test Intermediate"; sign inter root inter ca_pl0
ec_key leaf;    csr leaf "api.example.test";       sign leaf inter leaf leaf

# --- RSA root: PKCS#1 v1.5 leaf and RSA-PSS leaf ---------------------
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-root.key 2>/dev/null
selfsign rsa-root "QAH RSA Root" ca
ec_key rsa-leaf; csr rsa-leaf "api.example.test"; sign rsa-leaf rsa-root rsa-leaf leaf
ec_key pss-leaf; csr pss-leaf "api.example.test"
sign pss-leaf rsa-root pss-leaf leaf "$START" "$END" \
    -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
    -sigopt rsa_mgf1_md:sha256

# --- Ed25519 root + leaf ----------------------------------------------
openssl genpkey -algorithm ED25519 -out ed-root.key 2>/dev/null
csr ed-root "QAH Ed25519 Root"
openssl ca -batch -notext -selfsign -config ca.cnf -keyfile ed-root.key \
    -in ed-root.csr -out ed-root.crt -startdate "$START" -enddate "$END" \
    -extfile ca.ext -extensions ext -md null >/dev/null 2>&1
ec_key ed-leaf; csr ed-leaf "api.example.test"
openssl ca -batch -notext -config ca.cnf -cert ed-root.crt \
    -keyfile ed-root.key -in ed-leaf.csr -out ed-leaf.crt \
    -startdate "$START" -enddate "$END" \
    -extfile leaf.ext -extensions ext -md null >/dev/null 2>&1

# --- unknown root ------------------------------------------------------
ec_key other-root; selfsign other-root "Other Root" ca
ec_key other-leaf; csr other-leaf "api.example.test"
sign other-leaf other-root other-leaf leaf

# --- non-CA intermediate ------------------------------------------------
extfile nonca "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" "$SAN_API"
ec_key nonca; csr nonca "Not A CA"; sign nonca root nonca nonca
ec_key nonca-leaf; csr nonca-leaf "api.example.test"
sign nonca-leaf nonca nonca-leaf leaf

# --- pathLen violation: root -> pl-inter(pathlen:0) -> pl-sub -> leaf --
ec_key pl-inter; csr pl-inter "PathLen Intermediate"
sign pl-inter root pl-inter ca_pl0
ec_key pl-sub; csr pl-sub "PathLen Sub CA"; sign pl-sub pl-inter pl-sub ca
ec_key pl-leaf; csr pl-leaf "api.example.test"; sign pl-leaf pl-sub pl-leaf leaf

# --- expired intermediate (2026..2027), leaf valid to 2036 ------------
ec_key exp-inter; csr exp-inter "Short Lived Intermediate"
sign exp-inter root exp-inter ca 260101000000Z 270101000000Z
ec_key exp-leaf; csr exp-leaf "api.example.test"
sign exp-leaf exp-inter exp-leaf leaf

# --- leaf negatives -----------------------------------------------------
extfile leaf_eku_client "$LEAF_BC" "$LEAF_KU" "extendedKeyUsage=clientAuth" "$SAN_API"
ec_key eku-leaf; csr eku-leaf "api.example.test"
sign eku-leaf inter eku-leaf leaf_eku_client

extfile leaf_ku_enc "$LEAF_BC" "keyUsage=critical,keyEncipherment" "$LEAF_EKU" "$SAN_API"
ec_key ku-leaf; csr ku-leaf "api.example.test"
sign ku-leaf inter ku-leaf leaf_ku_enc

extfile leaf_cn_only "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU"
ec_key cn-leaf; csr cn-leaf "api.example.test"
sign cn-leaf inter cn-leaf leaf_cn_only

extfile leaf_unknown_crit "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" "$SAN_API" \
    "1.2.3.4=critical,DER:05:00"
ec_key crit-leaf; csr crit-leaf "api.example.test"
sign crit-leaf inter crit-leaf leaf_unknown_crit

extfile leaf_ca_true "$CA_BC" "$CA_KU" "$LEAF_EKU" "$SAN_API"
ec_key ca-leaf; csr ca-leaf "api.example.test"
sign ca-leaf inter ca-leaf leaf_ca_true

extfile leaf_wild "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" \
    "subjectAltName=DNS:*.example.test"
ec_key wild-leaf; csr wild-leaf "wild"; sign wild-leaf inter wild-leaf leaf_wild

extfile leaf_partial_wild "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" \
    "subjectAltName=DNS:a*.example.test,DNS:foo.*.example.test"
ec_key pwild-leaf; csr pwild-leaf "pwild"
sign pwild-leaf inter pwild-leaf leaf_partial_wild

extfile leaf_ip "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" \
    "subjectAltName=IP:192.0.2.41,IP:2001:db8::1,DNS:api.example.test"
ec_key ip-leaf; csr ip-leaf "ip"; sign ip-leaf inter ip-leaf leaf_ip

# 65 SAN entries (limit is 64)
sans="subjectAltName=DNS:api.example.test"
i=1; while [ $i -lt 65 ]; do sans="$sans,DNS:h$i.example.test"; i=$((i+1)); done
extfile leaf_many_san "$LEAF_BC" "$LEAF_KU" "$LEAF_EKU" "$sans"
ec_key manysan-leaf; csr manysan-leaf "many"
sign manysan-leaf inter manysan-leaf leaf_many_san

# 33 extensions (limit is 32): 4 standard + 29 custom non-critical
{ echo "[ext]"; echo "$LEAF_BC"; echo "$LEAF_KU"; echo "$LEAF_EKU"; echo "$SAN_API"
  i=1; while [ $i -le 29 ]; do echo "1.2.3.4.$i=DER:05:00"; i=$((i+1)); done
} > leaf_many_ext.ext
ec_key manyext-leaf; csr manyext-leaf "manyext"
sign manyext-leaf inter manyext-leaf leaf_many_ext

# --- CA negatives --------------------------------------------------------
extfile ca_no_certsign "$CA_BC" "keyUsage=critical,digitalSignature"
ec_key noku-inter; csr noku-inter "No CertSign Intermediate"
sign noku-inter root noku-inter ca_no_certsign
ec_key noku-leaf; csr noku-leaf "api.example.test"
sign noku-leaf noku-inter noku-leaf leaf

extfile ca_eku_client "$CA_BC" "$CA_KU" "extendedKeyUsage=clientAuth"
ec_key eku-inter; csr eku-inter "ClientAuth Intermediate"
sign eku-inter root eku-inter ca_eku_client
ec_key ekuca-leaf; csr ekuca-leaf "api.example.test"
sign ekuca-leaf eku-inter ekuca-leaf leaf

# --- deep chain: root -> d1..d7 -> leaf (9 certs, limit is 8) -----------
prev=root
i=1
while [ $i -le 7 ]; do
    ec_key "d$i"; csr "d$i" "Deep $i"; sign "d$i" "$prev" "d$i" ca
    prev="d$i"; i=$((i+1))
done
ec_key deep-leaf; csr deep-leaf "api.example.test"
sign deep-leaf d7 deep-leaf leaf

# --- cross-signed loop A<->B, no root ------------------------------------
ec_key loop-a; ec_key loop-b
selfsign loop-b "Loop B" ca
csr loop-a "Loop A"; sign loop-a loop-b loop-a ca
csr loop-b "Loop B"; sign loop-b2 loop-a loop-b ca
ec_key loop-leaf; csr loop-leaf "api.example.test"
sign loop-leaf loop-a loop-leaf leaf

# --- P-384 chain (SHA-384) and cross hash/curve pairings -------------------
ec_key384 p384-root; selfsign p384-root "QAH Test P-384 Root" ca -md sha384
ec_key384 p384-inter; csr p384-inter "QAH Test P-384 Intermediate"
sign p384-inter p384-root p384-inter ca_pl0 "$START" "$END" -md sha384
ec_key384 p384-leaf; csr p384-leaf "api.example.test"
sign p384-leaf p384-inter p384-leaf leaf "$START" "$END" -md sha384
# P-256 leaf under the P-384 intermediate, signed SHA-384.
ec_key p384ca-p256leaf; csr p384ca-p256leaf "api.example.test"
sign p384ca-p256leaf p384-inter p384ca-p256leaf leaf "$START" "$END" -md sha384
# Leaf under the P-384 intermediate signed SHA-256 (default_md).
ec_key384 p384ca-leaf-sha256; csr p384ca-leaf-sha256 "api.example.test"
sign p384ca-leaf-sha256 p384-inter p384ca-leaf-sha256 leaf
# P-384 leaf under a P-256 intermediate, signed SHA-384.
ec_key p256ca-root; selfsign p256ca-root "QAH Test Root" ca
ec_key p256ca-inter; csr p256ca-inter "QAH Test Intermediate"
sign p256ca-inter p256ca-root p256ca-inter ca_pl0
ec_key384 p256ca-leaf-sha384; csr p256ca-leaf-sha384 "api.example.test"
sign p256ca-leaf-sha384 p256ca-inter p256ca-leaf-sha384 leaf "$START" "$END" -md sha384

# --- emit base64 text ------------------------------------------------------
cd - >/dev/null
for crt in "$TMP"/*.crt; do
    name=$(basename "$crt" .crt)
    # loop-b is only the bootstrap self-signed cert for the loop.
    [ "$name" = loop-b ] && continue
    openssl x509 -in "$crt" -outform DER -out "$TMP/$name.der" 2>/dev/null
    base64 -w 64 "$TMP/$name.der" > "$OUT/$name.der.b64"
    echo "$name $(wc -c < "$TMP/$name.der") bytes"
done
