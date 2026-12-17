#!/bin/sh
# Throwaway certificates for tests and local runs: a root, an intermediate, the
# claim-signing leaf of a web upload, the leaf of a capturing device, and a
# timestamp authority for the tests. Nothing outside <dir> trusts the root.
#
#   scripts/make-test-certs.sh <dir>
#     root.pem, ica.pem, chain.pem (leaf first), key.pem,
#     device-chain.pem, device-key.pem, tsa.pem, tsa-key.pem,
#     and ica-key.pem with ext.cnf for a stand-in CA
set -eu

dir="${1:?usage: make-test-certs.sh <dir>}"
mkdir -p "$dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

subject="/C=US/O=Whole Earth Labs LLC"
cat > "$work/ext.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation
extendedKeyUsage = emailProtection, 1.3.6.1.5.5.7.3.36, 1.3.6.1.4.1.62558.2.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[tsa]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF

new_key() { openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$1"; }
request() { openssl req -new -config "$work/ext.cnf" -key "$1" -subj "$subject/CN=$2" -out "$3"; }

new_key "$work/root.key"
openssl req -new -x509 -config "$work/ext.cnf" -extensions ca -key "$work/root.key" \
  -subj "$subject/CN=RealReel Test Root" -days 3650 -out "$dir/root.pem"

# issue <name> <common name> <section> <issuer cert> <issuer key> <key out> <days>
issue() {
  new_key "$6"
  request "$6" "$2" "$work/$1.csr"
  openssl x509 -req -in "$work/$1.csr" -CA "$4" -CAkey "$5" -days "$7" \
    -set_serial "0x$(openssl rand -hex 8)" -extfile "$work/ext.cnf" -extensions "$3" \
    -out "$work/$1.pem" 2>/dev/null
}
issue ica "RealReel Test Claim Signing CA" intermediate "$dir/root.pem" "$work/root.key" "$work/ica.key" 3650
issue leaf "RealReel Web" leaf "$work/ica.pem" "$work/ica.key" "$dir/key.pem" 180
issue device "RealReel Android" leaf "$work/ica.pem" "$work/ica.key" "$dir/device-key.pem" 180
issue tsa "RealReel Test TSA" tsa "$work/ica.pem" "$work/ica.key" "$dir/tsa-key.pem" 180

cat "$work/leaf.pem" "$work/ica.pem" > "$dir/chain.pem"
cat "$work/device.pem" "$work/ica.pem" > "$dir/device-chain.pem"
cp "$work/ica.pem" "$work/tsa.pem" "$work/ext.cnf" "$dir"
cp "$work/ica.key" "$dir/ica-key.pem"
chmod 600 "$dir/key.pem" "$dir/device-key.pem" "$dir/tsa-key.pem" "$dir/ica-key.pem"
