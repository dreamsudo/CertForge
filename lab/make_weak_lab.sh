#!/usr/bin/env bash
# =============================================================================
#  lab/make_weak_lab.sh -- build a throwaway PKI whose ROOT CA key is
#  deliberately weak (two close primes => Fermat-factorable). Produces a
#  chain.pem that looks like `openssl s_client -showcerts` output, so the
#  toolkit can be exercised end-to-end with NO live target.
#
#  The root private key is SHREDDED after the certs are built, so the only way
#  to "sign as the CA" afterwards is to recover it by factoring. Lab use only.
#
#  Usage:  ./lab/make_weak_lab.sh [LAB_DIR]     (default: weak_lab)
#          FORCE=1 ./lab/make_weak_lab.sh DIR   (overwrite a non-empty dir)
# =============================================================================
set -euo pipefail
umask 077

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# CertForge / PsypherLabs branding banner
source "${SELF_DIR}/../lib/banner.sh" 2>/dev/null && show_banner || true
LAB="${1:-weak_lab}"

# --- safety rails -----------------------------------------------------------
# Resolve LAB to an absolute path (works even if it doesn't exist yet).
LAB_ABS=""
if parent="$(cd "$(dirname "$LAB")" 2>/dev/null && pwd)"; then
  LAB_ABS="${parent}/$(basename "$LAB")"
fi
# Never operate on this script's own directory (that would delete the toolkit).
if [ -n "$LAB_ABS" ] && [ "$LAB_ABS" = "$SELF_DIR" ]; then
  echo "[-] Refusing to use the script's own directory ('$LAB') as the lab output." >&2
  echo "    Pick a different name, e.g.:  $0 weak_lab" >&2
  exit 1
fi
# Don't blow away a non-empty directory unless explicitly forced.
if [ -e "$LAB" ] && [ -n "$(ls -A "$LAB" 2>/dev/null)" ]; then
  if [ "${FORCE:-0}" != "1" ]; then
    echo "[-] '$LAB' exists and is not empty. Re-run with FORCE=1 to overwrite." >&2
    exit 1
  fi
  rm -rf -- "$LAB"
fi
mkdir -p "$LAB"
cd "$LAB"

echo "[+] Generating a deliberately weak (close-prime) 1024-bit ROOT CA key ..."
python3 - <<'PY'
import random, sympy
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

p = sympy.randprime(2**511, 2**512)
q = sympy.nextprime(p + random.randint(2, 10**6))   # q intentionally CLOSE to p
e = 65537
n = p * q
d = pow(e, -1, (p - 1) * (q - 1))
if p < q:
    p, q = q, p
key = rsa.RSAPrivateNumbers(
    p, q, d,
    rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
    rsa.RSAPublicNumbers(e, n),
).private_key()
open("root_ca.key", "wb").write(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption()))
print(f"    root modulus: {n.bit_length()} bits, |p-q| = {abs(p-q)}")
PY
chmod 600 root_ca.key

echo "[+] Self-signing the ROOT CA certificate ..."
openssl req -x509 -new -key root_ca.key -sha256 -days 3650 \
  -subj "/C=XX/O=Weak Lab/OU=PKI/CN=Weak Lab Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out root_ca.pem

echo "[+] Creating an INTERMEDIATE CA (normal key) signed by the root ..."
openssl genrsa -out web_ca.key 2048
openssl req -new -key web_ca.key \
  -subj "/C=XX/O=Weak Lab/OU=PKI/CN=Weak Lab Intermediate CA" -out web_ca.csr
openssl x509 -req -in web_ca.csr -CA root_ca.pem -CAkey root_ca.key -CAcreateserial \
  -days 1825 -sha256 \
  -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n") \
  -out web_ca.pem

echo "[+] Creating a LEAF/server certificate signed by the intermediate ..."
openssl genrsa -out server.key 2048
openssl req -new -key server.key \
  -subj "/C=XX/O=Weak Lab/CN=target.lab.local" -out server.csr
openssl x509 -req -in server.csr -CA web_ca.pem -CAkey web_ca.key -CAcreateserial \
  -days 825 -sha256 \
  -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:target.lab.local\n") \
  -out server.pem

echo "[+] Assembling chain.pem (leaf -> intermediate -> root) ..."
cat server.pem web_ca.pem root_ca.pem > chain.pem

echo "[!] Shredding the root private key (recover it by factoring to proceed) ..."
shred -u root_ca.key 2>/dev/null || rm -f root_ca.key
rm -f web_ca.csr server.csr *.srl   # tidy intermediates we don't need

echo
echo "[+] Lab ready in: $(pwd)"
echo "    chain.pem  : the 'fetched' certificate chain (feed this to the dry-run)"
echo "    root_ca.pem / web_ca.pem : the CA certs (usable by toolkit option [c])"
echo "    (the root PRIVATE key is gone; only the weak PUBLIC key survives in the certs)"
