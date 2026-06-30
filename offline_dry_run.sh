#!/usr/bin/env bash
# =============================================================================
#  offline_dry_run.sh -- exercise the whole flow with NO live target and NO
#  RsaCtfTool, using a chain.pem produced by lab/make_weak_lab.sh.
#
#    chain split -> identify root -> recover CA key (Fermat) -> forge -> verify
#
#  Usage:  ./offline_dry_run.sh [LAB_DIR]   (default ./weak_lab)
# =============================================================================
set -euo pipefail
umask 077
shopt -s nullglob
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# CertForge / PsypherLabs branding banner
source "${SCRIPT_DIR}/lib/banner.sh" 2>/dev/null && show_banner || true
RECOVER="${SCRIPT_DIR}/tools/rsa_recover.py"

LAB="${1:-weak_lab}"
[ -s "${LAB}/chain.pem" ] || { echo "[-] ${LAB}/chain.pem not found. Run lab/make_weak_lab.sh ${LAB} first." >&2; exit 1; }
cd "$LAB"
HOST="forged-client"

echo "==> [1/5] Splitting chain.pem (same awk as the toolkit) ..."
awk '/BEGIN CERTIFICATE/{c++;f=sprintf("cert%d.pem",c)} f{print>f} /END CERTIFICATE/{if(f)close(f)}' chain.pem
echo "    -> $(ls cert*.pem | tr '\n' ' ')"

echo "==> [2/5] Identifying the self-signed ROOT CA ..."
ROOT=""
for f in cert*.pem; do
  info="$(openssl x509 -in "$f" -noout -subject -issuer -text)"
  grep -q 'CA:TRUE' <<<"$info" || continue
  s="$(grep '^subject=' <<<"$info" | head -1)"; s="${s#subject=}"
  i="$(grep '^issuer='  <<<"$info" | head -1)"; i="${i#issuer=}"
  if [ "$s" = "$i" ]; then echo "    $f -> ROOT ($s)"; ROOT="$f"; else echo "    $f -> intermediate"; fi
done
[ -n "$ROOT" ] || { echo "[-] no self-signed root found" >&2; exit 1; }
cp "$ROOT" root_ca.pem

echo "==> [3/5] Recovering the ROOT CA private key by factoring (Fermat) ..."
openssl x509 -in root_ca.pem -pubkey -noout > root_ca_pub.pem
python3 "$RECOVER" --publickey root_ca_pub.pem --attack fermat > root_ca_priv.pem
chmod 600 root_ca_priv.pem
kf="$(openssl pkey -in root_ca_priv.pem -pubout | openssl sha256)"
cf="$(openssl x509 -in root_ca.pem -noout -pubkey | openssl sha256)"
[ "$kf" = "$cf" ] && echo "    key matches cert: YES" || { echo "    MISMATCH" >&2; exit 1; }

echo "==> [4/5] Forging a client cert signed by the recovered root ..."
openssl genrsa -out myclient.key 2048 2>/dev/null
openssl req -new -key myclient.key -out myclient.csr \
  -subj "/C=XX/ST=CTF/L=Lab/O=CTF Client/OU=RedTeam/CN=${HOST}"
cat > myclient.ext <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:${HOST}
EOF
openssl x509 -req -in myclient.csr -CA root_ca.pem -CAkey root_ca_priv.pem \
  -CAcreateserial -out myclient.crt -days 365 -sha256 -extfile myclient.ext 2>/dev/null

echo "==> [5/5] Verifying the forged client cert ..."
if openssl verify -CAfile root_ca.pem myclient.crt; then
  echo
  echo "[+] SUCCESS: end-to-end flow completed offline."
  echo "    client subject : $(openssl x509 -in myclient.crt -noout -subject | sed 's/^subject=//')"
  echo "    signed by      : $(openssl x509 -in myclient.crt -noout -issuer  | sed 's/^issuer=//')"
else
  echo "[-] verification failed" >&2; exit 1
fi
