#!/usr/bin/env bash
# =============================================================================
#  run_tests.sh -- end-to-end regression suite for the PsypherLabs CTF toolkit.
#
#  Tests EVERYTHING that can be tested without external network / without
#  RsaCtfTool, and auto-SKIPs the few things that need them (clearly labelled).
#  Runs in an isolated temp sandbox; never touches your real repo's working dir.
#
#  Usage:
#    ./run_tests.sh                      # auto-detect repo (run from inside it)
#    ./run_tests.sh --repo DIR           # point at a generated repo
#    ./run_tests.sh --bootstrap FILE     # also test that bootstrap regenerates it
#
#  Exit code: 0 if no failures, 1 if any test FAILED (SKIPs don't fail the run).
# =============================================================================
set -uo pipefail   # NOT -e: many tests deliberately run commands that fail.

# ----------------------------------------------------------------------------- 
# arg parsing + repo/bootstrap detection
# -----------------------------------------------------------------------------
ARG_REPO=""; ARG_BOOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) ARG_REPO="$2"; shift 2 ;;
    --bootstrap) ARG_BOOT="$2"; shift 2 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SRC_REPO=""
for cand in "$ARG_REPO" "$SELF" "$SELF/ctf-tls-toolkit" "$(pwd)/ctf-tls-toolkit" "$(pwd)"; do
  [ -n "$cand" ] && [ -f "$cand/toolkit.sh" ] && { SRC_REPO="$(cd "$cand" && pwd)"; break; }
done
if [ -z "$SRC_REPO" ]; then
  echo "[-] Could not find the repo (a dir containing toolkit.sh)." >&2
  echo "    Run this from inside the generated repo, or pass --repo DIR." >&2
  exit 2
fi

# CertForge / PsypherLabs branding banner
source "$SRC_REPO/lib/banner.sh" 2>/dev/null && show_banner || true

BOOT=""
for cand in "$ARG_BOOT" "$SELF/bootstrap.sh" "$SRC_REPO/../bootstrap.sh" "$(pwd)/bootstrap.sh"; do
  [ -n "$cand" ] && [ -f "$cand" ] && { BOOT="$(cd "$(dirname "$cand")" && pwd)/$(basename "$cand")"; break; }
done

# -----------------------------------------------------------------------------
# sandbox + cleanup
# -----------------------------------------------------------------------------
WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

REPO="$WORK/repo"
cp -r "$SRC_REPO" "$REPO"
# don't carry a stale lab into the sandbox
rm -rf "$REPO/weak_lab" "$REPO"/ca_attack_* 2>/dev/null
TK="$REPO/toolkit.sh"
KEYS="$WORK/keys"; mkdir -p "$KEYS"

export NO_COLOR=1   # keep captured output free of ANSI escapes

# -----------------------------------------------------------------------------
# assertion helpers + counters
# -----------------------------------------------------------------------------
PASS=0; FAIL=0; SKIP=0; FAILED=()
hdr()  { echo; echo "=========== $* ==========="; }
pass() { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); FAILED+=("$*"); printf '  [FAIL] %s\n' "$*"; }
skip() { SKIP=$((SKIP+1)); printf '  [SKIP] %s\n' "$*"; }

run_ok()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
run_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$d (expected non-zero exit)"; else pass "$d"; fi; }
has()   { local d="$1" h="$2" n="$3"; case "$h" in *"$n"*) pass "$d" ;; *) fail "$d  (missing: '$n')" ;; esac; }
hasnt() { local d="$1" h="$2" n="$3"; case "$h" in *"$n"*) fail "$d  (unexpected: '$n')" ;; *) pass "$d" ;; esac; }
eq()    { local d="$1" got="$2" want="$3"; [ "$got" = "$want" ] && pass "$d" || fail "$d  (got '$got' want '$want')"; }
exists(){ local d="$1" p="$2"; [ -e "$p" ] && pass "$d" || fail "$d  (no file: $p)"; }
absent(){ local d="$1" p="$2"; [ ! -e "$p" ] && pass "$d" || fail "$d  (file present: $p)"; }

# run the interactive menu with a scripted stdin; echoes combined output.
menu() { local input="$1"; shift; printf '%b' "$input" | env "$@" timeout 60 bash "$TK" 2>&1; }

# sha256 of a public key (from a key file or a cert file)
pub_sha_key()  { openssl pkey  -in "$1" -pubout 2>/dev/null | openssl sha256; }
pub_sha_cert() { openssl x509  -in "$1" -noout -pubkey 2>/dev/null | openssl sha256; }
pub_sha_pub()  { openssl pkey -pubin -in "$1" 2>/dev/null | openssl sha256; }

# =============================================================================
hdr "A. Static checks (syntax, files, permissions)"
for f in toolkit.sh offline_dry_run.sh lib/attacks.sh lib/banner.sh lab/make_weak_lab.sh run_tests.sh; do
  [ -f "$REPO/$f" ] && run_ok "bash -n $f" bash -n "$REPO/$f" || skip "bash -n $f (absent)"
done
for f in tools/rsa_recover.py tools/fermat_attack.py tools/banner.py; do
  run_ok "python parses $f" python3 -c "import ast; ast.parse(open('$REPO/$f').read())"
done
for f in README.md toolkit.sh offline_dry_run.sh lib/attacks.sh lib/banner.sh \
         lab/make_weak_lab.sh tools/rsa_recover.py tools/fermat_attack.py tools/banner.py; do
  exists "exists: $f" "$REPO/$f"
done
for f in toolkit.sh offline_dry_run.sh lab/make_weak_lab.sh tools/rsa_recover.py; do
  [ -x "$REPO/$f" ] && pass "executable: $f" || fail "executable: $f (chmod +x missing)"
done

# =============================================================================
hdr "B. Bootstrap fidelity"
if [ -n "$BOOT" ]; then
  GEN="$WORK/gen"; mkdir -p "$GEN"
  if ( cd "$GEN" && bash "$BOOT" out >/dev/null 2>&1 ); then
    pass "bootstrap runs"
    diffs=0
    while IFS= read -r rel; do
      rel="${rel#./}"
      if [ -f "$GEN/out/$rel" ]; then
        diff -q "$SRC_REPO/$rel" "$GEN/out/$rel" >/dev/null 2>&1 || { diffs=$((diffs+1)); echo "      differs: $rel"; }
      else
        diffs=$((diffs+1)); echo "      missing in regen: $rel"
      fi
    done < <(cd "$SRC_REPO" && find . -type f ! -name 'run_tests.sh' ! -path './weak_lab/*' ! -path './ca_attack_*')
    [ "$diffs" -eq 0 ] && pass "regenerated files identical to source" || fail "regen differs in $diffs file(s)"
    # refuses to overwrite without FORCE, accepts with FORCE
    run_fail "bootstrap refuses existing dir without FORCE" bash -c "cd '$GEN' && bash '$BOOT' out"
    run_ok   "bootstrap overwrites with FORCE=1"            bash -c "cd '$GEN' && FORCE=1 bash '$BOOT' out"
  else
    fail "bootstrap runs"
  fi
else
  skip "bootstrap fidelity (no bootstrap.sh found; pass --bootstrap FILE)"
fi

# =============================================================================
hdr "C. Banner"
BAN="$(bash -c "source '$REPO/lib/banner.sh'; show_banner")"
has   "banner shows Psypher"            "$BAN" "Psypher"
has   "banner shows Labs"               "$BAN" "Labs"
has   "banner shows LAB/CTF notice"     "$BAN" "LAB / CTF USE ONLY"
hasnt "banner has no ANSI when NO_COLOR" "$BAN" $'\033'
BANTOOL="$(bash -c "source '$REPO/lib/banner.sh'; BANNER_TOOL_NAME=zzztool; show_banner")"
has   "banner honours BANNER_TOOL_NAME" "$BANTOOL" "zzztool"
if python3 -c "import rich" >/dev/null 2>&1; then
  run_ok "tools/banner.py runs (rich present)" python3 "$REPO/tools/banner.py"
else
  skip "tools/banner.py run (rich not installed)"
fi

# =============================================================================
hdr "D. Attack catalogue + dropdown picker"
N_ALL="$(bash -c "source '$REPO/lib/attacks.sh'; attack_names | wc -l" | tr -d ' ')"
eq "catalogue has 58 attacks" "$N_ALL" "58"
N_FORGE="$(bash -c "source '$REPO/lib/attacks.sh'; attack_names | while read a; do [ \"\$(attack_is_forge_usable \"\$a\")\" = yes ] && echo x; done | wc -l" | tr -d ' ')"
eq "46 attacks are forge-usable" "$N_FORGE" "46"
for pair in "fermat yes" "roca yes" "smallq yes" "cube_root no" "factordb no" "common_factors no" "nullattack no" "hastads no"; do
  set -- $pair; a="$1"; want="$2"
  got="$(bash -c "source '$REPO/lib/attacks.sh'; attack_is_forge_usable '$a'")"
  eq "forge-usable($a)=$want" "$got" "$want"
done
CAT="$(bash -c "source '$REPO/lib/attacks.sh'; print_catalog")"
has "catalogue prints group header" "$CAT" "Close primes"
has "catalogue prints legend"       "$CAT" "Legend:"

pick() { ( source "$REPO/lib/attacks.sh"; SELECTED_ATTACKS="$1"; ATTACKS_PRESET=0; choose_attacks <<< "$2" >/dev/null 2>&1; echo "$SELECTED_ATTACKS" ); }
eq "picker: numeric 1,3"                 "$(pick all '1,3')"                      "fermat,lehman"
eq "picker: mixed + invalid + dedup"     "$(pick all '1,fermat,roca,999,bogus')"  "fermat,roca"
eq "picker: 'all'"                       "$(pick fermat 'all')"                   "all"
eq "picker: blank keeps current"         "$(pick 'wiener,roca' '')"               "wiener,roca"
eq "picker: name selection"              "$(pick all 'wiener')"                   "wiener"
eq "picker: dedup names+index"           "$(pick all 'fermat,fermat,1')"          "fermat"

# =============================================================================
hdr "E. Math engine (tools/rsa_recover.py)"
# E0: selftest builds a weak key per attack and recovers each
ST="$(timeout 180 python3 "$REPO/tools/rsa_recover.py" --selftest 2>&1)"; ST_RC=$?
has "selftest: smallq PASS"      "$ST" "PASS: smallq"
has "selftest: fermat PASS"      "$ST" "PASS: fermat"
has "selftest: pollard_p_1 PASS" "$ST" "PASS: pollard_p_1"
has "selftest: pollard_rho PASS" "$ST" "PASS: pollard_rho"
has "selftest: wiener PASS"      "$ST" "PASS: wiener"
has "selftest: batch_gcd PASS"   "$ST" "PASS: batch_gcd"
[ "$ST_RC" -eq 0 ] && pass "selftest exit 0" || fail "selftest exit 0 (got $ST_RC)"

# Build a set of weak (and one strong) keys for CLI-level tests.
python3 - "$KEYS" <<'PY'
import sys, random, sympy
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa
d=sys.argv[1]
def writepub(n,e,path):
    pub=rsa.RSAPublicNumbers(e,n).public_key()
    open(path,"wb").write(pub.public_bytes(S.Encoding.PEM,S.PublicFormat.SubjectPublicKeyInfo))
# smallq: tiny prime * big prime
p=1009; q=sympy.nextprime(random.randint(2**255,2**256)); writepub(p*q,65537,f"{d}/smallq_pub.pem")
# wiener: small private exponent d
p=sympy.randprime(2**255,2**256); q=sympy.randprime(2**255,2**256)
while q==p: q=sympy.randprime(2**255,2**256)
phi=(p-1)*(q-1); dd=3
import math
while math.gcd(dd,phi)!=1: dd+=2
e=pow(dd,-1,phi); writepub(p*q,e,f"{d}/wiener_pub.pem")
# two moduli sharing a prime (batch-gcd breakable)
r=sympy.randprime(2**255,2**256)
writepub(r*sympy.randprime(2**255,2**256),65537,f"{d}/share1_pub.pem")
writepub(r*sympy.randprime(2**255,2**256),65537,f"{d}/share2_pub.pem")
# two independent (coprime) moduli -> batch-gcd finds nothing
writepub(sympy.randprime(2**255,2**256)*sympy.randprime(2**255,2**256),65537,f"{d}/cop1_pub.pem")
writepub(sympy.randprime(2**255,2**256)*sympy.randprime(2**255,2**256),65537,f"{d}/cop2_pub.pem")
print("keys built")
PY
# strong 2048-bit key (negative test)
openssl genrsa -out "$KEYS/strong.key" 2048 >/dev/null 2>&1
openssl rsa -in "$KEYS/strong.key" -pubout -out "$KEYS/strong_pub.pem" >/dev/null 2>&1

# E1: smallq recovery yields a valid key matching the pubkey
out="$(python3 "$REPO/tools/rsa_recover.py" --publickey "$KEYS/smallq_pub.pem" --attack smallq 2>/dev/null)"
printf '%s' "$out" > "$KEYS/smallq_priv.pem"
has "smallq: emits private key" "$out" "BEGIN RSA PRIVATE KEY"
eq  "smallq: recovered key matches pubkey" "$(pub_sha_key "$KEYS/smallq_priv.pem")" "$(pub_sha_pub "$KEYS/smallq_pub.pem")"

# E2: wiener recovery
out="$(python3 "$REPO/tools/rsa_recover.py" --publickey "$KEYS/wiener_pub.pem" --attack wiener 2>/dev/null)"
printf '%s' "$out" > "$KEYS/wiener_priv.pem"
eq  "wiener: recovered key matches pubkey" "$(pub_sha_key "$KEYS/wiener_priv.pem")" "$(pub_sha_pub "$KEYS/wiener_pub.pem")"

# E3: parse a CERTIFICATE (not a bare pubkey) -- uses the lab root CA cert
"$REPO/lab/make_weak_lab.sh" "$REPO/weak_lab" >/dev/null 2>&1
out="$(python3 "$REPO/tools/rsa_recover.py" --publickey "$REPO/weak_lab/root_ca.pem" --attack fermat 2>/dev/null)"
printf '%s' "$out" > "$KEYS/labroot_priv.pem"
eq  "cert input: fermat recovers from a cert" "$(pub_sha_key "$KEYS/labroot_priv.pem")" "$(pub_sha_cert "$REPO/weak_lab/root_ca.pem")"

# E4: NO FALSE POSITIVE -- strong key, bounded fermat, must fail with no output
out="$(python3 "$REPO/tools/rsa_recover.py" --publickey "$KEYS/strong_pub.pem" --attack fermat --max-iter 20000 2>/dev/null)"; rc=$?
[ "$rc" -ne 0 ] && pass "strong key: fermat exits non-zero" || fail "strong key: fermat exits non-zero"
[ -z "$out" ]   && pass "strong key: no key emitted"        || fail "strong key: no key emitted"

# E5: unsupported attack offline -> skip + non-zero
out="$(python3 "$REPO/tools/rsa_recover.py" --publickey "$KEYS/strong_pub.pem" --attack roca 2>&1)"; rc=$?
has "offline roca: notes it's unsupported" "$out" "RsaCtfTool"
[ "$rc" -ne 0 ] && pass "offline roca: exits non-zero" || fail "offline roca: exits non-zero"

# E6: batch-gcd breaks shared-prime keys, leaves coprime keys alone
out="$(python3 "$REPO/tools/rsa_recover.py" --batch-gcd "$KEYS/share1_pub.pem" "$KEYS/share2_pub.pem" 2>/dev/null)"; rc=$?
cnt="$(printf '%s' "$out" | grep -c 'BEGIN RSA PRIVATE KEY')"
eq "batch-gcd: recovers both shared keys" "$cnt" "2"
[ "$rc" -eq 0 ] && pass "batch-gcd: exit 0 on success" || fail "batch-gcd: exit 0 on success"
run_fail "batch-gcd: coprime keys -> non-zero" python3 "$REPO/tools/rsa_recover.py" --batch-gcd "$KEYS/cop1_pub.pem" "$KEYS/cop2_pub.pem"

# =============================================================================
hdr "F. Minimal Fermat tool (tools/fermat_attack.py)"
out="$(python3 "$REPO/tools/fermat_attack.py" --publickey "$REPO/weak_lab/root_ca.pem" 2>/dev/null)"
printf '%s' "$out" > "$KEYS/fa_priv.pem"
eq "fermat_attack.py recovers the lab root key" "$(pub_sha_key "$KEYS/fa_priv.pem")" "$(pub_sha_cert "$REPO/weak_lab/root_ca.pem")"

# =============================================================================
hdr "G. Lab generator + safety guards"
exists "lab: chain.pem"   "$REPO/weak_lab/chain.pem"
exists "lab: root_ca.pem" "$REPO/weak_lab/root_ca.pem"
exists "lab: web_ca.pem"  "$REPO/weak_lab/web_ca.pem"
exists "lab: server.pem"  "$REPO/weak_lab/server.pem"
absent "lab: root key shredded" "$REPO/weak_lab/root_ca.key"
# chain has exactly 3 certs
nc="$(grep -c 'BEGIN CERTIFICATE' "$REPO/weak_lab/chain.pem")"
eq "lab: chain has 3 certs" "$nc" "3"
# guard 1: refuses its own dir
run_fail "lab guard: refuses script's own dir" bash -c "cd '$REPO' && ./lab/make_weak_lab.sh lab"
exists "lab guard: lib/ dir untouched" "$REPO/lab/make_weak_lab.sh"
# guard 2: refuses non-empty without FORCE, accepts with FORCE
run_fail "lab guard: refuses non-empty w/o FORCE" "$REPO/lab/make_weak_lab.sh" "$REPO/weak_lab"
run_ok   "lab guard: FORCE=1 overwrites"          env FORCE=1 "$REPO/lab/make_weak_lab.sh" "$REPO/weak_lab"

# =============================================================================
hdr "H. Offline pipeline (split -> identify -> recover -> forge -> verify)"
DRY="$(cd "$REPO" && ./offline_dry_run.sh weak_lab 2>&1)"
has "dry-run: identifies ROOT"        "$DRY" "ROOT"
has "dry-run: key matches cert"       "$DRY" "key matches cert: YES"
has "dry-run: forged cert verifies"   "$DRY" "myclient.crt: OK"
has "dry-run: reports SUCCESS"        "$DRY" "SUCCESS"
exists "dry-run: produced myclient.crt" "$REPO/weak_lab/myclient.crt"
# forged cert properties
CRTTXT="$(openssl x509 -in "$REPO/weak_lab/myclient.crt" -noout -text 2>/dev/null)"
has "forged cert: CN=forged-client"    "$CRTTXT" "forged-client"
has "forged cert: clientAuth EKU"      "$CRTTXT" "TLS Web Client Authentication"
has "forged cert: CA:FALSE"            "$CRTTXT" "CA:FALSE"
run_ok "forged cert: openssl verify against root" \
  openssl verify -CAfile "$REPO/weak_lab/root_ca.pem" "$REPO/weak_lab/myclient.crt"

# =============================================================================
hdr "I. Toolkit menu branches (driven non-interactively)"
# quit
O="$(menu 'q\n')";                         has "menu: shows banner"          "$O" "Psypher"
                                           has "menu: clean exit on q"       "$O" "Exiting."
# EOF (closed stdin)
O="$(printf '' | NO_COLOR=1 timeout 30 bash "$TK" 2>&1)"; has "menu: EOF exits cleanly" "$O" "EOF"
# list catalogue (press_enter consumes the blank line)
O="$(menu 'l\n\nq\n')";                    has "menu [l]: prints catalogue"  "$O" "Close primes"
# invalid choice
O="$(menu 'z\nq\n')";                      has "menu: invalid choice msg"    "$O" "Invalid choice"
# select attack then confirm it stuck
O="$(menu 's\nwiener\nq\n')";              has "menu [s]: selection echoed"  "$O" "Selected: wiener"
                                           has "menu [s]: header updates"    "$O" "Attacks selected: wiener"
# [b] input validation: invalid host (no network reached)
O="$(menu 'b\n-bad-\n\nq\n')";             has "menu [b]: rejects bad host"  "$O" "invalid host"
# [b] input validation: invalid port
O="$(menu 'b\nlocalhost\nabc\n\nq\n')";    has "menu [b]: rejects bad port"  "$O" "invalid port"

# [a] scan: keep (none) then quit -- artifacts must survive
SCAN="$WORK/scan_keep"; mkdir -p "$SCAN"; cp "$REPO/weak_lab/chain.pem" "$SCAN/chain.pem"
O="$(cd "$SCAN" && printf '%b' 'a\nnone\n\nq\n' | NO_COLOR=1 timeout 30 bash "$TK" 2>&1)"
has    "menu [a]: lists artifacts"     "$O" "chain.pem"
exists "menu [a]: 'none' keeps file"   "$SCAN/chain.pem"
# [a] scan: delete all -> artifact gone
SCAN2="$WORK/scan_del"; mkdir -p "$SCAN2"; cp "$REPO/weak_lab/chain.pem" "$SCAN2/chain.pem"
( cd "$SCAN2" && printf '%b' 'a\nall\ny\n\nq\n' | NO_COLOR=1 timeout 30 bash "$TK" >/dev/null 2>&1 )
absent "menu [a]: 'all'+confirm deletes file" "$SCAN2/chain.pem"

# [c] forge-from-existing, offline engine, from inside the lab dir
CDIR="$WORK/cflow"; cp -r "$REPO/weak_lab" "$CDIR"
O="$(cd "$CDIR" && printf '%b' 'c\nforged-client\n443\nq\n' | NO_COLOR=1 ATTACKS=fermat timeout 90 bash "$TK" 2>&1)"
has "menu [c]: uses offline engine"    "$O" "offline engine"
has "menu [c]: recovers ROOT CA key"   "$O" "Recovered ROOT CA key"
has "menu [c]: forged cert verifies"   "$O" "myclient.crt: OK"

# =============================================================================
hdr "J. RsaCtfTool integration"
RCT=""
[ -n "${RSACTFTOOL:-}" ] && [ -f "${RSACTFTOOL:-}" ] && RCT="$RSACTFTOOL"
[ -z "$RCT" ] && command -v RsaCtfTool.py >/dev/null 2>&1 && RCT="$(command -v RsaCtfTool.py)"
if [ -n "$RCT" ] && python3 "$RCT" --help >/dev/null 2>&1; then
  ln -sf "$RCT" "$REPO/RsaCtfTool.py"
  O="$(menu 'q\n')"
  has "RsaCtfTool detected by toolkit" "$O" "RsaCtfTool:"
  CDIR2="$WORK/cflow_rct"; cp -r "$REPO/weak_lab" "$CDIR2"; ln -sf "$RCT" "$CDIR2/RsaCtfTool.py" 2>/dev/null
  O="$(cd "$CDIR2" && printf '%b' 'c\nforged-client\n443\nq\n' | NO_COLOR=1 ATTACKS=fermat timeout 180 bash "$REPO/toolkit.sh" 2>&1)"
  has "RsaCtfTool path forges a cert" "$O" "myclient.crt: OK"
  rm -f "$REPO/RsaCtfTool.py"
else
  skip "RsaCtfTool tests (RsaCtfTool.py not found/runnable; symlink it and set \$RSACTFTOOL)"
fi

# =============================================================================
hdr "K. Live mTLS (loopback openssl s_server)"
PORT=14443
port_up() { timeout 6 bash -c "until (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null; do sleep 0.2; done" 2>/dev/null; }
start_server() { # $1 = verify flag: -Verify (require) or -verify (request)
  cat "$REPO/weak_lab/web_ca.pem" "$REPO/weak_lab/root_ca.pem" > "$WORK/send_chain.pem"
  ( cd "$REPO/weak_lab" && exec openssl s_server -accept "$PORT" -www -quiet \
      -cert server.pem -key server.key -cert_chain "$WORK/send_chain.pem" \
      "$1" 1 -CAfile root_ca.pem ) >"$WORK/sserver.log" 2>&1 &
  SERVER_PID=$!
}
stop_server() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; SERVER_PID=""; sleep 0.3; }

# probe: can we bind/connect on loopback at all?
start_server -verify
if port_up "$PORT"; then
  # K1/K2 via curl (the toolkit's own client) -- robust across TLS versions.
  #  K1: with the forged cert, a require-cert server returns HTTP 200 over mTLS.
  #  K2: with no cert (force TLS 1.2 so rejection is a hard handshake failure),
  #      curl exits non-zero. -k skips server-name checks (cert CN != 127.0.0.1);
  #      it does NOT affect whether the server accepts our CLIENT cert.
  stop_server; start_server -Verify
  if port_up "$PORT"; then
    code="$(curl -s -k --cert "$REPO/weak_lab/myclient.crt" --key "$REPO/weak_lab/myclient.key" \
            --cacert "$REPO/weak_lab/root_ca.pem" -o /dev/null -w '%{http_code}' \
            "https://127.0.0.1:$PORT/" 2>/dev/null)"
    [ "$code" = "200" ] && pass "mTLS: forged cert accepted (HTTP 200 over mTLS)" \
                        || fail "mTLS: forged cert accepted (HTTP 200 over mTLS) -- got '$code'"
    curl -s -k --tlsv1.2 --tls-max 1.2 --cacert "$REPO/weak_lab/root_ca.pem" \
         -o /dev/null "https://127.0.0.1:$PORT/" 2>/dev/null
    [ "$?" -ne 0 ] && pass "mTLS: server rejects missing client cert" \
                  || fail "mTLS: server rejects missing client cert"
  else
    skip "mTLS require-cert subtests (server didn't come up)"
  fi
  stop_server
  # K3: full [b] flow against a live (optional-cert) server
  start_server -verify
  if port_up "$PORT"; then
    O="$(cd "$WORK" && printf '%b' "b\nlocalhost\n$PORT\n\nq\n" | NO_COLOR=1 ATTACKS=fermat timeout 120 bash "$TK" 2>&1)"
    has "[b] live: fetched + split chain"  "$O" "Splitting chain"
    has "[b] live: identified ROOT"        "$O" "ROOT"
    has "[b] live: forged cert verifies"   "$O" "myclient.crt: OK"
  else
    skip "[b] live flow (server didn't come up)"
  fi
  stop_server
else
  stop_server
  skip "live mTLS section (couldn't bind/connect loopback s_server in this environment)"
fi

# =============================================================================
hdr "SUMMARY"
echo "  PASS: $PASS    FAIL: $FAIL    SKIP: $SKIP"
if [ "$FAIL" -gt 0 ]; then
  echo; echo "  Failed tests:"
  for t in "${FAILED[@]}"; do echo "    - $t"; done
  exit 1
fi
echo "  All good."
exit 0
