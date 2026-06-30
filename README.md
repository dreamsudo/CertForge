<h1 align="center">CertForge</h1>

<p align="center">
  <strong>Recover deliberately-weak certificate-authority keys and forge mutual-TLS client certificates.</strong><br>
  A hands-on toolkit and teaching lab for the weak-PKI failure class — built for CTFs and authorised testing.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/use-LAB%20%2F%20CTF%20ONLY-c0392b" alt="Lab/CTF only">
  <img src="https://img.shields.io/badge/shell-bash-4EAA25" alt="bash">
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB" alt="python">
  <img src="https://img.shields.io/badge/openssl-1.1.1%2B%20%7C%203.x-721412" alt="openssl">
  <img src="https://img.shields.io/badge/tests-115%20passing-2f7d32" alt="tests passing">
</p>

<p align="center">
  <img src="images/banner.jpg" width="760" alt="CertForge launch — banner and main menu">
</p>

> [!WARNING]
> **LAB / CTF USE ONLY.** Every attack here is gated on a *planted* cryptographic weakness.
> Against a properly generated key it produces nothing — the bundled test suite explicitly
> verifies the engine **fails** on a real 2048-bit key. CertForge is built to teach how weak
> PKI fails, not to break real systems. Use it only on infrastructure you own or are
> explicitly authorised to test.

---

## What it is

CertForge walks the full **mutual-TLS bypass** end to end. It takes a certificate authority's
certificate, **recovers the CA private key by factoring it** (only possible against weak keys),
**forges a client certificate** signed as that CA, and uses it to authenticate to a server that
demands client certificates.

```
   CA certificate ──► recover CA private key ──► forge client cert ──► open the mTLS door
    (public)           (factor the weak key)      (sign as the CA)      (server accepts → HTTP 200)
```

Why it's safe: recovery only works against keys with a known structural flaw — close primes,
a tiny private exponent, shared primes, ROCA. A normal random 2048-bit key has none of these,
so the attacks run to their bound and return nothing. The weakness in the practice lab is
*planted on purpose*; remove it and the tool is inert.

---

## Quick start

```bash
git clone https://github.com/dreamsudo/CertForge.git
cd CertForge

# dependencies (Kali / externally-managed Python)
pip install --break-system-packages cryptography sympy

# build the deliberately-weak practice lab (a full CA chain you can attack safely)
./lab/make_weak_lab.sh weak_lab

# launch the toolkit FROM INSIDE the lab, so it can see the CA certs
cd weak_lab
../toolkit.sh
```

In the menu, type one key per line:

1. `s` then `1` — selects the **fermat** attack (the lab's planted weakness is close primes)
2. `c` then `target.lab.local` then `443` — recovers the CA key and forges the cert

You'll see **`myclient.crt: OK`** — you've recovered the weak CA's private key and forged a
client certificate that the CA trusts. That's the whole attack, offline, in two steps.

> [!TIP]
> New here? Read the **[Pocket Manual](POCKET_MANUAL.md)** — it has both recipes (offline and
> live) keystroke-by-keystroke and the three usual gotchas.

---

## See it in action

**The full live flow** (`[b]`) — fetch a running server's certificate chain, identify and
recover its weak root, forge a client certificate, and complete the mutual-TLS handshake:

<p align="center">
  <img src="images/running.jpg" width="820" alt="CertForge live flow: fetch chain, recover root key, forge client cert, mTLS handshake">
</p>

**The run report** — the add-on reporter turns any run into a self-contained HTML panel (and a
SIEM-ready JSON line). Every field shown is *independently re-verified* by the reporter, so it
doubles as an external check on the run:

<p align="center">
  <img src="images/cert_visual.jpg" width="820" alt="CertForge HTML run report showing SUCCESS, recovered key, and forged certificate details">
</p>

---

## How it works

Every run is the same five stages, whether driven live or offline:

1. **Obtain the chain** — fetched off a live TLS connection (`[b]`) or read from local files (`[c]`).
2. **Identify the CA** — the self-signed certificate (subject == issuer) is the root trust anchor.
3. **Recover the private key** — the selected attack factors the public modulus `n` into `p · q`,
   then rebuilds the private exponent. Milliseconds against the weak lab root; nothing against a real key.
4. **Forge a client certificate** — a fresh client key is signed with the *recovered* CA key,
   stamped with a client-auth EKU and `CA:FALSE`, so it verifies exactly like a legitimate cert.
5. **Verify and use** — checked with `openssl verify`, then presented to the mTLS server (→ HTTP 200).

---

## The menu

| Key | Does | You give it | Outcome |
|-----|------|-------------|---------|
| `s` | choose recovery attack(s) | a number, a name, several, or `all` | sets which math is tried |
| `l` | list the attack catalogue | — | reference only |
| `b` | **live** full flow | host + port of a running server | fetch → recover → forge → mTLS test |
| `c` | **offline** forge | host + port (port is a test step) | recover → forge from local CA certs |
| `a` | scan / clean artifacts | `none`, `all`, or `1 3 5` | lists, optionally deletes |
| `q` | quit | — | — |

Run the toolkit from inside the directory holding the CA certs (the lab dir), and run any test
server in a **separate terminal** — the menu only takes single letters.

---

## The attack catalogue

CertForge ships a catalogue of **58** named factoring techniques — Fermat and the close-prime
family, Pollard rho / p−1, Williams p+1, ECM, the quadratic sieves, Wiener and Boneh–Durfee for
small private exponents, batch-GCD for shared primes, ROCA, and more — grouped by the weakness
each one exploits. A `*` marks the **46** that recover a key from the public key alone (the ones
that can drive a forge).

<p align="center">
  <img src="images/attacks.jpg" width="820" alt="CertForge attack catalogue: close-prime and general factoring families">
</p>

The bundled offline engine (`tools/rsa_recover.py`) implements six of these — enough for the lab
and the most instructive cases. Installing [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
and exporting `RSACTFTOOL` unlocks the full set; the toolkit uses it automatically when present.
The cryptography behind every attack is explained in the Full Manual.

---

## Reporting

```bash
# after any run, turn the artifacts into an HTML panel + a JSON-Lines record
python3 certforge_report.py weak_lab --attack fermat --open
```

`--open` shows the HTML in your browser; every run also **appends one JSON object** to
`certforge-results.jsonl`, so the file becomes a running log you can `tail -f` into Splunk/ELK or
`jq` over. Add `--mtls 127.0.0.1:24443` to record a live test, or `--log run.log` to mine a
captured run. Full options are in the Full Manual.

---

## Documentation

- **[Pocket Manual](POCKET_MANUAL.md)** — quick start, the two recipes, and common gotchas. Start here.
- **[Full Manual](FULL_MANUAL.md)** — every capability in depth, the complete attack catalogue, the
  reporter's JSON schema, the test suite, *and* the cryptography behind each attack. It doubles as
  courseware — read it to understand *why* each technique works and why none of it touches a real key.

---

## Requirements

| Need | Why | Notes |
|------|-----|-------|
| `bash`, `openssl`, `python3` | the toolkit, certs, and recovery engine | OpenSSL 1.1.1+/3.x, Python 3.8+ |
| `cryptography`, `sympy` (pip) | key generation + number theory | `pip install --break-system-packages …` on Kali |
| `fzf` *(optional)* | nicer attack picker | falls back to a numbered menu |
| `RsaCtfTool` *(optional)* | unlocks all 58 attacks | else the offline engine is used |

Verify your install at any time with `./run_tests.sh` (expect a long list of `PASS` lines).

---

## Repository layout

```
CertForge/
├── toolkit.sh              # interactive menu (main entry point)
├── offline_dry_run.sh      # full pipeline, non-interactive, offline
├── run_tests.sh            # 115-check automated suite
├── bootstrap.sh            # self-extracting repo generator
├── certforge_report.py     # add-on HTML + JSONL reporter
├── POCKET_MANUAL.md        # quick start
├── FULL_MANUAL.md          # complete manual + crypto field guide
├── lib/      -> attacks.sh, banner.sh
├── lab/      -> make_weak_lab.sh        (the deliberately-weak CA generator)
├── tools/    -> rsa_recover.py, fermat_attack.py, banner.py
├── tests/    -> it_test.py              (PTY interactive-menu test)
└── images/   -> screenshots
```

---

## Disclaimer

CertForge is an educational and CTF tool. The cryptanalysis it performs is standard and textbook,
and it provides no real-world offensive uplift — it succeeds only against keys with a deliberately
planted weakness and is tested to fail on strong keys. You are responsible for where you point it:
use it only on systems you own or are explicitly authorised to test.

<p align="center"><sub>CertForge · PsypherLabs · v1.0.0 — Lab / CTF use only.</sub></p>
