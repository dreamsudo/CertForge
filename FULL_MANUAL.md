# CertForge — Complete Manual & Field Guide

**CertForge** by **PsypherLabs** — version 1.0.0
*A hands-on toolkit and teaching environment for certificate-authority key
recovery and mutual-TLS client-certificate forging.*

> **LAB / CTF USE ONLY.** Every attack in CertForge is gated on a *planted
> cryptographic weakness*. Against a properly generated key it produces nothing.
> It is built to teach how weak PKI fails — not to break real systems. Use it
> only on infrastructure you own or are explicitly authorised to test.

---

## Table of contents

1. [What CertForge is](#1-what-certforge-is)
2. [Who it's for](#2-who-its-for)
3. [The safety model — why this is a lab tool](#3-the-safety-model)
4. [Background: how mutual TLS works](#4-background-how-mutual-tls-works)
5. [The attack chain, step by step](#5-the-attack-chain-step-by-step)
6. [The cryptography behind the attacks](#6-the-cryptography-behind-the-attacks)
7. [Installation](#7-installation)
8. [The practice lab](#8-the-practice-lab)
9. [The interactive toolkit — every menu option](#9-the-interactive-toolkit)
10. [The attack catalogue — all 58 techniques](#10-the-attack-catalogue)
11. [The offline recovery engine](#11-the-offline-recovery-engine)
12. [The reporter — HTML panels & SIEM JSON](#12-the-reporter)
13. [The automated test suite](#13-the-automated-test-suite)
14. [The self-extracting bootstrap](#14-the-self-extracting-bootstrap)
15. [End-to-end walkthroughs](#15-end-to-end-walkthroughs)
16. [Output artifacts reference](#16-output-artifacts-reference)
17. [Troubleshooting](#17-troubleshooting)
18. [Extending CertForge](#18-extending-certforge)
19. [FAQ](#19-faq)
20. [Glossary](#20-glossary)
21. [Appendix: file tree & command reference](#21-appendix)

---

## 1. What CertForge is

CertForge is a self-contained toolkit that demonstrates, end to end, what happens
when a certificate authority is built on a **weak RSA key**. It performs four
things in sequence:

1. **Obtains** a CA's certificate — either fetched live off a TLS connection or
   read from a local file.
2. **Recovers** the CA's *private* key by factoring the public modulus. This
   succeeds only when the key carries a known weakness.
3. **Forges** a brand-new client certificate and signs it with the recovered CA
   key, so it chains to — and is trusted by — that CA.
4. **Uses** the forged certificate to authenticate to a server that requires
   client certificates (mutual TLS), proving the bypass.

It ships with everything needed to see this happen safely: a generator that builds
a deliberately weak CA chain, an offline math engine that performs the recovery, an
interactive menu that drives the whole pipeline, an add-on reporter that produces
polished HTML and machine-readable JSON, and a 115-check automated test suite that
proves every part works — including that the recovery **fails** on a strong key.

### What's in the box

| Component | File | Purpose |
|-----------|------|---------|
| Interactive toolkit | `toolkit.sh` | menu-driven pipeline (the main entry point) |
| Offline pipeline | `offline_dry_run.sh` | runs the whole flow non-interactively against the lab |
| Recovery engine | `tools/rsa_recover.py` | transparent, dependency-light factoring engine |
| Minimal Fermat tool | `tools/fermat_attack.py` | zero-dependency close-prime factoriser |
| Attack catalogue | `lib/attacks.sh` | the 58 named techniques + a dropdown picker |
| Banner | `lib/banner.sh`, `tools/banner.py` | the PsypherLabs banner (bash + `rich`) |
| Practice lab | `lab/make_weak_lab.sh` | builds a deliberately weak CA chain |
| Reporter | `certforge_report.py` | HTML panel + JSONL record from run artifacts |
| Test suite | `run_tests.sh`, `tests/it_test.py` | 115 automated checks incl. a live PTY menu test |
| Distribution | `bootstrap.sh` | one self-extracting script that writes the whole repo |

---

## 2. Who it's for

- **CTF players** facing a "recover the CA key / forge a client cert" challenge and
  wanting a reliable, well-understood toolchain instead of ad-hoc one-liners.
- **Students and instructors** learning or teaching applied cryptography and PKI —
  the recovery engine is written to be *read*, and this manual doubles as
  courseware.
- **Red teamers and pentesters** building intuition for the *weak-PKI* failure
  class (close primes, shared primes, ROCA, small private exponents) in a safe
  range before encountering it in a sanctioned engagement.
- **Blue teamers** who want to see exactly what the artifacts and logs of such an
  attack look like, and to practise ingesting them (the reporter emits SIEM-ready
  JSON for precisely this).

---

## 3. The safety model

CertForge is deliberately constructed so that it provides **no real-world offensive
uplift**. This is not a disclaimer bolted on afterward — it is a property of how the
tool works.

**Recovery is gated on weakness.** Every factoring technique here exploits a
*specific structural flaw*. Fermat's method needs the two prime factors to sit close
together. Pollard *p−1* needs `p−1` to be smooth. Wiener needs a tiny private
exponent. Batch-GCD needs two keys that share a prime. ROCA needs the Infineon
RSALib prime structure. A correctly generated modern RSA key has **none** of these:
its primes are large, far apart, and randomly chosen; its private exponent is full
length; it shares no factors with anyone. Run any of these attacks against such a
key and they run to their bound and return nothing.

**This is tested, not asserted.** Section E of the automated suite includes
`strong key: fermat exits non-zero` and `strong key: no key emitted` — the engine is
explicitly verified to *fail* on a real 2048-bit key. The whole point of the lab is
that the weakness is *planted*; remove it and the tool is inert.

**Scope is narrow by design.** CertForge does not discover targets, scan networks,
evade detection, exfiltrate data, or persist. It operates on a CA certificate you
hand it (or fetch from a server you point it at) and produces a certificate. The
live demonstration runs against a local `openssl s_server` you start yourself.

**Use it lawfully.** Only against systems you own or are authorised to test. The
techniques are textbook and the lab is synthetic; the responsibility for where you
point it is yours.

---

## 4. Background: how mutual TLS works

Ordinary HTTPS authentication is **one-directional**. When you connect to a website,
your browser verifies the *server's* certificate against a trusted CA, but the server
identifies *you* by some other means — a password, a session cookie, an API token.
The client is never asked to prove its identity with a certificate.

**Mutual TLS (mTLS)** makes authentication **two-directional**. The server is
configured to *require a client certificate*. During the handshake the server sends a
`CertificateRequest`; the client must present a certificate, and the server refuses to
complete the handshake unless that certificate is valid and **signed by a CA the
server trusts**. Both ends now prove their identity cryptographically.

```
   One-way TLS                        Mutual TLS
   ───────────                        ──────────
   client ── verifies ──► server      client ◄── verifies ──► server
            (cert)                              (both certs)
   server identifies client           server REQUIRES a client cert
   by password / token / cookie       signed by a CA it trusts
```

mTLS is common in zero-trust networks, service meshes, IoT fleets, banking back-ends,
and enterprise VPNs — anywhere a server must be certain of *which client* is calling.

**Why this matters for the attack.** The server's trust decision reduces to a single
question: *is this client certificate signed by our CA?* If an attacker can obtain the
CA's signing key, they can mint a client certificate that answers "yes" — and walk
straight in. CertForge demonstrates exactly this, against a CA whose key was made
recoverable on purpose. Note the asymmetry: if the connection were plain one-way TLS,
there would be *no client certificate to forge* and nothing to attack. The entire
exercise exists because mTLS gates access on a client cert.

---

## 5. The attack chain, step by step

Every CertForge run is the same five logical stages, whether driven live (`[b]`) or
offline (`[c]`):

**Stage 1 — Obtain the chain.**
Live: `openssl s_client` connects to the target and captures the certificates the
server presents (leaf → intermediate → root). Offline: the CA certs are already on
disk.

**Stage 2 — Identify the CA.**
The chain is split into individual certificates and each is classified. The
*self-signed* certificate whose subject equals its issuer is the **root CA** — that's
the trust anchor and the thing worth attacking. (Real servers usually *don't* send the
root, which is one reason real-world chains give you nothing to attack; the lab server
sends it on purpose.)

**Stage 3 — Recover the CA private key.**
The CA certificate contains the public modulus `n` and exponent `e`. The selected
attack(s) attempt to factor `n` into `p · q`. With `p` and `q` known, the private
exponent `d` is reconstructed and a complete private key is written out. Against the
lab's weak root this takes milliseconds; against a real key it fails.

**Stage 4 — Forge a client certificate.**
A fresh client key and CSR are generated, then signed *with the recovered CA key*,
stamped with a client-authentication Extended Key Usage and `CA:FALSE`. Because it was
signed by the genuine CA key, it verifies against the CA exactly like a legitimately
issued certificate.

**Stage 5 — Verify and use.**
The forged certificate is checked with `openssl verify` against the CA, and then
presented to the mTLS server. A `200` response (or a server-side `verify return:1`)
confirms acceptance.

---

## 6. The cryptography behind the attacks

This section is the educational heart of CertForge. You can run the tool without it,
but understanding *why* each attack works is the point.

### 6.1 RSA in one paragraph

An RSA key is built from two large random primes `p` and `q`. Their product
`n = p · q` is the **modulus**, made public. A public exponent `e` (almost always
65537) is chosen, and the **private exponent** `d` is computed as the modular inverse
of `e` modulo `φ(n) = (p−1)(q−1)`. The public key is `(n, e)`; the private key is `d`
(plus `p`, `q` for speed). Anyone can encrypt or verify with `(n, e)`; only the holder
of `d` can decrypt or **sign**. The entire security of RSA rests on one assumption:
**you cannot factor `n` back into `p` and `q`** when the primes are large and random.

For a certificate authority, `d` is the *signing* key. Recover `p` and `q`, rebuild
`d`, and you can sign anything the CA could — including forged certificates.

### 6.2 Why a "weak key" is recoverable

Factoring a random 2048-bit modulus is infeasible. But the difficulty collapses when
the primes were generated carelessly. Each attack family below targets a different
mistake.

### 6.3 Close primes — Fermat's method *(the lab's planted weakness)*

If `p` and `q` are close together, `n` sits just below the square of their midpoint.
Fermat's insight: any odd `n` can be written as a difference of two squares,
`n = a² − b² = (a−b)(a+b)`. Start at `a = ⌈√n⌉` and step `a` upward, checking whether
`a² − n` is a perfect square. When it is, `b = √(a² − n)`, and the factors fall out as
`a − b` and `a + b`. The number of steps grows with how far apart the primes are — so
when `|p − q|` is small, the answer appears almost immediately.

CertForge's lab builds a root whose two primes differ by only a few hundred thousand
(`|p − q| ≈ 259324` in a typical build), so Fermat finds them in a few iterations. A
properly random key has primes differing by hundreds of *bits*, putting Fermat's
search billions of years out of reach. *This is the single weakness the default lab
demonstrates.* Related variants in the catalogue: `hart`, `lehman`, `londahl`,
`kraitchik`.

### 6.4 A small factor — Pollard rho, Brent, ECM

If one prime is much smaller than the other, **Pollard's rho** finds it by iterating a
pseudo-random function modulo `n` and watching for a cycle whose period reveals a
factor — efficient when a factor is small. **Brent's** variant speeds up the same
idea. **ECM** (the elliptic-curve method) generalises this: its running time depends on
the size of the *smallest* factor, so it excels at pulling one moderate prime out of a
larger composite. The catalogue also lists the heavier general-purpose sieves
(`qs`, `siqs`, `dixon`) for completeness.

### 6.5 Smooth neighbours — Pollard p−1 and Williams p+1

**Pollard's p−1** works when `p − 1` factors entirely into *small* primes (it is
"smooth"). By computing `a^(M) − 1 mod n` for a highly composite exponent `M`, a
`gcd` with `n` surfaces the factor. **Williams' p+1** is the mirror image, succeeding
when `p + 1` is smooth. Good key generation avoids primes with smooth neighbours;
careless or constrained generators sometimes don't.

### 6.6 Tiny private exponent — Wiener and Boneh–Durfee

Sometimes a key is generated with a deliberately small `d` to speed up signing. If
`d < n^0.25`, **Wiener's attack** recovers it: the continued-fraction expansion of
`e/n` contains `d` as a denominator of one of its convergents. **Boneh–Durfee**
pushes the bound to roughly `d < n^0.292` using lattice (Coppersmith) techniques.
The lesson: never trade private-exponent size for performance.

### 6.7 Shared primes — Batch-GCD *(the real-world classic)*

This is the most famous weak-key failure in the wild. If two different RSA moduli
happen to **share a prime factor** — usually because the devices that generated them
had poor entropy at boot — then `gcd(n₁, n₂)` instantly yields that shared prime, and
both keys fall at once. No factoring required; just a GCD. The 2012 *"Mining your Ps
and Qs"* study found hundreds of thousands of real Internet hosts vulnerable this way.
CertForge's engine implements a batch-GCD mode, and the catalogue exposes it as
`common_factors`. The related `*_gcd` catalogue entries (`pastctfprimes`,
`rapid7primes`, `system_primes_gcd`, the primorial/factorial/Fibonacci variants) test
`n` against *known* or *structured* prime lists for the same kind of instant win.

### 6.8 Structured primes — ROCA (CVE-2017-15361)

In 2017 the **ROCA** vulnerability revealed that Infineon's RSALib generated primes of
a special algebraic form to speed up key generation. That structure left a fingerprint
in `n` and made the modulus factorable with a Coppersmith-style lattice attack —
affecting real smartcards, TPMs, and YubiKeys. The `roca` entry detects this structure
and (with `RsaCtfTool`) attacks it, as a teaching example of how a "performance
optimisation" in a prime generator can quietly destroy a key class.

### 6.9 The takeaway

Every attack here is a lesson in what *not* to do when generating keys: don't let
primes be close, small, or smoothly-neighboured; don't shrink the private exponent;
don't generate keys with low entropy; don't use a flawed structured generator. Modern
libraries get all of this right, which is exactly why CertForge cannot touch a real
key — and why it's a safe place to learn.

---

## 7. Installation

### 7.1 Requirements

| Need | Why | Notes |
|------|-----|-------|
| `bash` | the toolkit and lab are bash | 4.x+ |
| `openssl` | all cert/key operations | 1.1.1+ or 3.x |
| `python3` | the recovery engine and reporter | 3.8+ |
| `cryptography` (pip) | key generation in the lab/engine | |
| `sympy` (pip) | number theory in the engine | |
| `fzf` *(optional)* | fancy attack picker | falls back to a numbered menu |
| `RsaCtfTool` *(optional)* | unlocks all 58 attacks | else the offline engine is used |

### 7.2 Quick install

```bash
# from the repo root
pip install --break-system-packages cryptography sympy     # Kali / externally-managed
# or, on a normal venv:  pip install cryptography sympy

chmod +x toolkit.sh offline_dry_run.sh run_tests.sh lab/make_weak_lab.sh
```

> **Kali note.** Kali's Python is externally managed, so `pip` needs
> `--break-system-packages` (or use a virtualenv). The toolkit works fine either way.

### 7.3 Enabling the full attack catalogue (optional)

The bundled offline engine implements six attacks — enough for the lab. To unlock all
58 named techniques, install `RsaCtfTool` and point CertForge at it:

```bash
git clone https://github.com/RsaCtfTool/RsaCtfTool.git ~/RsaCtfTool
pip install --break-system-packages -r ~/RsaCtfTool/requirements.txt
export RSACTFTOOL="$HOME/RsaCtfTool/RsaCtfTool.py"
# or drop a symlink next to the toolkit:
ln -s ~/RsaCtfTool/RsaCtfTool.py ./RsaCtfTool.py
```

When `RsaCtfTool` is present the toolkit uses it automatically; otherwise it prints a
one-line notice and falls back to `tools/rsa_recover.py`.

### 7.4 Verify the install

```bash
./run_tests.sh
```

You should see a long list of `[PASS]` lines and a summary. On a clean machine without
`RsaCtfTool` you'll get something like `PASS: 108  FAIL: 0  SKIP: 1` (the skip is the
`RsaCtfTool` integration section). With it installed and loopback available you'll see
up to `116` passing.

---

## 8. The practice lab

`lab/make_weak_lab.sh` builds a complete, deliberately weak PKI so you have something
safe to attack.

### 8.1 What it builds

```
   Weak Lab Root CA            ← 1024-bit, CLOSE-PRIME key (Fermat-factorable)  ⚠ the weakness
        │  signs
   Weak Lab Intermediate CA    ← normal 2048-bit key
        │  signs
   target.lab.local (leaf)     ← normal 2048-bit server certificate
```

It then assembles `chain.pem` (leaf → intermediate → root) — the "fetched chain" you'd
see off a real server — and **shreds the root's private key**, so the only way to
proceed is to *recover* it by factoring. Note the design: only the **root** is weak.
The intermediate and leaf use strong 2048-bit keys that nothing in the toolkit can
touch, which mirrors reality and keeps the exercise honest.

### 8.2 Files produced

| File | What it is |
|------|------------|
| `root_ca.pem` | the weak root CA certificate (public; usable by `[c]`) |
| `web_ca.pem` | the intermediate CA certificate |
| `web_ca.key` | the intermediate's private key |
| `server.pem` / `server.key` | the leaf server certificate and key |
| `chain.pem` | leaf → intermediate → root, concatenated |
| *(root private key)* | **shredded** — recover it by factoring |

### 8.3 Usage and safety guards

```bash
./lab/make_weak_lab.sh weak_lab        # build into ./weak_lab
FORCE=1 ./lab/make_weak_lab.sh weak_lab # rebuild / overwrite an existing lab
```

The generator refuses to run in dangerous situations: it will **not** build into its
own script directory, and it **refuses a non-empty target** unless `FORCE=1` is set —
so it can never silently clobber your work. If a run leaves the lab half-populated (for
example after deleting some artifacts), `FORCE=1` is the clean reset.

---

## 9. The interactive toolkit

Launch with `./toolkit.sh`. **Run it from the directory that holds the CA certs you
want to use** — for the lab, that means `cd weak_lab` first, because option `[c]`
looks for CA certificates in the *current* directory.

At every menu you type a **single letter** and press Enter. Typing a word or pasting a
command produces `Invalid choice` and redraws the menu.

### `[s]` — Select attack(s)

- **What it does:** chooses which factoring technique(s) the recovery step will try.
- **Why you'd use it:** narrowing to the right attack is faster and clearer than
  running everything. For the lab, the weakness is close primes, so `fermat` is the
  one that works.
- **What it asks:** at the `attacks>` prompt, enter comma-separated numbers
  (`1,3,9`), attack names, `all`, or blank to keep the current selection.
- **Outcome:** the menu header updates to `Attacks selected: …`. Default is `all`,
  which simply tries each in turn and keeps whatever works.

### `[l]` — List the attack catalogue

- **What it does:** prints all 58 techniques, grouped by family, with a one-line
  description each.
- **Why you'd use it:** to see what's available and which attacks fit a given weakness.
- **What it asks:** nothing; press Enter to return.
- **Outcome:** reference only. A `*` marks the **46** attacks that recover a key from
  the public key alone (the ones useful for forging — see §10).

### `[b]` — Live full flow

- **What it does:** the complete pipeline against a *running* server — fetch the chain,
  identify the root, recover it, forge a client cert, and test mTLS.
- **Why you'd use it:** to see the forged certificate actually accepted by a server.
- **What it asks:** the target host (hostname or IPv4) and port.
- **Outcome:** on success, `myclient.crt: OK` followed by a live `HTTP 200`. Needs a
  server listening — run it in a separate terminal (see §15.2). Against a real public
  site this step correctly does nothing useful: real servers don't send their root,
  and real CAs aren't weak.

### `[c]` — Offline forge

- **What it does:** the recover-and-forge pipeline using CA certificates already in the
  current directory (`root_ca.pem` / `web_ca.pem`). Skips the network entirely.
- **Why you'd use it:** the simplest way to learn the tool, and the right choice when
  you already hold the CA certs.
- **What it asks:** a host for the certificate's CN/SAN, and a port (used only for an
  optional connectivity test at the end).
- **Outcome:** `myclient.crt: OK`. The trailing `curl` test will fail to connect if
  nothing is listening on that port — that's expected and does not affect the forge.

### `[a]` — Scan for artifacts

- **What it does:** finds every file a run has produced and optionally deletes them.
- **Why you'd use it:** to clean up between experiments.
- **What it asks:** `none` (keep all), `all` then `y` (delete everything it found), or a
  space-separated list of numbers to delete specific files.
- **Outcome:** a tidy directory. **Caution:** `all` removes `root_ca.pem` and
  `web_ca.pem` too, which leaves the lab unusable until you rebuild it with
  `FORCE=1 ./lab/make_weak_lab.sh weak_lab`.

### `[q]` — Quit

Exits cleanly.

---

## 10. The attack catalogue

The full catalogue exposed by `lib/attacks.sh` contains **58** named techniques. A
`*` marks the **46** that recover a private key from the public key *alone* — these
are the "forge-usable" attacks. The remainder need extra inputs (ciphertext, partial
key knowledge, network lookups, or multiple keys) and so can't drive a cert forge by
themselves.

| Group | Attacks |
|-------|---------|
| **Close primes** (difference-of-squares) | `fermat`*, `hart`*, `lehman`*, `londahl`*, `kraitchik`* |
| **General factoring** | `pollard_rho`*, `brent`*, `pollard_p_1`*, `williams_pp1`*, `ecm`*, `ecm2`*, `qs`*, `siqs`*, `SQUFOF`*, `dixon`*, `lehmer`*, `euler`*, `carmichael`*, `XYXZ`*, `factor_2PN`*, `binary_polinomial_factoring`*, `classical_shor`*, `z3_solver`*, `lattice`* |
| **Small private exponent d** | `wiener`*, `boneh_durfee`*, `smallfraction`*, `small_crt_exp`* |
| **Small/structured e, partial info** | `cube_root`, `highandlowbitsequal`*, `partial_d`, `partial_q`, `smallq`*, `comfact_cn` |
| **GCD vs known/structured primes** | `factordb`, `wolframalpha`, `pastctfprimes`*, `rapid7primes`*, `system_primes_gcd`*, `noveltyprimes`*, `primorial_pm1_gcd`*, `factorial_pm1_gcd`*, `compositorial_pm1_gcd`*, `mersenne_pm1_gcd`*, `fermat_numbers_gcd`*, `fibonacci_gcd`*, `lucas_gcd`* |
| **Special-form / known-vuln** | `roca`*, `neca`*, `qicheng`*, `mersenne_primes`*, `pisano_period`* |
| **Utility / non-factoring** | `nullattack`, `nonRSA` |
| **Multi-key** (need ≥2 keys) | `common_factors`, `common_modulus_related_message`, `same_n_huge_e`, `hastads` |

Tags you'll see in the picker: `[net]` needs network, `[cipher]` needs ciphertext,
`[partial]` needs partial key data, `[multi]` needs multiple keys.

> The full 58 require `RsaCtfTool`. Without it, the six attacks in §11 are available —
> which cover the lab and the most instructive cases.

---

## 11. The offline recovery engine

`tools/rsa_recover.py` is a transparent, dependency-light factoring engine used
automatically whenever `RsaCtfTool` isn't present. It is written to be read as
teaching code.

### 11.1 Implemented attacks

`fermat` · `smallq` · `pollard_rho` (Brent's variant) · `pollard_p_1` · `wiener` ·
`batch_gcd`

### 11.2 Usage

```bash
# recover a private key from a public key or certificate (PEM printed to stdout)
python3 tools/rsa_recover.py --publickey root_ca.pem --attack fermat > root_ca_priv.pem

# self-test every implemented attack against keys with the matching weakness
python3 tools/rsa_recover.py --selftest

# batch-GCD across several public keys that may share a prime
python3 tools/rsa_recover.py --batch-gcd key1.pem key2.pem key3.pem
```

### 11.3 Behaviour you can rely on

- On a **weak** key it prints a complete PEM private key and exits `0`.
- On a **strong** key it exhausts its bound and exits **non-zero with no key** — this
  is verified by the test suite and is the property that keeps the tool lab-only.
- `--selftest` exercises all six attacks plus a no-false-positive check.

The companion `tools/fermat_attack.py` is an even smaller, zero-dependency
close-prime factoriser — handy for understanding the core idea in isolation.

---

## 12. The reporter

`certforge_report.py` is an **add-on** that turns a run's artifacts into a polished
report and a machine-readable record. It modifies nothing in the toolkit — it reads
the certs and recovered key a run leaves on disk, **independently re-verifies them**
with `openssl`, and writes two outputs.

### 12.1 Usage

```bash
# after offline [c] — artifacts are in the lab dir
python3 certforge_report.py weak_lab --attack fermat --open

# after live [b] — artifacts are in the ca_attack_* working dir it printed
python3 certforge_report.py weak_lab/ca_attack_* --attack fermat --open

# actively test mTLS and record the real HTTP code
python3 certforge_report.py weak_lab --mtls 127.0.0.1:24443

# or mine a captured run log for the attack name + HTTP code
../toolkit.sh | tee /tmp/run.log
python3 certforge_report.py weak_lab --log /tmp/run.log --open
```

| Option | Effect |
|--------|--------|
| `<run_dir>` | directory to read (lab dir, or a `ca_attack_*` dir) |
| `--mtls HOST:PORT` | connect with the forged cert, record the HTTP status |
| `--attack NAME` | record which attack was used |
| `--log FILE` | scrape attack name + HTTP code from a captured run |
| `--out-html PATH` | HTML output (default `<run_dir>/certforge-report.html`) |
| `--out-json PATH` | JSONL output, **appended** (default `certforge-results.jsonl`) |
| `--print-json` | also echo the JSON object to stdout |
| `--open` | open the HTML report in your browser |

### 12.2 The HTML panel

A self-contained, dark-mode-aware page: a coloured outcome badge, a metric strip
(outcome · attack · key-match · live mTLS), and cards detailing the CA attacked, the
key recovery, the forged certificate, the live mTLS test, and the full certificate
chain. Everything it shows is *re-derived* by the reporter — the `verifies against CA`
and `key matches CA public key` lines are its own `openssl verify` and modulus
comparison, so the report doubles as an external check on the run.

### 12.3 The JSON record (SIEM-ready)

Every run **appends one JSON object** (JSON-Lines) to `certforge-results.jsonl`, so the
file becomes a running log you can `tail -f` into Splunk/ELK or `jq` over. Schema:

```json
{
  "timestamp": "2026-06-30T10:13:32Z",
  "tool": "CertForge", "vendor": "PsypherLabs", "version": "1.0.0",
  "host": "xfile",
  "artifacts_dir": "/home/chris/.../weak_lab",
  "outcome": "success",
  "attack": { "selected": "fermat", "engine": "offline" },
  "ca": {
    "file": "root_ca.pem", "subject": "...", "issuer": "...",
    "self_signed": true, "key_type": "rsaEncryption", "key_bits": 1024,
    "serial": "...", "not_before": "...", "not_after": "...",
    "basic_constraints_ca": true, "extended_key_usage": [], "subject_alt_name": [],
    "fingerprint_sha256": "..."
  },
  "intermediate": { "...": "..." },
  "leaf": { "...": "..." },
  "recovery": {
    "engine": "offline", "key_file": "root_ca_priv.pem",
    "key_recovered": true, "key_bits": 1024, "matches_ca_pubkey": true
  },
  "forged_cert": {
    "file": "myclient.crt", "subject": "...", "serial": "...", "key_bits": 2048,
    "basic_constraints_ca": false, "extended_key_usage": ["clientAuth"],
    "subject_alt_name": ["..."], "fingerprint_sha256": "...",
    "verifies_against_ca": true, "key_matches_cert": true
  },
  "mtls_test": { "attempted": true, "target": "127.0.0.1:24443", "http_code": 200, "accepted": true },
  "chain_key_bits": [2048, 2048, 1024]
}
```

---

## 13. The automated test suite

`run_tests.sh` runs **115 checks** across twelve sections. Run it bare, or pass
`--bootstrap ../bootstrap.sh` to also verify the distribution script regenerates the
repo byte-for-byte.

| Section | Validates |
|---------|-----------|
| **A** Static checks | every script parses; files and permissions present |
| **B** Bootstrap fidelity | the bootstrap regenerates identical files; honours `FORCE` |
| **C** Banner | renders, honours `NO_COLOR` and name overrides |
| **D** Catalogue + picker | exactly 58 attacks, 46 forge-usable; the picker parses numbers/names/`all` |
| **E** Math engine | self-test of all six attacks; **fails on a strong key**; batch-GCD |
| **F** Minimal Fermat tool | recovers the lab root key |
| **G** Lab + guards | builds the chain; shreds the root; refuses unsafe overwrites |
| **H** Offline pipeline | split → identify → recover → forge → verify |
| **I** Menu branches | every menu option, driven non-interactively |
| **J** RsaCtfTool integration | exercised if present; cleanly **skipped** if not |
| **K** Live mTLS | forged cert accepted over a loopback `s_server` (HTTP 200); rejects no-cert |
| **L** Interactive PTY menu | drives the real menu in a pseudo-terminal, prompt by prompt |

Section **L** deserves a note: piping stdin can't see bash's `read -p` prompts (those
only render on a terminal), so `tests/it_test.py` spawns the toolkit in a *real
pseudo-terminal* and types into it like a human — asserting on each prompt and
response, including a live forge against a server it stands up itself. This is genuine
coverage of the interactive layer, not a stdin script pretending to be a user.

---

## 14. The self-extracting bootstrap

The entire repository can be distributed as **one script**. `bootstrap.sh` contains
every file inline and writes them out on demand:

```bash
FORCE=1 ./bootstrap.sh ctf-tls-toolkit      # generate the repo into ./ctf-tls-toolkit
cd ctf-tls-toolkit
./run_tests.sh --bootstrap ../bootstrap.sh  # verify it regenerated faithfully
```

It refuses to overwrite an existing directory unless `FORCE=1` is set. This is handy
for dropping CertForge onto an exam box, a fresh VM, or a CTF jump host with a single
file.

---

## 15. End-to-end walkthroughs

### 15.1 Offline forge (no server)

```bash
./lab/make_weak_lab.sh weak_lab        # build the lab once
cd weak_lab                            # stand where the CA certs are
../toolkit.sh
#   s → 1                  select fermat
#   c → target.lab.local → 443    recover + forge  →  "myclient.crt: OK"
#   a → none → Enter       see the forged cert/key/csr
#   q
```

Expected highlights:

```
[+] found root_ca.pem
[+] Recovered ROOT CA key -> root_ca_priv.pem
[+] Signing client CSR with root_ca.pem ...
myclient.crt: OK
```

### 15.2 Live mTLS (two terminals)

```bash
echo "127.0.0.1 target.lab.local" | sudo tee -a /etc/hosts   # one-time

# Terminal 1 — the victim server (leave running)
cd weak_lab
cat web_ca.pem root_ca.pem > /tmp/chain.pem
openssl s_server -accept 24443 -www -cert server.pem -key server.key \
  -cert_chain /tmp/chain.pem -Verify 1 -CAfile root_ca.pem

# Terminal 2 — the tool
cd weak_lab
../toolkit.sh
#   s → 1
#   b → target.lab.local → 24443
#   q
```

Expected highlights:

```
[+] 3 cert(s): cert1.pem cert2.pem cert3.pem
    cert3.pem -> ROOT
[+] Recovered ROOT CA key -> root_ca_priv.pem
myclient.crt: OK
< HTTP/1.0 200 ok          ← the forged client cert was accepted
```

On the server side you'll see `verify return:1` for the forged certificate chaining to
`Weak Lab Root CA` — the acceptance, logged from the other end.

### 15.3 Turn it into a report

```bash
python3 certforge_report.py weak_lab --attack fermat --mtls 127.0.0.1:24443 --open
```

---

## 16. Output artifacts reference

| File | Produced by | Meaning |
|------|-------------|---------|
| `root_ca.pem` / `web_ca.pem` | lab | the weak root and the intermediate CA certs |
| `root_ca_priv.pem` | recovery | the **recovered** CA private key |
| `root_ca_pub.pem` / `web_ca_pub.pem` | pipeline | extracted public keys |
| `myclient.key` | forge | the forged client's private key |
| `myclient.csr` / `myclient.ext` | forge | the client CSR and its extensions |
| `myclient.crt` | forge | the **forged client certificate** |
| `*.srl` | openssl | CA serial-number state |
| `cert1.pem` / `cert2.pem` / `cert3.pem` | live `[b]` | the split fetched chain (leaf/intermediate/root) |
| `ca_attack_<host>_<ts>/` | live `[b]` | per-run working directory |
| `certforge-report.html` | reporter | the HTML panel |
| `certforge-results.jsonl` | reporter | appended JSON records |

(All of these are listed in `.gitignore` — they're run output, not source.)

---

## 17. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `[c]`: "no root_ca.pem / web_ca.pem here" | not inside the lab dir | `cd weak_lab` and relaunch |
| `make_weak_lab`: "exists and is not empty" | lab half-populated | `FORCE=1 ./lab/make_weak_lab.sh weak_lab` |
| `[b]`: "no certs fetched" | nothing listening on that port | start the `s_server` (Terminal 1) first |
| Wall of `Invalid choice` | a shell command was pasted into the menu | run servers in a *separate* terminal |
| `RsaCtfTool.py not found` notice | `RsaCtfTool` not installed | ignore (offline engine is used) or install it (§7.3) |
| `curl ... :443 Connection refused` after `[c]` | optional test step, no server on 443 | expected — the forge already succeeded |
| `pip` error on Kali | externally-managed Python | add `--break-system-packages` or use a venv |
| Attack picker is a plain list | `fzf` not installed | optional; install `fzf` for the fancy picker |

---

## 18. Extending CertForge

- **Use your own weak key.** Drop any weak CA certificate in as `root_ca.pem` and run
  `[c]` — the engine will attempt recovery exactly as it does for the lab.
- **Add an attack to the engine.** `tools/rsa_recover.py` is structured so each attack
  is a self-contained function returning a factor (or `None`); add one and wire it into
  the dispatch and `--selftest`.
- **Change the lab's weakness.** Edit `lab/make_weak_lab.sh` to plant a different flaw
  (e.g. a smooth `p−1` for Pollard p−1, or two keys sharing a prime for batch-GCD) and
  practise the matching attack.
- **Wire the reporter into CI.** Because it emits JSON, you can assert on `outcome`,
  `recovery.matches_ca_pubkey`, and `forged_cert.verifies_against_ca` in a pipeline.
- **CTF tip.** When a challenge gives you a CA cert and an mTLS endpoint, run `[l]` to
  match the likely weakness, select it with `[s]`, then `[b]` straight at the endpoint.

---

## 19. FAQ

**Can this break a real certificate authority?**
No. Every attack needs a planted weakness; a real 2048-bit key has none, and the engine
is tested to *fail* on strong keys. Against real infrastructure it produces nothing.

**Why does `[b]` do nothing against a real website?**
Two reasons: real servers send their leaf and intermediates but **not** their root, so
there's no self-signed CA in the chain to attack; and real CAs aren't weak even if you
had their cert. This is correct, safe behaviour.

**Do I need RsaCtfTool?**
No. The bundled engine handles the lab and the most instructive cases. RsaCtfTool just
unlocks the full 58-attack catalogue.

**Is the forged certificate "real"?**
It's a genuine, validly-signed certificate — signed by the genuine CA key, which you
recovered. That's the whole point: to a verifier it's indistinguishable from a
legitimately issued one. This is only possible because the CA key was recoverable.

**Where do I look when something goes wrong?**
The on-screen `[+]`/`[-]` lines narrate each stage; the reporter's HTML/JSON capture the
final state; and `run_tests.sh` confirms the toolchain itself is healthy.

---

## 20. Glossary

- **CA (Certificate Authority):** the entity whose key signs certificates; its
  signature is what makes a certificate "trusted."
- **mTLS (mutual TLS):** TLS where *both* sides present certificates; the server
  requires a client cert signed by a trusted CA.
- **Modulus `n`:** the public product of two primes in an RSA key; factoring it breaks
  the key.
- **Private exponent `d`:** the secret value that signs/decrypts; recoverable once `n`
  is factored.
- **Smooth number:** an integer whose prime factors are all small — the condition
  Pollard p−1 / Williams p+1 exploit.
- **Coppersmith / lattice attack:** a technique for finding small roots of modular
  equations, underpinning Boneh–Durfee and ROCA.
- **Forge-usable attack:** one that recovers a key from the public key alone (no
  ciphertext or extra keys) — the kind that can drive a certificate forge.
- **Leaf / intermediate / root:** the three tiers of a typical certificate chain; the
  root is the self-signed trust anchor.

---

## 21. Appendix

### 21.1 File tree

```
ctf-tls-toolkit/
├── toolkit.sh                 # interactive menu (main entry point)
├── offline_dry_run.sh         # full pipeline, non-interactive, offline
├── run_tests.sh               # 115-check automated suite
├── bootstrap.sh               # self-extracting repo generator
├── certforge_report.py        # add-on HTML + JSONL reporter
├── POCKET_MANUAL.md           # quick-start
├── FULL_MANUAL.md             # this document
├── .gitignore
├── lib/
│   ├── attacks.sh             # 58-attack catalogue + picker
│   └── banner.sh              # bash banner
├── lab/
│   └── make_weak_lab.sh       # deliberately weak CA chain generator
├── tools/
│   ├── rsa_recover.py         # offline recovery engine (6 attacks)
│   ├── fermat_attack.py       # minimal zero-dep Fermat factoriser
│   └── banner.py              # rich banner
└── tests/
    └── it_test.py             # PTY interactive-menu tester
```

### 21.2 Command reference

```bash
# build / reset the lab
./lab/make_weak_lab.sh weak_lab
FORCE=1 ./lab/make_weak_lab.sh weak_lab

# run the toolkit (from inside the lab)
cd weak_lab && ../toolkit.sh

# offline full pipeline (no menu)
./offline_dry_run.sh weak_lab

# recovery engine
python3 tools/rsa_recover.py --publickey root_ca.pem --attack fermat > root_ca_priv.pem
python3 tools/rsa_recover.py --selftest
python3 tools/rsa_recover.py --batch-gcd a.pem b.pem

# reporting
python3 certforge_report.py weak_lab --attack fermat --open
python3 certforge_report.py weak_lab --mtls 127.0.0.1:24443 --print-json

# tests
./run_tests.sh
./run_tests.sh --bootstrap ../bootstrap.sh

# distribute
FORCE=1 ./bootstrap.sh ctf-tls-toolkit

# enable the full attack catalogue
export RSACTFTOOL="$HOME/RsaCtfTool/RsaCtfTool.py"
```

---

*CertForge · PsypherLabs · v1.0.0 — Lab / CTF use only. Built to teach how weak PKI
fails. The cryptanalysis is standard and textbook; the uplift against real keys is
zero. Point it only at systems you own or are authorised to test.*
