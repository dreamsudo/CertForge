# CertForge — by PsypherLabs

*A weak-CA → forged-client-certificate toolkit for CTFs and labs.*

A menu-driven toolkit for the classic "weak CA → forge a client certificate →
authenticate over mTLS" exercise, plus a self-contained lab so you can practise
end-to-end with **no live target**.

> **Lab / CTF use only.** Every key-recovery attack here only succeeds against a
> *deliberately weak* RSA key (close primes, ROCA/CVE-2017-15361, reused primes
> across certs, tiny private exponent, etc.). None of them factor a properly
> generated CA key — verified empirically: Fermat returns nothing against a
> normal 2048-bit key. Use only on systems you own or are explicitly authorised
> to test.

## Layout

```
.
├── toolkit.sh            # main menu-driven tool (shows the PsypherLabs banner)
├── offline_dry_run.sh    # run the full flow offline against the lab certs
├── lib/
│   ├── attacks.sh        # the attack catalogue + dropdown picker (sourced)
│   └── banner.sh         # PsypherLabs ANSI startup banner (sourced)
├── lab/
│   └── make_weak_lab.sh  # builds a weak-CA lab + chain.pem (shreds the root key)
└── tools/
    ├── rsa_recover.py    # transparent offline engine: fermat/smallq/rho/p-1/wiener/batch-GCD
    ├── fermat_attack.py  # minimal zero-dependency Fermat factoriser
    └── banner.py         # the same banner in Python/rich (for a Python front-end)
```

## How the math is organised

The toolkit drives the full **RsaCtfTool** (all 58 attacks) for key recovery —
that's where the heavy/specialised mathematics lives (ROCA, ECM, the sieves,
Boneh-Durfee, …), and reimplementing it would be strictly worse than calling the
maintained tool. When RsaCtfTool isn't present, the toolkit falls back to
`tools/rsa_recover.py`, a from-scratch, fully-commented engine that implements
the classic **key-recovery** attacks so you can read exactly how they work:

| attack        | weakness it needs                         |
|---------------|-------------------------------------------|
| `smallq`      | one prime is tiny (trial division)        |
| `fermat`      | p and q are close (difference of squares) |
| `pollard_p_1` | p−1 is smooth (Pollard p−1)               |
| `pollard_rho` | a factor is small-ish (Brent's rho)       |
| `wiener`      | d is tiny, d < n^0.25 (continued fractions)|
| `batch_gcd`   | two moduli share a prime (broken RNG)     |

```bash
python3 tools/rsa_recover.py --selftest                       # build weak keys, verify each attack
python3 tools/rsa_recover.py --publickey pub.pem --attack all # single key
python3 tools/rsa_recover.py --batch-gcd k1.pem k2.pem k3.pem # find keys sharing a prime
```

Specialised attacks (`roca`, `ecm`, `qs`/`siqs`, `boneh_durfee`, …) are
intentionally **not** reimplemented here — select them in the dropdown and the
toolkit hands them to RsaCtfTool.

## Quick start (offline, no target, no RsaCtfTool needed)

```bash
./lab/make_weak_lab.sh weak_lab   # creates weak_lab/chain.pem; the root key is shredded
./offline_dry_run.sh weak_lab     # split → identify → Fermat-recover → forge → verify
```

You should see `myclient.crt: OK` and a forged client cert issued by the lab's
"Weak Lab Root CA".

## Using the full toolkit

```bash
./toolkit.sh
```

Menu:

- **[s] Select attack(s)** — a dropdown of every RsaCtfTool attack, grouped by
  the weakness it targets. Pick one, several (comma-separated / TAB in fzf), or
  `all`. Entries marked `*` recover a **private key from the public key alone**,
  i.e. the ones actually useful for forging a cert. Install
  [`fzf`](https://github.com/junegunn/fzf) for a fuzzy multi-select; otherwise a
  numbered menu is used.
- **[l] List the catalogue** — the same list, printed.
- **[b] Full flow** — fetch a target's chain, identify the CA, recover its key
  with the selected attack(s), forge a client cert, test mTLS.
- **[c] Forge from existing certs** — same, but using `root_ca.pem` /
  `web_ca.pem` already in the working directory (e.g. produced by the lab).
- **[a] Scan/clean artifacts** — list and optionally delete the local files the
  tool creates.

Non-interactive attack selection:

```bash
ATTACKS=fermat ./toolkit.sh          # pin a single attack
ATTACKS=fermat,roca,smallq ./toolkit.sh
DEBUG=1 ./toolkit.sh                 # show RsaCtfTool stderr live
```

## Wiring in RsaCtfTool

The toolkit drives the real [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
for the attack catalogue. It looks for `RsaCtfTool.py` next to `toolkit.sh`, on
`PATH`, or via `$RSACTFTOOL`. The easy way:

```bash
ln -s /root/RsaCtfTool/RsaCtfTool.py ./RsaCtfTool.py
```

If RsaCtfTool isn't found, the toolkit falls back to `tools/rsa_recover.py`,
which covers the classic key-recovery attacks (see the table above).

## Attack groups (what each bucket exploits)

- **Close primes** (`fermat`, `hart`, `lehman`, `londahl`, `kraitchik`) — p and q
  too near √n.
- **General factoring** (`pollard_rho`/`brent`, `pollard_p_1`, `williams_pp1`,
  `ecm`/`ecm2`, `qs`/`siqs`/`SQUFOF`/`dixon`, …) — a small/smooth/moderate factor;
  QS/ECM are slow, last-resort.
- **Small private exponent** (`wiener`, `boneh_durfee`, `smallfraction`,
  `small_crt_exp`) — tiny d.
- **Small/structured e or partial info** (`cube_root`, `highandlowbitsequal`,
  `partial_d`/`partial_q`, `smallq`, `comfact_cn`).
- **GCD vs known/structured primes** (`factordb`*, `wolframalpha`*,
  `pastctfprimes`, `rapid7primes`, `system_primes_gcd`, the `*_pm1_gcd` family) —
  *needs network for the starred ones.
- **Special-form / known-vuln** (`roca`, `neca`, `qicheng`, `mersenne_primes`,
  `pisano_period`).
- **Utility** (`nullattack`, `nonRSA`).
- **Multi-key** (`common_factors` = batch-GCD across certs; `hastads`,
  `same_n_huge_e`, `common_modulus_related_message` = same-/related-modulus
  message recovery) — need ≥2 keys, and the message ones need ciphertext.

Only the **KEY-from-public-key-alone** attacks (`*` in the menu) help with cert
forging; the `MSG` ones recover plaintext and are listed for completeness.

## Real-world caveat

A live `openssl s_client -showcerts` usually returns leaf + intermediate(s) but
**not** the root, so the `[b]` flow may not find a self-signed root in the
fetched chain. In practice you'd attack the intermediate (which is served) or
supply the root out-of-band. The lab includes the root so the offline flow
completes.
