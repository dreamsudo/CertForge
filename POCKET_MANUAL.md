# CertForge — Pocket Manual

**CertForge** by **PsypherLabs** · v1.0.0 · **LAB / CTF USE ONLY**

A teaching toolkit that walks the full *mutual-TLS bypass* chain end to end: it
takes a certificate authority's certificate, **recovers the CA's private key by
factoring it** (this only works on *deliberately weak* keys), **forges a client
certificate** signed as that CA, and uses the forged cert to get into a server
that demands client certificates.

> It cannot do this to a real CA. Recovery succeeds only against keys with a
> planted weakness (close primes, tiny private exponent, shared primes, ROCA).
> A normal 2048-bit key returns nothing. See the full manual for why.

---

## The idea in 30 seconds

```
   CA certificate  ──►  recover CA private key  ──►  forge client cert  ──►  open the mTLS door
   (public)             (factor the weak key)        (sign as the CA)        (server accepts it → HTTP 200)
```

Two doors into that pipeline:
- **Live** `[b]` — point it at a running server; it pulls the certs off the wire.
- **Offline** `[c]` — the CA certs are already in your folder; skip the network.

Start with `[c]`. It's the same pipeline with the confusing part removed.

---

## Requirements

- `bash`, `openssl`, `python3`
- Python: `cryptography`, `sympy`  →  on Kali: `pip install --break-system-packages cryptography sympy`
- Optional: `fzf` (nicer attack picker), `RsaCtfTool` (unlocks all 58 attacks)

Without `RsaCtfTool` the bundled offline engine (`tools/rsa_recover.py`) is used
automatically — that's enough for the lab.

---

## Get going

```bash
# 1. build the practice lab once (creates a deliberately weak CA chain)
./lab/make_weak_lab.sh weak_lab

# 2. stand inside the lab so the tool can see the CA certs
cd weak_lab

# 3. launch
../toolkit.sh
```

### Recipe A — offline forge (do this first)

In the menu, one key per line:

| Type | Then | What happens |
|------|------|--------------|
| `s`  | `1`  | selects the **fermat** attack |
| `c`  | `target.lab.local` → `443` | recovers the key, forges the cert → **`myclient.crt: OK`** |
| `a`  | `none` → Enter | shows the cert/key/csr you just forged |
| `q`  |      | quit |

`myclient.crt: OK` is the win. (The `curl ... :443 Connection refused` line after
it is expected — nothing is listening there; the forge already succeeded.)

### Recipe B — live mTLS (watch the door actually open)

One-time host mapping so the cert's name resolves:
```bash
echo "127.0.0.1 target.lab.local" | sudo tee -a /etc/hosts
```

**Terminal 1 — the victim server** (leave running):
```bash
cd weak_lab
cat web_ca.pem root_ca.pem > /tmp/chain.pem
openssl s_server -accept 24443 -www -cert server.pem -key server.key \
  -cert_chain /tmp/chain.pem -Verify 1 -CAfile root_ca.pem
```

**Terminal 2 — the tool:**
```bash
cd weak_lab
../toolkit.sh      #   s → 1   then   b → target.lab.local → 24443
```

You'll see it fetch the chain → identify the root → recover it → forge → and the
final request returns **`HTTP/1.0 200 ok`**: the forged client cert was accepted.
`Ctrl-C` Terminal 1 when done.

---

## The menu at a glance

| Key | Does | You give it | Outcome |
|-----|------|-------------|---------|
| `s` | choose recovery attack(s) | a number, name, several, or `all` | sets which math is tried |
| `l` | list the 58-attack catalogue | — | reference only |
| `b` | **live** full flow | host + port of a running server | fetch → recover → forge → mTLS test |
| `c` | **offline** forge | host + port (port is just a test step) | recover → forge from local CA certs |
| `a` | scan / clean artifacts | `none`, `all`, or `1 3 5` | lists, optionally deletes |
| `q` | quit | — | — |

---

## Make a report (optional add-on)

After any run, turn the artifacts into a polished HTML panel + a SIEM-ready JSON line:

```bash
python3 certforge_report.py weak_lab --attack fermat --open
```

`--open` shows the HTML in your browser; every run also appends one JSON object to
`certforge-results.jsonl`. Add `--mtls 127.0.0.1:24443` to record a live test, or
`--log /tmp/run.log` to mine a captured run.

---

## Stuck? The three usual ones

1. **`[c]` says "no root_ca.pem / web_ca.pem here"** → you're not inside the lab.
   `cd weak_lab` first.
2. **`make_weak_lab` refuses ("not empty")** → the lab is half-built. Rebuild:
   `FORCE=1 ./lab/make_weak_lab.sh weak_lab`.
3. **`Invalid choice` spam** → you pasted a shell command into the menu. Run servers
   in a *separate* terminal; the menu only takes single letters.

---

*Use only on systems you own or are authorised to test. The crypto here is textbook;
the uplift is zero against real keys. This is a lab.*
