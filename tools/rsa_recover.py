#!/usr/bin/env python3
# =============================================================================
#  tools/rsa_recover.py  --  transparent, self-contained RSA key-recovery engine
# -----------------------------------------------------------------------------
#  CertForge -- PsypherLabs. LAB / CTF USE ONLY.
#
#  This is the *offline* math engine used when RsaCtfTool isn't available. It
#  implements the classic key-recovery attacks from scratch so you can read
#  exactly how each one works. Every attack here only succeeds against a
#  DELIBERATELY WEAK key:
#
#    smallq        one prime is tiny  -> trial division finds it
#    fermat        p and q are close  -> difference of squares
#    pollard_p_1   p-1 is "smooth"    -> Pollard's p-1
#    pollard_rho   a factor is small  -> Pollard's rho (Brent's variant)
#    wiener        d is tiny (< n^.25)-> continued fractions
#    batch_gcd     two moduli share a prime (broken RNG) -> pairwise GCD
#
#  None of these factor a properly generated RSA key (primes large, far apart,
#  with proper entropy; d large). For ROCA, ECM, the sieves, or lattice attacks
#  (Boneh-Durfee, Coppersmith), use the full RsaCtfTool -- they're out of scope
#  for a readable from-scratch engine.
#
#  Output contract (matches tools/fermat_attack.py):
#    on success -> a PEM "RSA PRIVATE KEY" on stdout (exit 0)
#    on failure -> nothing on stdout (exit 1); diagnostics go to stderr.
#
#  Usage:
#    rsa_recover.py --publickey KEY|CERT [--attack a,b,c|all] [--bound N] [--max-iter N]
#    rsa_recover.py --batch-gcd KEY1 KEY2 [KEY3 ...]      # multi-key GCD mode
#    rsa_recover.py --selftest                            # build weak keys and verify
# =============================================================================

import argparse
import math
import random
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import load_pem_x509_certificate

# Attacks this engine can actually run (used when --attack all / by the toolkit).
SUPPORTED = ["smallq", "fermat", "pollard_p_1", "pollard_rho", "wiener"]


# -----------------------------------------------------------------------------
# Key / cert parsing and private-key reconstruction
# -----------------------------------------------------------------------------
def load_n_e(path: str):
    """Return (n, e) from a PEM public key OR a PEM X.509 certificate."""
    data = open(path, "rb").read()
    pub = None
    try:
        pub = serialization.load_pem_public_key(data)
    except Exception:
        try:
            pub = load_pem_x509_certificate(data).public_key()
        except Exception as exc:
            sys.exit(f"[recover] could not parse a public key from {path}: {exc}")
    if not isinstance(pub, rsa.RSAPublicKey):
        sys.exit("[recover] not an RSA public key")
    nums = pub.public_numbers()
    return nums.n, nums.e


def build_private_pem(n: int, e: int, p: int, q: int) -> bytes:
    """Rebuild a full RSA private key (with CRT params) from (n, e, p, q)."""
    # phi(n) = (p-1)(q-1); the private exponent is e^{-1} mod phi.
    d = pow(e, -1, (p - 1) * (q - 1))
    # `cryptography` expects p as the larger CRT prime when computing iqmp.
    if p < q:
        p, q = q, p
    dmp1 = rsa.rsa_crt_dmp1(d, p)          # d mod (p-1)
    dmq1 = rsa.rsa_crt_dmq1(d, q)          # d mod (q-1)
    iqmp = rsa.rsa_crt_iqmp(p, q)          # q^{-1} mod p
    pub = rsa.RSAPublicNumbers(e, n)
    priv = rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub).private_key()
    return priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _verify(n, p, q):
    """Sanity check: p, q are a real, nontrivial factorisation of n."""
    return p > 1 and q > 1 and p * q == n


# -----------------------------------------------------------------------------
# Attack 1: small factor (trial division)  --  "smallq"
# -----------------------------------------------------------------------------
def small_factor(n: int, bound: int = 1_000_000):
    """If one prime is <= bound, trial division finds it almost instantly.

    We test 2, then odd candidates, stopping once a candidate exceeds sqrt(n)
    (past that point a factor would have a complement below sqrt(n) we'd have
    already found).
    """
    if n % 2 == 0:
        return 2, n // 2
    i = 3
    while i <= bound and i * i <= n:
        if n % i == 0:
            return i, n // i
        i += 2
    return None


# -----------------------------------------------------------------------------
# Attack 2: Fermat factorisation  --  "fermat"
# -----------------------------------------------------------------------------
def fermat(n: int, max_iter: int = 5_000_000):
    """Works when |p - q| is small. Write n = a^2 - b^2 = (a-b)(a+b).

    Start a at ceil(sqrt(n)); for each a check whether a^2 - n is a perfect
    square b^2. If so, p = a - b and q = a + b. The number of steps is roughly
    ((p+q)/2 - sqrt(n)), which is tiny when the primes are close.
    """
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_iter):
        b2 = a * a - n
        if b2 >= 0:
            b = math.isqrt(b2)
            if b * b == b2:
                p, q = a - b, a + b
                if _verify(n, p, q):
                    return p, q, i + 1
        a += 1
    return None


# -----------------------------------------------------------------------------
# Attack 3: Pollard's p-1  --  "pollard_p_1"
# -----------------------------------------------------------------------------
def pollard_p_minus_1(n: int, bound: int = 100_000):
    """Works when some prime p has a "smooth" p-1 (only small prime factors).

    By Fermat's little theorem, a^(k(p-1)) = 1 (mod p) for any a coprime to p.
    If p-1 divides M = lcm(1..bound) (true when p-1 is bound-smooth), then
    a^M = 1 (mod p), so p | (a^M - 1). We accumulate the exponent by repeatedly
    raising a to j for j = 2..bound, periodically taking gcd(a-1, n).
    """
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        if j % 1000 == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g, n // g
    g = math.gcd(a - 1, n)
    if 1 < g < n:
        return g, n // g
    return None


# -----------------------------------------------------------------------------
# Attack 4: Pollard's rho (Brent's improvement)  --  "pollard_rho"
# -----------------------------------------------------------------------------
def _pollard_brent_once(n: int):
    """One randomized attempt; returns a nontrivial factor or None.

    Iterates the map x -> x^2 + c (mod n). Two sequences "collide" mod a factor
    long before mod n, and Brent's cycle detection plus batched gcd makes this
    fast for a smallish factor.
    """
    if n % 2 == 0:
        return 2
    y, c, m = random.randint(1, n - 1), random.randint(1, n - 1), 128
    g = r = q = 1
    x = ys = 0
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(m, r - k)):
                y = (y * y + c) % n
                q = q * abs(x - y) % n
            g = math.gcd(q, n)
            k += m
        r *= 2
    if g == n:
        while True:
            ys = (ys * ys + c) % n
            g = math.gcd(abs(x - ys), n)
            if g > 1:
                break
    return None if g == n else g


def pollard_rho(n: int, attempts: int = 12):
    """Retry the randomized rho a few times (different c/seed each time)."""
    for _ in range(attempts):
        f = _pollard_brent_once(n)
        if f and 1 < f < n and n % f == 0:
            return f, n // f
    return None


# -----------------------------------------------------------------------------
# Attack 5: Wiener's attack  --  "wiener"
# -----------------------------------------------------------------------------
def _cf_expansion(num: int, den: int):
    """Continued-fraction terms of num/den."""
    terms = []
    while den:
        a = num // den
        terms.append(a)
        num, den = den, num - a * den
    return terms


def _convergents(terms):
    """Yield (numerator, denominator) of each convergent of a CF."""
    h0, h1, k0, k1 = 0, 1, 1, 0
    for a in terms:
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        yield h1, k1


def wiener(n: int, e: int):
    """Works when the private exponent d is very small (d < n^0.25).

    Then k/d is a convergent of the continued fraction of e/n. For each
    convergent k/d we test the guess: phi = (e*d - 1)/k must be an integer, and
    x^2 - (n - phi + 1)x + n = 0 must have integer roots p, q.
    """
    for k, d in _convergents(_cf_expansion(e, n)):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1                     # = p + q
        disc = s * s - 4 * n                # = (p - q)^2
        if disc < 0:
            continue
        t = math.isqrt(disc)
        if t * t != disc or (s + t) % 2:
            continue
        p, q = (s + t) // 2, (s - t) // 2
        if _verify(n, p, q):
            return p, q
    return None


# -----------------------------------------------------------------------------
# Attack 6: batch GCD across many moduli  --  "batch_gcd" (multi-key)
# -----------------------------------------------------------------------------
def batch_gcd(moduli):
    """If two RSA moduli were generated with a broken RNG they may share a
    prime. gcd(n_i, n_j) then reveals that prime and breaks BOTH keys.

    This is pairwise O(k^2) -- fine for a CTF-sized batch. For Internet-scale
    corpora you'd use a product/remainder tree (Bernstein), but the idea is the
    same. Returns {index: (p, q)} for every modulus we could factor.
    """
    out = {}
    k = len(moduli)
    for i in range(k):
        for j in range(i + 1, k):
            g = math.gcd(moduli[i], moduli[j])
            if g > 1:
                if g != moduli[i] and i not in out:
                    out[i] = (g, moduli[i] // g)
                if g != moduli[j] and j not in out:
                    out[j] = (g, moduli[j] // g)
    return out


# -----------------------------------------------------------------------------
# Single-key dispatch
# -----------------------------------------------------------------------------
def run_single(n, e, attacks, bound, max_iter):
    """Run the requested attacks in order; return (p, q, name) or None."""
    for a in attacks:
        res = None
        if a == "smallq":
            res = small_factor(n, bound)
        elif a == "fermat":
            res = fermat(n, max_iter)
            if res:                          # fermat returns (p, q, iters)
                res = (res[0], res[1])
        elif a == "pollard_p_1":
            res = pollard_p_minus_1(n, bound)
        elif a == "pollard_rho":
            res = pollard_rho(n)
        elif a == "wiener":
            res = wiener(n, e)
        else:
            print(f"[recover] '{a}' not implemented here -> use RsaCtfTool.", file=sys.stderr)
            continue

        if res and _verify(n, res[0], res[1]):
            print(f"[recover] SUCCESS via {a}", file=sys.stderr)
            return res[0], res[1], a
    return None


def parse_attacks(arg: str):
    """Turn the --attack value into an ordered, supported attack list."""
    if arg == "all":
        return list(SUPPORTED)
    chosen = []
    for a in arg.split(","):
        a = a.strip()
        if not a:
            continue
        if a in SUPPORTED:
            chosen.append(a)
        else:
            print(f"[recover] '{a}' isn't in the offline engine -> use RsaCtfTool for it.",
                  file=sys.stderr)
    return chosen


# -----------------------------------------------------------------------------
# Self-test: build weak keys and confirm each attack recovers them
# -----------------------------------------------------------------------------
def selftest() -> int:
    import sympy
    ok = True

    def chk(name, n, e, p, q):
        nonlocal ok
        good = _verify(n, p, q) and p * q == n
        print(f"  {'PASS' if good else 'FAIL'}: {name}")
        ok = ok and good

    # smallq: a tiny prime times a big one
    p = 1009
    q = sympy.nextprime(random.randint(2**255, 2**256))
    n = p * q
    r = small_factor(n)
    chk("smallq", n, 65537, *(r or (0, 0)))

    # fermat: two close primes
    p = sympy.randprime(2**255, 2**256)
    q = sympy.nextprime(p + random.randint(2, 10**5))
    n = p * q
    r = fermat(n)
    chk("fermat", n, 65537, *((r[0], r[1]) if r else (0, 0)))

    # pollard_p_1: build p with smooth p-1
    S = 1
    for pr in list(sympy.primerange(2, 60)):
        S *= pr
    p = None
    for t in range(1, 5000):
        cand = S * t + 1
        if sympy.isprime(cand):
            p = cand
            break
    q = sympy.nextprime(random.randint(2**200, 2**201))
    n = p * q
    r = pollard_p_minus_1(n, bound=60)
    chk("pollard_p_1", n, 65537, *(r or (0, 0)))

    # pollard_rho: a moderate (findable) factor
    p = sympy.nextprime(random.randint(2**40, 2**41))
    q = sympy.nextprime(random.randint(2**200, 2**201))
    n = p * q
    r = pollard_rho(n)
    chk("pollard_rho", n, 65537, *(r or (0, 0)))

    # wiener: tiny private exponent d
    p = sympy.randprime(2**255, 2**256)
    q = sympy.randprime(2**255, 2**256)
    while q == p:
        q = sympy.randprime(2**255, 2**256)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 3
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)
    r = wiener(n, e)
    chk("wiener", n, e, *(r or (0, 0)))

    # batch_gcd: two moduli sharing a prime
    shared = sympy.randprime(2**255, 2**256)
    n1 = shared * sympy.randprime(2**255, 2**256)
    n2 = shared * sympy.randprime(2**255, 2**256)
    facs = batch_gcd([n1, n2])
    good = 0 in facs and 1 in facs and facs[0][0] * facs[0][1] == n1
    print(f"  {'PASS' if good else 'FAIL'}: batch_gcd")
    ok = ok and good

    print("[selftest]", "all attacks OK" if ok else "FAILURES present")
    return 0 if ok else 1


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Transparent offline RSA key recovery (lab/CTF only).")
    ap.add_argument("--publickey", help="PEM public key or certificate (single-key mode)")
    ap.add_argument("--attack", default="all", help="comma-separated attacks, or 'all' (default)")
    ap.add_argument("--bound", type=int, default=1_000_000, help="trial / p-1 smoothness bound")
    ap.add_argument("--max-iter", type=int, default=5_000_000, help="Fermat iteration cap")
    ap.add_argument("--batch-gcd", nargs="+", metavar="KEY", help="two+ keys: factor any sharing a prime")
    ap.add_argument("--selftest", action="store_true", help="build weak keys and verify every attack")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())

    # Multi-key batch-GCD mode.
    if args.batch_gcd:
        keys = [load_n_e(f) for f in args.batch_gcd]
        moduli = [n for (n, _e) in keys]
        facs = batch_gcd(moduli)
        if not facs:
            print("[recover] no shared primes among the supplied moduli.", file=sys.stderr)
            sys.exit(1)
        for idx, (p, q) in sorted(facs.items()):
            n, e = keys[idx]
            sys.stderr.write(f"[recover] {args.batch_gcd[idx]} broken (shared prime)\n")
            sys.stdout.write(f"# {args.batch_gcd[idx]}\n")
            sys.stdout.buffer.write(build_private_pem(n, e, p, q))
            sys.stdout.write("\n")
        sys.exit(0)

    # Single-key mode.
    if not args.publickey:
        ap.error("either --publickey, --batch-gcd, or --selftest is required")

    n, e = load_n_e(args.publickey)
    print(f"[recover] n is {n.bit_length()} bits, e={e}", file=sys.stderr)
    attacks = parse_attacks(args.attack)
    if not attacks:
        print("[recover] no runnable offline attacks selected.", file=sys.stderr)
        sys.exit(1)

    res = run_single(n, e, attacks, args.bound, args.max_iter)
    if res is None:
        print(f"[recover] could not recover the key with: {', '.join(attacks)}", file=sys.stderr)
        sys.exit(1)
    p, q, _name = res
    sys.stdout.buffer.write(build_private_pem(n, e, p, q))


if __name__ == "__main__":
    main()
