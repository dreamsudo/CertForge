#!/usr/bin/env python3
# CertForge -- PsypherLabs. LAB / CTF USE ONLY.
"""
fermat_attack.py — recover an RSA private key from a *weak* public key whose
two primes are close together (the classic "Fermat-factorable" CTF weakness).

This is a transparent, single-attack stand-in for RsaCtfTool's `fermat` attack.
It does NOT factor properly generated CA keys (their primes are far apart) — by
design, just like RsaCtfTool can't.

Usage:
    python3 fermat_attack.py --publickey root_ca_pub.pem            > priv.pem
    python3 fermat_attack.py --publickey root_ca.pem                > priv.pem   # cert works too

Output (stdout): a PEM RSA PRIVATE KEY on success; nothing on failure (exit 1).
Diagnostics go to stderr.
"""
import argparse
import math
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import load_pem_x509_certificate


def load_n_e(path: str):
    """Load (n, e) from a PEM public key OR a PEM X.509 certificate."""
    data = open(path, "rb").read()
    pub = None
    try:
        pub = serialization.load_pem_public_key(data)
    except Exception:
        try:
            pub = load_pem_x509_certificate(data).public_key()
        except Exception as exc:
            sys.exit(f"[fermat] could not parse a public key from {path}: {exc}")
    if not isinstance(pub, rsa.RSAPublicKey):
        sys.exit("[fermat] not an RSA public key")
    nums = pub.public_numbers()
    return nums.n, nums.e


def fermat(n: int, max_iter: int):
    """Return (p, q) if close-prime factorization succeeds, else None."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_iter):
        b2 = a * a - n
        if b2 >= 0:
            b = math.isqrt(b2)
            if b * b == b2:
                p, q = a - b, a + b
                if p > 1 and q > 1 and p * q == n:
                    return p, q, i + 1
        a += 1
    return None


def build_private_pem(n: int, e: int, p: int, q: int) -> bytes:
    d = pow(e, -1, (p - 1) * (q - 1))
    # cryptography wants p as the larger CRT prime for iqmp; normalize.
    if p < q:
        p, q = q, p
    dmp1 = rsa.rsa_crt_dmp1(d, p)
    dmq1 = rsa.rsa_crt_dmq1(d, q)
    iqmp = rsa.rsa_crt_iqmp(p, q)
    pub = rsa.RSAPublicNumbers(e, n)
    priv = rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub).private_key()
    return priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--publickey", required=True, help="PEM public key or certificate")
    ap.add_argument("--max-iter", type=int, default=5_000_000,
                    help="Fermat iteration cap (default 5,000,000)")
    args = ap.parse_args()

    n, e = load_n_e(args.publickey)
    print(f"[fermat] n is {n.bit_length()} bits, e={e}", file=sys.stderr)

    res = fermat(n, args.max_iter)
    if res is None:
        print(f"[fermat] not close-prime factorable within {args.max_iter} iterations.",
              file=sys.stderr)
        sys.exit(1)

    p, q, iters = res
    print(f"[fermat] FACTORED in {iters} iteration(s); |p-q| = {abs(p - q)}",
          file=sys.stderr)
    sys.stdout.buffer.write(build_private_pem(n, e, p, q))


if __name__ == "__main__":
    main()
