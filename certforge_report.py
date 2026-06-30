#!/usr/bin/env python3
# CertForge -- PsypherLabs. LAB / CTF USE ONLY.
# =============================================================================
#  certforge_report.py  --  ADD-ON reporter. Touches none of the main code.
#
#  Point it at a directory that a toolkit run left behind (the lab dir after
#  option [c], or a ca_attack_* dir after option [b]). It reads the CA certs,
#  the recovered key and the forged client cert with openssl, RE-VERIFIES them
#  independently, and writes:
#      * a self-contained HTML panel  (nice to look at in a browser)
#      * one JSON-Lines record        (ingestible by a SIEM / Splunk / ELK)
#
#  Usage:
#    python3 certforge_report.py <run_dir> [options]
#
#  Options:
#    --mtls HOST:PORT   actively connect with the forged cert, record HTTP code
#    --attack NAME      record which attack was used (e.g. fermat)
#    --log FILE         parse a captured toolkit log for attack name + HTTP code
#    --out-html PATH    HTML output            (default: <run_dir>/certforge-report.html)
#    --out-json PATH    JSONL output, appended (default: ./certforge-results.jsonl)
#    --print-json       also echo the JSON object to stdout
#    --open             open the HTML report in your browser when done
#
#  Examples:
#    python3 certforge_report.py weak_lab --attack fermat --open
#    python3 certforge_report.py weak_lab/ca_attack_* --mtls 127.0.0.1:24443
#    ../toolkit.sh | tee /tmp/run.log   # then:
#    python3 certforge_report.py weak_lab --log /tmp/run.log
# =============================================================================
import argparse
import datetime
import glob
import html
import json
import os
import re
import socket
import subprocess
import sys

TOOL = "CertForge"
VENDOR = "PsypherLabs"
VERSION = "1.0.0"


# ----------------------------------------------------------------------------- helpers
def run(cmd, stdin=None):
    """Run a command, return (rc, stdout) with stderr folded out. Never raises."""
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=30)
        return p.returncode, p.stdout.decode(errors="replace")
    except Exception:
        return 1, ""


def x(cert, *args):
    """openssl x509 -in cert -noout <args>, return stdout text."""
    _, out = run(["openssl", "x509", "-in", cert, "-noout", *args])
    return out.strip()


def iso(openssl_date):
    """'Jun 30 10:01:47 2026 GMT' -> '2026-06-30T10:01:47Z' (best effort)."""
    s = re.sub(r"\s+", " ", openssl_date.replace("GMT", "")).strip()
    for fmt in ("%b %d %H:%M:%S %Y",):
        try:
            return datetime.datetime.strptime(s, fmt).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    return openssl_date or None


def modulus_of_cert(cert):
    return x(cert, "-modulus").replace("Modulus=", "").strip() or None


def modulus_of_key(keyfile):
    for tool in (["openssl", "rsa", "-in", keyfile, "-noout", "-modulus"],
                 ["openssl", "pkey", "-in", keyfile, "-pubout"]):
        rc, out = run(tool)
        if rc == 0 and "Modulus=" in out:
            return out.split("Modulus=", 1)[1].strip()
    return None


def analyze_cert(cert):
    """Pull every field we can out of one certificate."""
    if not cert or not os.path.exists(cert):
        return None
    text = x(cert, "-text")
    subject = x(cert, "-subject", "-nameopt", "RFC2253").replace("subject=", "").strip()
    issuer = x(cert, "-issuer", "-nameopt", "RFC2253").replace("issuer=", "").strip()
    serial = x(cert, "-serial").replace("serial=", "").strip()
    fpr = x(cert, "-fingerprint", "-sha256").split("=", 1)[-1].strip()
    nb = x(cert, "-startdate").replace("notBefore=", "").strip()
    na = x(cert, "-enddate").replace("notAfter=", "").strip()

    m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
    bits = int(m.group(1)) if m else None
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    algo = m.group(1) if m else None

    ca_true = "CA:TRUE" in text
    eku = []
    for needle, short in (("TLS Web Client Authentication", "clientAuth"),
                          ("TLS Web Server Authentication", "serverAuth"),
                          ("Code Signing", "codeSigning"),
                          ("E-mail Protection", "emailProtection")):
        if needle in text:
            eku.append(short)
    san = re.findall(r"DNS:([^,\s]+)", text) + ["IP:" + ip for ip in re.findall(r"IP Address:([^,\s]+)", text)]

    return {
        "file": os.path.basename(cert),
        "subject": subject or None,
        "issuer": issuer or None,
        "self_signed": bool(subject and subject == issuer),
        "key_type": algo,
        "key_bits": bits,
        "serial": serial or None,
        "not_before": iso(nb),
        "not_after": iso(na),
        "basic_constraints_ca": ca_true,
        "extended_key_usage": eku,
        "subject_alt_name": san,
        "fingerprint_sha256": fpr or None,
        "_modulus": modulus_of_cert(cert),
        "_path": cert,
    }


def find_artifacts(d):
    """Locate the CA certs, recovered key and forged cert by either naming scheme."""
    def first(*names):
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return p
        return None

    forged = first("myclient.crt")
    if not forged:
        crts = sorted(glob.glob(os.path.join(d, "*.crt")))
        forged = crts[0] if crts else None
    forged_key = first("myclient.key")
    if not forged_key:
        keys = sorted(glob.glob(os.path.join(d, "*.key")))
        forged_key = keys[0] if keys else None

    return {
        "root": first("root_ca.pem", "cert3.pem"),
        "intermediate": first("web_ca.pem", "cert2.pem"),
        "leaf": first("server.pem", "cert1.pem"),
        "recovered_key": first("root_ca_priv.pem"),
        "forged": forged,
        "forged_key": forged_key,
    }


def parse_log(path):
    out = {"attack": None, "engine": None, "http_code": None, "forge_ok": False}
    try:
        txt = open(path, errors="replace").read()
    except OSError:
        return out
    m = re.search(r"attacks?:\s*([A-Za-z0-9_,]+)", txt)
    if m:
        out["attack"] = m.group(1)
    if "using offline engine" in txt or "rsa_recover" in txt:
        out["engine"] = "offline"
    elif "RsaCtfTool" in txt:
        out["engine"] = "rsactftool"
    m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", txt)
    if m:
        out["http_code"] = int(m.group(1))
    out["forge_ok"] = "myclient.crt: OK" in txt
    return out


def mtls_probe(target, root, cert, key):
    """Connect with the forged client cert; return (http_code|None, accepted_bool)."""
    if not (cert and key):
        return None, None
    url = "https://%s/" % target
    rc, out = run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                   "-k", "--cert", cert, "--key", key, "--max-time", "12", url])
    code = out.strip()
    if rc == 0 and code.isdigit() and code != "000":
        return int(code), True
    return (int(code) if code.isdigit() and code != "000" else None), False


# ----------------------------------------------------------------------------- HTML
def esc(v):
    return html.escape("" if v is None else str(v))


def rows(pairs):
    out = []
    for k, v, *rest in pairs:
        mono = rest and rest[0] == "mono"
        good = rest and rest[0] == "good"
        classes = "v mono" if mono else "v"
        style = ' style="color:var(--ok)"' if good else ""
        out.append('<div class="row"><span class="k">%s</span>'
                   '<span class="%s"%s>%s</span></div>' % (esc(k), classes, style, esc(v)))
    return "".join(out)


def yn(b):
    return "yes" if b else ("no" if b is False else "unknown")


def render_html(rec, title):
    ca = rec.get("ca") or {}
    fg = rec.get("forged_cert") or {}
    rcv = rec.get("recovery") or {}
    mt = rec.get("mtls_test") or {}
    inter = rec.get("intermediate") or {}
    leaf = rec.get("leaf") or {}

    outcome = rec["outcome"]
    badge_cls = {"success": "ok", "partial": "warn", "fail": "bad"}.get(outcome, "warn")

    metrics = [("outcome", outcome.upper(), badge_cls),
               ("attack used", rec["attack"]["selected"] or "—", "neutral"),
               ("key matches CA", yn(rcv.get("matches_ca_pubkey")),
                "ok" if rcv.get("matches_ca_pubkey") else "neutral")]
    if mt.get("attempted"):
        metrics.append(("live mTLS",
                        ("HTTP %s" % mt["http_code"]) if mt.get("http_code") else "no answer",
                        "ok" if mt.get("accepted") else "bad"))

    metric_html = "".join(
        '<div class="metric %s"><div class="ml">%s</div><div class="mv">%s</div></div>'
        % (cls, esc(label), esc(val)) for label, val, cls in metrics)

    chain_html = ""
    chain = [("leaf", leaf), ("intermediate", inter), ("root CA", ca)]
    chain_rows = ""
    for role, c in chain:
        if c:
            chain_rows += ("<tr><td>%s</td><td>%s bit</td><td class='mono'>%s</td></tr>"
                           % (esc(role), esc(c.get("key_bits")), esc(c.get("subject"))))
    if chain_rows:
        chain_html = ("<div class='card'><h3>Certificate chain</h3>"
                      "<table class='chain'><tr><th>role</th><th>key</th><th>subject</th></tr>"
                      "%s</table></div>" % chain_rows)

    mtls_card = ""
    if mt.get("attempted"):
        mtls_card = ("<div class='card'><h3>Live mTLS test</h3>%s</div>" % rows([
            ("target", mt.get("target")),
            ("HTTP code", mt.get("http_code")),
            ("forged cert accepted", yn(mt.get("accepted")),
             "good" if mt.get("accepted") else None),
        ]))

    ca_card = "<div class='card'><h3>Certificate authority attacked</h3>%s</div>" % rows([
        ("file", ca.get("file"), "mono"),
        ("subject", ca.get("subject")),
        ("issuer", ca.get("issuer")),
        ("self-signed", yn(ca.get("self_signed"))),
        ("key", "%s %s bit" % (ca.get("key_type") or "", ca.get("key_bits") or "?")),
        ("serial", ca.get("serial"), "mono"),
        ("valid", "%s  to  %s" % (ca.get("not_before"), ca.get("not_after"))),
        ("SHA-256", ca.get("fingerprint_sha256"), "mono"),
    ])

    rcv_card = "<div class='card'><h3>Key recovery</h3>%s</div>" % rows([
        ("engine", rcv.get("engine")),
        ("attack", rec["attack"]["selected"]),
        ("recovered key", rcv.get("key_file"), "mono"),
        ("key size", "%s bit" % rcv.get("key_bits") if rcv.get("key_bits") else None),
        ("matches CA public key", yn(rcv.get("matches_ca_pubkey")),
         "good" if rcv.get("matches_ca_pubkey") else None),
    ])

    fg_card = "<div class='card'><h3>Forged client certificate</h3>%s</div>" % rows([
        ("file", fg.get("file"), "mono"),
        ("subject", fg.get("subject")),
        ("issuer", fg.get("issuer")),
        ("serial", fg.get("serial"), "mono"),
        ("key", "%s %s bit" % (fg.get("key_type") or "", fg.get("key_bits") or "?")),
        ("CA:FALSE", yn(fg.get("basic_constraints_ca") is False)),
        ("ext key usage", ", ".join(fg.get("extended_key_usage") or []) or "—"),
        ("SAN", ", ".join(fg.get("subject_alt_name") or []) or "—"),
        ("verifies against CA", yn(fg.get("verifies_against_ca")),
         "good" if fg.get("verifies_against_ca") else None),
        ("key matches cert", yn(fg.get("key_matches_cert")),
         "good" if fg.get("key_matches_cert") else None),
        ("SHA-256", fg.get("fingerprint_sha256"), "mono"),
    ])

    return TEMPLATE % {
        "title": esc(title),
        "tool": TOOL, "vendor": VENDOR, "version": VERSION,
        "host": esc(rec.get("host")), "ts": esc(rec.get("timestamp")),
        "dir": esc(rec.get("artifacts_dir")),
        "badge_cls": badge_cls, "outcome": esc(outcome.upper()),
        "metrics": metric_html,
        "cards": ca_card + rcv_card + fg_card + mtls_card + chain_html,
    }


TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
:root{--bg:#faf9f5;--card:#ffffff;--ink:#1f1f1d;--mut:#6b6a64;--line:#e7e5dd;
--ok:#2f7d32;--okbg:#e7f3e2;--bad:#b3261e;--badbg:#fbe9e7;--warn:#8a5a00;--warnbg:#faf0d7;--accent:#1d6e56}
@media(prefers-color-scheme:dark){:root{--bg:#1a1a18;--card:#242422;--ink:#ecebe3;--mut:#a3a299;
--line:#37372f;--ok:#7fc47f;--okbg:#1e3a1e;--bad:#e88;--badbg:#3a1e1e;--warn:#e0b050;--warnbg:#3a2f10;--accent:#5dcaa5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.5;padding:28px}
.wrap{max-width:920px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;margin-bottom:22px;
border-bottom:1px solid var(--line);padding-bottom:16px}
h1{font-size:19px;font-weight:600;margin:0}
.sub{font-size:12.5px;color:var(--mut);margin-top:4px}
.badge{font-size:13px;font-weight:600;padding:6px 14px;border-radius:20px;white-space:nowrap}
.badge.ok{background:var(--okbg);color:var(--ok)}.badge.bad{background:var(--badbg);color:var(--bad)}
.badge.warn{background:var(--warnbg);color:var(--warn)}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:18px}
.metric{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.metric.ok{background:var(--okbg);border-color:transparent}.metric.bad{background:var(--badbg);border-color:transparent}
.metric.warn{background:var(--warnbg);border-color:transparent}
.ml{font-size:12px;color:var(--mut)}.metric.ok .ml{color:var(--ok)}.metric.bad .ml{color:var(--bad)}.metric.warn .ml{color:var(--warn)}
.mv{font-size:21px;font-weight:600;margin-top:3px}.metric.ok .mv{color:var(--ok)}.metric.bad .mv{color:var(--bad)}.metric.warn .mv{color:var(--warn)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card h3{font-size:14px;font-weight:600;margin:0 0 10px;color:var(--accent)}
.row{display:flex;justify-content:space-between;gap:14px;padding:3px 0;font-size:12.5px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:none}
.k{color:var(--mut);white-space:nowrap}.v{text-align:right;word-break:break-word}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}
table.chain{width:100%%;border-collapse:collapse;font-size:12px}
table.chain th{text-align:left;color:var(--mut);font-weight:500;padding:3px 6px;border-bottom:1px solid var(--line)}
table.chain td{padding:4px 6px;border-bottom:1px solid var(--line);vertical-align:top}
footer{margin-top:22px;font-size:11.5px;color:var(--mut);text-align:center}
</style></head><body><div class="wrap">
<header><div><h1>%(tool)s &middot; run report</h1>
<div class="sub">%(vendor)s &middot; v%(version)s &middot; %(host)s &middot; %(ts)s<br>artifacts: %(dir)s</div></div>
<span class="badge %(badge_cls)s">%(outcome)s</span></header>
<div class="metrics">%(metrics)s</div>
<div class="grid">%(cards)s</div>
<footer>Lab / CTF use only. Recovery succeeds only against deliberately weak keys.</footer>
</div></body></html>"""


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="CertForge add-on reporter (HTML + JSONL).")
    ap.add_argument("run_dir", nargs="?", default=".", help="directory a run left behind")
    ap.add_argument("--mtls", metavar="HOST:PORT", help="actively test mTLS with the forged cert")
    ap.add_argument("--attack", help="attack name used (e.g. fermat)")
    ap.add_argument("--log", help="captured toolkit log to mine for attack name + HTTP code")
    ap.add_argument("--out-html", help="HTML output path")
    ap.add_argument("--out-json", default="certforge-results.jsonl", help="JSONL output (appended)")
    ap.add_argument("--print-json", action="store_true", help="echo the JSON object to stdout")
    ap.add_argument("--open", dest="open_html", action="store_true", help="open the HTML when done")
    args = ap.parse_args()

    # a glob like ca_attack_* may come in unexpanded
    run_dir = args.run_dir
    if not os.path.isdir(run_dir):
        hits = sorted(glob.glob(run_dir))
        run_dir = hits[0] if hits else run_dir
    if not os.path.isdir(run_dir):
        sys.exit("[report] not a directory: %s" % args.run_dir)

    art = find_artifacts(run_dir)
    if not art["root"]:
        sys.exit("[report] no CA cert found in %s (looked for root_ca.pem / cert3.pem)" % run_dir)

    loginfo = parse_log(args.log) if args.log else {}
    attack = args.attack or loginfo.get("attack")
    engine = loginfo.get("engine") or ("offline" if art["recovered_key"] else None)

    ca = analyze_cert(art["root"])
    inter = analyze_cert(art["intermediate"])
    leaf = analyze_cert(art["leaf"])
    forged = analyze_cert(art["forged"])

    # recovery analysis
    rec_key_mod = modulus_of_key(art["recovered_key"]) if art["recovered_key"] else None
    rec_bits = None
    if art["recovered_key"]:
        _, t = run(["openssl", "rsa", "-in", art["recovered_key"], "-noout", "-text"])
        m = re.search(r"Private-Key:\s*\((\d+)", t) or re.search(r"\((\d+)\s*bit", t)
        rec_bits = int(m.group(1)) if m else (ca.get("key_bits") if ca else None)
    recovery = {
        "engine": engine,
        "key_file": os.path.basename(art["recovered_key"]) if art["recovered_key"] else None,
        "key_recovered": bool(art["recovered_key"]),
        "key_bits": rec_bits,
        "matches_ca_pubkey": (rec_key_mod is not None and ca is not None
                              and rec_key_mod == ca.get("_modulus")),
    }

    # forged cert verification (independent)
    forged_verifies = None
    key_matches_cert = None
    if forged:
        rc, _ = run(["openssl", "verify", "-CAfile", art["root"], art["forged"]])
        forged_verifies = (rc == 0)
        if art["forged_key"]:
            key_matches_cert = (modulus_of_key(art["forged_key"]) == forged.get("_modulus"))
        forged["verifies_against_ca"] = forged_verifies
        forged["key_matches_cert"] = key_matches_cert

    # mTLS
    mtls = {"attempted": False, "target": None, "http_code": None, "accepted": None}
    if args.mtls:
        code, ok = mtls_probe(args.mtls, art["root"], art["forged"], art["forged_key"])
        mtls = {"attempted": True, "target": args.mtls, "http_code": code, "accepted": ok}
    elif loginfo.get("http_code") is not None:
        mtls = {"attempted": True, "target": None, "http_code": loginfo["http_code"],
                "accepted": loginfo["http_code"] < 500}

    outcome = "success" if forged_verifies else ("partial" if forged else "fail")

    chain_bits = [c.get("key_bits") for c in (leaf, inter, ca) if c]

    def strip_priv(d):  # drop the internal _modulus/_path before serialising
        return {k: v for k, v in d.items() if not k.startswith("_")} if d else None

    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": TOOL, "vendor": VENDOR, "version": VERSION,
        "host": socket.gethostname(),
        "artifacts_dir": os.path.abspath(run_dir),
        "outcome": outcome,
        "attack": {"selected": attack, "engine": engine},
        "ca": strip_priv(ca),
        "intermediate": strip_priv(inter),
        "leaf": strip_priv(leaf),
        "recovery": recovery,
        "forged_cert": strip_priv(forged),
        "mtls_test": mtls,
        "chain_key_bits": chain_bits,
    }

    # JSONL (one object per line, append)
    try:
        with open(args.out_json, "a") as f:
            f.write(json.dumps(record) + "\n")
    except OSError as e:
        print("[report] could not write JSON: %s" % e, file=sys.stderr)

    # HTML
    out_html = args.out_html or os.path.join(run_dir, "certforge-report.html")
    try:
        with open(out_html, "w") as f:
            f.write(render_html(record, "%s run report" % TOOL))
    except OSError as e:
        print("[report] could not write HTML: %s" % e, file=sys.stderr)
        out_html = None

    if args.print_json:
        print(json.dumps(record, indent=2))

    print("[report] outcome: %s" % outcome)
    if out_html:
        print("[report] HTML : %s" % os.path.abspath(out_html))
    print("[report] JSON : %s" % os.path.abspath(args.out_json))

    if args.open_html and out_html:
        import webbrowser
        webbrowser.open("file://" + os.path.abspath(out_html))


if __name__ == "__main__":
    main()
