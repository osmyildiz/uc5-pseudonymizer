#!/usr/bin/env python3
"""UC5 local pseudonymizer for CSV tables (prototype, phase 1).

Runs on the partner's own machine. It reads a CSV, replaces IPv4 addresses, MAC addresses, e-mail addresses and
other identifiers with keyed tokens, and writes a new CSV and a report. It never uploads anything: this file
imports no network module (see ALLOWED_IMPORTS; a test checks it), and it can be run in a container with no
network (README.md).

Two steps:
    python3 uc5_pseudonymize.py propose  data.csv --out OUTDIR            # writes OUTDIR/data.plan.json
    (read the plan; change any column's action: token, drop, shift or keep)
    python3 uc5_pseudonymize.py apply    data.csv --plan OUTDIR/data.plan.json --out OUTDIR [--key KEYFILE]

Find the device behind a code (only the key's owner can):
    python3 uc5_pseudonymize.py lookup   devices.txt [--find CODE] [--key KEYFILE]
    devices.txt holds one value per line (an IP, MAC or e-mail address, or a host name). Each value gets the code
    a token column would give it; with --find, only the value whose code it is. A code cannot be turned back
    into its value: the owner makes the codes of the values they know and compares.

Actions:
    token  every IPv4 address or subnet, MAC and e-mail address in a cell becomes a token; a cell with none of
           these becomes one token as a whole (a host name, a user id)
    drop   the column is removed
    shift  a time column moves by the key's whole number of days (epoch seconds or ISO 8601)
    keep   the column is copied as it is

A token is <kind>_<first 16 hex characters of HMAC-SHA256(key, "<kind>:<normalized value>")>. MACs are lowercased
with ":", IPv4 loses leading zeros, e-mails are lowercased, so one device always gets one token.

The key (32 random bytes and the day shift) is made on first use and kept in its own folder, by default
~/UC5-key/pseudonym.uc5key, readable by its owner only. Keep it; never upload it. Whoever holds it can rebuild the
tokens and re-identify; nobody else can. The tool refuses to write the key into the output folder.

Before the output is kept, a verify step rescans it: no IPv4, MAC or e-mail address may be left (the same patterns
as the UC5 server's upload check), and no raw value that a token column held. If any is left, nothing is written.
This is pseudonymization, not anonymization: the output can still be personal data under GDPR.
"""
import argparse
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

VERSION = "0.3.1"
ALLOWED_IMPORTS = {"argparse", "csv", "decimal", "hashlib", "hmac", "io", "json", "os", "re", "secrets", "sys",
                   "datetime", "pathlib"}

# the UC5 server's upload-check patterns, widened: IPv4 also with zero-padded octets, a subnet
# suffix, a port written as a fifth dotted part (tcpdump "10.0.0.1.443") and at the end of a sentence; MAC also in
# Cisco form (aabb.ccdd.eeff)
IPV4 = r"(?:0{0,2}(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}0{0,2}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
PATTERNS = {
    "ipv4": re.compile(r"(?<!\d)(?<!\d\.)" + IPV4 + r"(?:/\d{1,2})?(?!\d|\.\d+\.\d)"),
    "mac": re.compile(r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
                      r"|(?<![0-9A-Fa-f.])(?=[0-9.]*[A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])"),
    "email": re.compile(r"[\w.+'-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"),
}
BARE_MAC = re.compile(r"^[0-9A-Fa-f]{12}$")
NAME_HINTS = re.compile(r"(^|_)(ip|ips|mac|host|hostname|device|user|username|name|email|mail|victim|attacker|src|dst"
                        r"|source|destination|patient|mrn|serial|owner)(_|$)", re.I)
TIME_HINTS = re.compile(r"(^|_)(time|timestamp|ts|date|datetime|start|end|created|seen)(_|$)", re.I)
KEY_MARKER = "UC5-PSEUDONYM-KEY v1"
MIN_RAW_LEN = 3  # whole-cell raw values shorter than this are not searched for in the output (too many false hits)
SEPARATORS = re.compile(r"[\s,;|/()\[\]<>=:+-]+")  # what may stand between tokens in a list-like cell


# ---------- key ----------

def default_key_path():
    return Path.home() / "UC5-key" / "pseudonym.uc5key"


def load_or_create_key(path):
    """(key bytes, shift days). A new key is 32 random bytes; the shift is a whole number of days, 365 to 3650 back.
    It is written to a temporary file and linked into place, so a half-written key is never read."""
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        key, days = secrets.token_bytes(32), -(365 + secrets.randbelow(3286))
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(f"{KEY_MARKER}\nkey={key.hex()}\nshift_days={days}\n")
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp, path)
                print(f"A new key was made: {path}\nKeep this file. Do not upload it.", file=sys.stderr)
            except FileExistsError:
                pass  # another run made it first: use that one
            except OSError:  # no hard links here (FAT, exFAT, some network shares): create the file directly
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "w") as f:
                        f.write(tmp.read_text())
                        f.flush()
                        os.fsync(f.fileno())
                    print(f"A new key was made: {path}\nKeep this file. Do not upload it.", file=sys.stderr)
                except FileExistsError:
                    pass
        finally:
            tmp.unlink()
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    lines = path.read_text().splitlines()
    if not lines or lines[0] != KEY_MARKER:
        raise SystemExit(f"{path} is not a UC5 key file")
    kv = dict(x.split("=", 1) for x in lines[1:] if "=" in x)
    try:
        key, days = bytes.fromhex(kv["key"]), int(kv["shift_days"])
    except (KeyError, ValueError):
        raise SystemExit(f"{path}: the key file is damaged (key= or shift_days= line)")
    if len(key) != 32:
        raise SystemExit(f"{path}: the key has {len(key)} bytes, expected 32")
    return key, days


def load_key(path):
    """The key of an existing key file; never makes a new one (a new key could not match any earlier code)."""
    if not Path(path).is_file():
        raise SystemExit(f"no key file at {path}: give the key that made the codes with --key")
    return load_or_create_key(path)


def lookup(key, values):
    """[(value, code)]: the code a token column gives each value, as apply would write it."""
    return [(v, tokenize_cell(key, v, set())) for v in values]


def key_id(key):
    """A short public fingerprint of the key (as on the UC5 server): sets made with different keys are never joined."""
    return hmac.new(key, b"key-id", hashlib.sha256).hexdigest()[:8]


def inside(a, b):
    a, b = Path(a).resolve(), Path(b).resolve()
    return a == b or b in a.parents


# ---------- tokens ----------

TOKEN = re.compile(r"\b(?:ip|subnet|mac|email|id)_[0-9a-f]{16}\b")


def token(key, kind, value):
    return kind + "_" + hmac.new(key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:16]


def normalize(kind, raw):
    if kind == "ipv4":
        addr, _, bits = raw.partition("/")
        addr = ".".join(str(int(o)) for o in addr.split("."))
        return ("subnet", f"{addr}/{int(bits)}") if bits else ("ip", addr)
    if kind == "mac":
        h = re.sub(r"[^0-9a-f]", "", raw.lower())
        return "mac", ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return "email", raw.lower()


def tokenize_cell(key, cell, raws):
    """A token column's cell. Every address becomes its typed token. If the cell is only addresses and separators
    (a list such as "10.0.0.1, 10.0.0.2"), that is the result; if anything else is left (a name next to an address,
    a MAC form not recognized), the whole cell becomes one id token, so no leftover text survives. A bare 12-digit
    MAC alone in a cell gets the mac token. Each raw value is added to raws (for the verify step)."""
    s = cell.strip()
    if s == "":
        return cell
    if BARE_MAC.match(s):
        raws.add(s)
        return token(key, *normalize("mac", s))

    def sub(kind):
        def f(m):
            raws.add(m.group(0))
            return token(key, *normalize(kind, m.group(0)))
        return f
    out = s
    for kind in ("email", "mac", "ipv4"):  # e-mail first: its domain may hold digits that look like an address
        out = PATTERNS[kind].sub(sub(kind), out)
    if out != s and SEPARATORS.sub("", TOKEN.sub("", out)) == "":
        return out
    raws.add(s)
    return token(key, "id", s)


# ---------- time shift ----------

EPOCH = re.compile(r"^-?\d+(\.\d+)?$")
ISO_DATE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?=$|[T ])")


def shift_cell(cell, days):
    """Moves a time by whole days. Epoch seconds (1e8 to 1e10) or milliseconds (1e11 to 1e13) are shifted exactly
    (decimal arithmetic, same digits after the point); an ISO 8601 date or time keeps its own text and only its date
    part changes (a whole-day shift leaves the time of day and the offset as they are). Anything else is refused."""
    if cell == "":
        return cell
    if EPOCH.match(cell):
        v = Decimal(cell)
        unit = 1 if Decimal("1e8") <= abs(v) < Decimal("1e10") else 1000 if Decimal("1e11") <= abs(v) < Decimal("1e13") else 0
        if not unit:
            raise SystemExit(f"cannot shift {cell!r}: a number that is neither epoch seconds nor milliseconds "
                             "(a compact date such as 20240101?); drop or keep this column")
        return str(v + days * 86400 * unit)
    m = ISO_DATE.match(cell)
    try:
        datetime.fromisoformat(cell[:-1] + "+00:00" if cell.endswith("Z") else cell)
        if not m:
            raise ValueError
    except ValueError:
        raise SystemExit(f"cannot shift {cell!r}: not epoch seconds or ISO 8601; drop or keep this column")
    d = datetime.strptime(m.group(1), "%Y-%m-%d").date() + timedelta(days=days)
    return d.isoformat() + cell[10:]


# ---------- read, propose, apply ----------

def read_csv(path):
    text = Path(path).read_bytes().decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text, newline="")))
    if not rows:
        raise SystemExit(f"{path} is empty")
    header, body = rows[0], rows[1:]
    if len(set(header)) != len(header):
        raise SystemExit("the header has a repeated column name")
    bad = [i + 2 for i, r in enumerate(body) if len(r) != len(header)]
    if bad:
        raise SystemExit(f"rows with a different number of cells than the header: lines {bad[:10]}")
    return header, body


def propose(header, body):
    """A proposed action per column, with the reason. A heuristic: the partner confirms every column."""
    plan = {}
    for j, name in enumerate(header):
        cells = [r[j] for r in body if r[j] != ""]
        hits = {k: sum(1 for c in cells if p.search(c)) for k, p in PATTERNS.items()}
        long_text = cells and sum(len(c) > 40 or c.count(" ") >= 3 for c in cells) / len(cells) > 0.2
        numeric = cells and all(EPOCH.match(c) for c in cells)
        if any(hits.values()):
            act, why = "token", "holds " + ", ".join(f"{n} {k}" for k, n in hits.items() if n)
        elif long_text:
            act, why = "drop", "free text"
        elif TIME_HINTS.search(name):
            act, why = "shift", "time column"
        elif NAME_HINTS.search(name) and not numeric:
            act, why = "token", "the name suggests an identifier"
        else:
            act, why = "keep", "no address found, name not an identifier"
        plan[name] = {"action": act, "why": why}
    return plan


def scan(text, raws):
    """Counts of address-shaped values, and of raw token-column values (any case), left in text."""
    counts = {k: len(p.findall(text)) for k, p in PATTERNS.items()}
    left = 0
    for r in raws:
        if len(r) >= MIN_RAW_LEN and re.search(r"(?<![A-Za-z0-9])" + re.escape(r) + r"(?![A-Za-z0-9])", text, re.I):
            left += 1
    counts["raw_values_left"] = left
    return counts


def apply(path, plan, out_dir, key_path):
    header, body = read_csv(path)
    unknown = set(plan) - set(header)
    missing = [h for h in header if h not in plan]
    if unknown or missing:
        raise SystemExit(f"the plan does not match the header: missing {missing}, unknown {sorted(unknown)}")
    actions = {h: plan[h]["action"] if isinstance(plan[h], dict) else plan[h] for h in header}
    if set(actions.values()) - {"token", "drop", "shift", "keep"}:
        raise SystemExit(f"unknown action in the plan: {set(actions.values()) - {'token', 'drop', 'shift', 'keep'}}")
    out_dir = Path(out_dir)
    if inside(key_path, out_dir) or inside(out_dir, Path(key_path).parent):
        raise SystemExit("the key must not be inside the output folder, nor the output inside the key folder")
    key, days = load_or_create_key(key_path)
    raws, changed = set(), {h: 0 for h in header}
    kept = [j for j, h in enumerate(header) if actions[h] != "drop"]
    rows_out = []
    for r in body:
        row = []
        for j in kept:
            h, c = header[j], r[j]
            v = tokenize_cell(key, c, raws) if actions[h] == "token" else shift_cell(c, days) if actions[h] == "shift" else c
            changed[h] += v != c
            row.append(v)
        rows_out.append(row)
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow([header[j] for j in kept])
    w.writerows(rows_out)
    text = buf.getvalue()

    raw_in = scan(Path(path).read_bytes().decode("utf-8-sig"), set())
    left = scan(text, raws)
    ok = all(v == 0 for v in left.values())
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(path).stem
    report = {
        "tool": "uc5_pseudonymize", "version": VERSION,
        "tool_sha256_self_reported": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "key_id": key_id(key),
        "input_hmac": hmac.new(key, Path(path).read_bytes(), hashlib.sha256).hexdigest(),
        "rows": len(body),
        "columns": [{"name": h, "action": actions[h], "cells_changed": changed[h]} for h in header],
        "verify": {"addresses_in_input": {k: raw_in[k] for k in PATTERNS}, "left_in_output": left, "passed": ok},
        "note": "Pseudonymized, not anonymized: the output can still be personal data under GDPR.",
    }
    if not ok:
        print(json.dumps(report["verify"], indent=2), file=sys.stderr)
        raise SystemExit("verify FAILED: identifiers are left in the output; nothing was written. "
                         "Change the plan (token or drop the column) and run again.")
    data = text.encode("utf-8")
    report["output_sha256"] = hashlib.sha256(data).hexdigest()
    (out_dir / f"{stem}_pseudonymized.csv").write_bytes(data)
    (out_dir / f"{stem}.report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"uc5_pseudonymize {VERSION}")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p1 = sp.add_parser("propose", help="write a proposed plan for every column")
    p1.add_argument("csv")
    p1.add_argument("--out", required=True)
    p2 = sp.add_parser("apply", help="pseudonymize with a confirmed plan")
    p2.add_argument("csv")
    p2.add_argument("--plan", required=True)
    p2.add_argument("--out", required=True)
    p2.add_argument("--key", default=str(default_key_path()))
    p3 = sp.add_parser("lookup", help="the code of each value in a list (find the device behind a code)")
    p3.add_argument("values", help="a text file, one value per line")
    p3.add_argument("--find", help="show only the value whose code this is")
    p3.add_argument("--key", default=str(default_key_path()))
    a = ap.parse_args(argv)
    if a.cmd == "lookup":
        key, _ = load_key(a.key)
        lines = Path(a.values).read_text(encoding="utf-8-sig").splitlines()
        vals = list(dict.fromkeys(x.strip() for x in lines if x.strip()))
        rows = [r for r in lookup(key, vals) if not a.find or r[1] == a.find.strip()]
        if a.find and not rows:
            raise SystemExit(f"{a.find} is not the code of any value in {a.values} with key {key_id(key)}")
        out = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="", write_through=True)  # Windows: not cp1252
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["value", "code"])
        w.writerows(rows)
        out.detach()
        print("This list links codes to your devices: keep it with your key; never upload it.", file=sys.stderr)
        return
    if a.cmd == "propose":
        header, body = read_csv(a.csv)
        plan = propose(header, body)
        Path(a.out).mkdir(parents=True, exist_ok=True)
        dest = Path(a.out) / f"{Path(a.csv).stem}.plan.json"
        dest.write_text(json.dumps(plan, indent=2) + "\n")
        for h, p in plan.items():
            print(f"{p['action']:6}  {h}  ({p['why']})")
        print(f"\nPlan written: {dest}\nRead it, change any action, then run apply.")
    else:
        rep = apply(a.csv, json.loads(Path(a.plan).read_text()), a.out, a.key)
        v = rep["verify"]
        print(f"Done: {rep['rows']} rows. Key id {rep['key_id']}. Verify passed: "
              f"{sum(v['addresses_in_input'].values())} addresses in the input, 0 left in the output.")


if __name__ == "__main__":
    main()
