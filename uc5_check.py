#!/usr/bin/env python3
"""Independent checker: lists every IPv4 address, MAC address (":" or "-") and e-mail address in the given files.

It does not use the pseudonymizer; it is short so it can be read in a minute. Exit code 0 means none was found,
1 means at least one was found. The patterns are the UC5 server's upload-check patterns, widened: IPv4 also
with zero-padded octets (010.010.010.022), with a port as a fifth dotted part (10.0.0.1.443) and at the end of a
sentence; MAC also in Cisco form (aabb.ccdd.eeff). Not found: MACs with no separator, IPv6, user@localhost.

    python3 uc5_check.py data_pseudonymized.csv

The same check with grep only:
    grep -nE '([0-9]{1,3}\\.){3}[0-9]{1,3}|([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|([0-9A-Fa-f]{4}\\.){2}[0-9A-Fa-f]{4}|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.[A-Za-z0-9.-]+' FILE
(no output means none was found).
"""
import re
import sys

PATTERNS = {
    "ipv4": re.compile(r"(?<!\d)(?<!\d\.)(?:0{0,2}(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}0{0,2}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d+\.\d)"),
    "mac": re.compile(r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
                      r"|(?<![0-9A-Fa-f.])(?=[0-9.]*[A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])"),
    "email": re.compile(r"[\w.+'-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"),
}

total = 0
for name in sys.argv[1:]:
    with open(name, encoding="utf-8-sig", errors="replace") as f:
        for n, line in enumerate(f, 1):
            for kind, p in PATTERNS.items():
                for m in p.finditer(line):
                    total += 1
                    if total <= 20:
                        print(f"{name}:{n}: {kind} {m.group(0)}")
print(f"{total} address(es) found" if total else "No IPv4, MAC or e-mail address found.")
sys.exit(1 if total else 0)
