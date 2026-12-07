"""Tests of the local pseudonymizer and the checker (python3 -m unittest discover -s tests)."""
import ast
import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import uc5_pseudonymize as P  # noqa: E402

SAMPLE = (
    "device,ip,mac,owner_email,notes,seen,bytes\n"
    "PUMP1,10.10.10.21,AA-BB-CC-00-11-22,Nurse.A@hospital.example,patient room 4 pump checked by the night shift,1793610029.900000,120\n"
    "PUMP2,010.010.010.022,aa:bb:cc:00:11:23,nurse.b@hospital.example,ok,2026-11-30T08:15:00,80\n"
    "MON1,10.10.10.0/24,AA:BB:CC:00:11:22,nurse.a@hospital.example,,2026-11-30,10\n"
)


def run(tmp, plan_edit=None, text=SAMPLE):
    tmp = Path(tmp)
    src = tmp / "in" / "sample.csv"
    src.parent.mkdir()
    src.write_text(text)
    header, body = P.read_csv(src)
    plan = P.propose(header, body)
    if plan_edit:
        plan_edit(plan)
    return src, plan, P.apply(src, plan, tmp / "out", tmp / "key" / "k.uc5key")


class Pseudonymizer(unittest.TestCase):
    def test_imports_are_standard_library_only_and_no_network(self):
        for f in ("uc5_pseudonymize.py", "uc5_check.py"):
            tree = ast.parse((HERE / f).read_text())
            names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
            self.assertLessEqual(names, P.ALLOWED_IMPORTS, f)
            self.assertFalse(names & {"socket", "urllib", "http", "ssl", "ftplib", "smtplib", "requests"}, f)
            self.assertNotIn("__import__", (HERE / f).read_text())

    def test_proposal(self):
        header, body = P.read_csv(_write(SAMPLE))
        plan = {k: v["action"] for k, v in P.propose(header, body).items()}
        self.assertEqual(plan, {"device": "token", "ip": "token", "mac": "token", "owner_email": "token",
                                "notes": "drop", "seen": "shift", "bytes": "keep"})

    def test_apply_tokens_normalize_and_verify(self):
        with tempfile.TemporaryDirectory() as t:
            src, plan, rep = run(t)
            out = (Path(t) / "out" / "sample_pseudonymized.csv").read_text()
            rows = list(csv.DictReader(io.StringIO(out)))
            self.assertTrue(rep["verify"]["passed"])
            self.assertNotIn("notes", rows[0])
            # one device, one token: dash and upper case MAC equal colon and lower case; leading zeros dropped
            self.assertEqual(rows[0]["mac"], rows[2]["mac"])
            self.assertEqual(rows[0]["owner_email"], rows[2]["owner_email"])
            key, days = P.load_or_create_key(Path(t) / "key" / "k.uc5key")
            self.assertEqual(rows[1]["ip"], P.token(key, "ip", "10.10.10.22"))
            self.assertEqual(rows[2]["ip"], P.token(key, "subnet", "10.10.10.0/24"))
            self.assertEqual(rows[0]["device"], P.token(key, "id", "PUMP1"))
            self.assertEqual(rows[0]["bytes"], "120")
            # whole-day shift keeps the format
            self.assertEqual(rows[0]["seen"], f"{1793610029.9 + days * 86400:.6f}")
            self.assertTrue(rows[1]["seen"].endswith("T08:15:00"))
            self.assertRegex(rows[2]["seen"], r"^\d{4}-\d\d-\d\d$")
            self.assertEqual(subprocess.run([sys.executable, HERE / "uc5_check.py", Path(t) / "out" / "sample_pseudonymized.csv"],
                                            capture_output=True).returncode, 0)
            self.assertEqual(rep["key_id"], P.key_id(key))
            self.assertNotIn("PUMP1", json.dumps(rep))

    def test_token_formula_fixed_vector(self):
        # fixed vector, computed with the UC5 server's own token function
        k = bytes(range(32))
        self.assertEqual(P.token(k, "ip", "10.0.0.1"), "ip_5beb538a4bb72b18")
        self.assertEqual(P.key_id(k), "fa0cde5e")

    def test_kept_address_blocks_output(self):
        def keep_ip(plan):
            plan["ip"]["action"] = "keep"
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(SystemExit) as e:
                run(t, keep_ip)
            self.assertIn("verify FAILED", str(e.exception))
            self.assertFalse((Path(t) / "out" / "sample_pseudonymized.csv").exists())

    def test_kept_raw_name_blocks_output(self):
        text = "device,label\nINFUSION7,INFUSION7 alarm\n"

        def keep(plan):
            plan["label"]["action"] = "keep"
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(SystemExit):
                run(t, keep, text)

    def test_key_not_in_output_folder(self):
        with tempfile.TemporaryDirectory() as t:
            src = _write(SAMPLE, Path(t))
            header, body = P.read_csv(src)
            with self.assertRaises(SystemExit):
                P.apply(src, P.propose(header, body), Path(t) / "out", Path(t) / "out" / "k.uc5key")
            self.assertFalse((Path(t) / "out" / "k.uc5key").exists())

    def test_key_file_mode_and_reuse(self):
        with tempfile.TemporaryDirectory() as t:
            kp = Path(t) / "key" / "k.uc5key"
            k1 = P.load_or_create_key(kp)
            if sys.platform != "win32":  # Windows keeps the file private through the user profile's access list
                self.assertEqual(kp.stat().st_mode & 0o077, 0)
            self.assertEqual(P.load_or_create_key(kp), k1)
            self.assertTrue(-3650 <= k1[1] <= -365)

    def test_key_without_hard_links(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as t:
            kp = Path(t) / "key" / "k.uc5key"
            with mock.patch("os.link", side_effect=OSError("no hard links")):
                k1 = P.load_or_create_key(kp)
            self.assertEqual(P.load_or_create_key(kp), k1)
            self.assertEqual(len(list(kp.parent.iterdir())), 1)

    def test_deterministic_with_one_key(self):
        with tempfile.TemporaryDirectory() as t:
            run(t)
            first = (Path(t) / "out" / "sample_pseudonymized.csv").read_bytes()
            src = Path(t) / "in" / "sample.csv"
            header, body = P.read_csv(src)
            P.apply(src, P.propose(header, body), Path(t) / "out2", Path(t) / "key" / "k.uc5key")
            self.assertEqual((Path(t) / "out2" / "sample_pseudonymized.csv").read_bytes(), first)

    def test_checker_finds_dash_mac_and_email(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "x.csv"
            f.write_text("a,b\nAA-BB-CC-00-11-22,x@y.org\n")
            r = subprocess.run([sys.executable, HERE / "uc5_check.py", f], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("2 address(es) found", r.stdout)


class EdgeCases(unittest.TestCase):
    """Cases from the code review of 2026-12-05."""
    K = bytes(range(32))

    def tok(self, cell):
        raws = set()
        return P.tokenize_cell(self.K, cell, raws), raws

    def test_mixed_cell_becomes_one_token(self):
        for cell in ("alice-pc 10.0.0.5", "aabbccddeeff bob@x.com", "aa:bb:cc:dd:ee:ff:00:11 1.2.3.4"):
            out, raws = self.tok(cell)
            self.assertRegex(out, r"^id_[0-9a-f]{16}$", cell)
            self.assertIn(cell, raws)

    def test_list_cell_keeps_structure(self):
        out, _ = self.tok("10.0.0.1, 10.0.0.2")
        self.assertEqual(out, P.token(self.K, "ip", "10.0.0.1") + ", " + P.token(self.K, "ip", "10.0.0.2"))

    def test_address_forms(self):
        self.assertRegex(self.tok("10.0.0.1.443")[0], r"^id_[0-9a-f]{16}$")  # address with a port: one token
        self.assertEqual(self.tok("aabb.ccdd.eeff")[0], P.token(self.K, "mac", "aa:bb:cc:dd:ee:ff"))
        self.assertEqual(self.tok("AABBCCDDEEFF")[0], P.token(self.K, "mac", "aa:bb:cc:dd:ee:ff"))
        self.assertEqual(self.tok("o'brien@x.com")[0], P.token(self.K, "email", "o'brien@x.com"))
        for text in ("from 10.0.0.1.", "10.0.0.1.443 > x", "1.0.0.10.in-addr.arpa", "aabb.ccdd.eeff"):
            self.assertGreater(sum(P.scan(text, set()).values()), 0, text)

    def test_not_addresses(self):
        # a compact date stamp, an OID and a six-part version are not addresses (a five-part dotted number still
        # reads as an address with a port, and a Cisco-style MAC made only of digits is not found)
        for text in ("run_2026.1130.0815", "1.3.6.1.4.1.9", "1.2.3.4.5.6", "v1.2.3", "2026-11-30T08:15:00"):
            self.assertEqual(sum(P.scan(text, set()).values()), 0, text)
        self.assertGreater(sum(P.scan("010.010.010.022", set()).values()), 0)  # zero-padded address

    def test_raw_value_check_any_case_short(self):
        self.assertEqual(P.scan("owner SRV01_backup", {"srv01"})["raw_values_left"], 1)
        self.assertEqual(P.scan("owner bob.", {"bob"})["raw_values_left"], 1)

    def test_shift(self):
        self.assertEqual(P.shift_cell("1700000000000", -10), str(1700000000000 - 10 * 86400000))
        self.assertEqual(P.shift_cell("1793610029.900000", -1), "1793523629.900000")
        self.assertEqual(P.shift_cell("2026-11-30T08:15:00Z", -1), "2026-11-29T08:15:00Z")
        self.assertEqual(P.shift_cell("2026-03-01 10:00", -1), "2026-02-28 10:00")
        for bad in ("20240101", "yesterday", "123"):
            with self.assertRaises(SystemExit):
                P.shift_cell(bad, -1)

    def test_checker_agrees_with_tool(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "x.txt"
            f.write_text("10.0.0.1.443\naabb.ccdd.eeff\nfrom 10.0.0.1.\n")
            r = subprocess.run([sys.executable, HERE / "uc5_check.py", f], capture_output=True, text=True)
            self.assertIn("3 address(es) found", r.stdout)


def _write(text, d=None):
    d = Path(d or tempfile.mkdtemp())
    f = d / "sample.csv"
    f.write_text(text)
    return f


if __name__ == "__main__":
    unittest.main()
