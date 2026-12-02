from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from bundle import MAX_MINOR, build, digest, verify

HERE = Path(__file__).resolve().parent
DEMO = json.loads((HERE / "demo.json").read_bytes())


class BundleTest(unittest.TestCase):
    def test_demo_excludes_unreferenced_evidence(self):
        obj = build(DEMO)
        packet = obj["packet"]
        self.assertEqual([row["id"] for row in packet["evidence"]], ["E-01", "E-02", "E-03"])
        self.assertEqual(packet["manifest"], {row["id"]: digest(row) for row in packet["evidence"]})
        self.assertNotIn("21000", json.dumps(obj))
        self.assertEqual(verify(obj, obj["sha256"])["trust_scope"], "integrity-only")

    def test_canonical_digest_stable_under_source_reordering(self):
        case = deepcopy(DEMO)
        case["evidence"].reverse()
        case["findings"].reverse()
        case["findings"][1]["evidence_ids"].reverse()
        self.assertEqual(build(case), build(DEMO))

    def test_missing_requires_missing_and_value_is_forbidden(self):
        for state_update in [{"value": "2026-12-02"}, {"state":"present","value":"2026-12-02"}]:
            case = deepcopy(DEMO)
            case["evidence"][2].update(state_update)
            with self.assertRaises(ValueError):
                build(case)

    def test_conflict_requires_two_distinct_same_field_values(self):
        for replacement in [{"value":"CNY"}, {"field":"grain","value":"USD"}, {"state":"missing"}]:
            case = deepcopy(DEMO)
            cell = case["evidence"][1]
            if replacement == {"state":"missing"}:
                del cell["value"]
            cell.update(replacement)
            with self.assertRaises(ValueError):
                build(case)

    def test_duplicate_records_stay_separate_and_preserve_leading_zeros(self):
        def cell(ref, sheet, row):
            return {"id":ref,"sheet":sheet,"row":row,"field":"record-id","state":"present","value":"0007"}
        case = {"review_id":"SYN-X","findings":[{"id":"F","kind":"duplicate-record","evidence_ids":["A","B"]}],
                "evidence":[cell("A","SheetX",2),cell("B","SheetX",3)]}
        packet = build(case)["packet"]
        self.assertEqual([row["value"] for row in packet["evidence"]], ["0007","0007"])
        self.assertEqual(packet["findings"][0]["disposition"], "pending-manual-review")
        case["evidence"][1]["sheet"] = "SheetY"
        with self.assertRaises(ValueError):
            build(case)

    def test_unmatched_asks_for_human_confirmation(self):
        case = {"review_id":"SYN-X","findings":[{"id":"F","kind":"unmatched-record","evidence_ids":["A"]}],
                "evidence":[{"id":"A","sheet":"SheetX","row":2,"field":"record-id","state":"present","value":"007"}]}
        row = build(case)["packet"]["findings"][0]
        self.assertEqual(row["requested_review"], "locate-corresponding-record-or-explain-gap")

    def test_duplicate_or_dangling_references(self):
        for edit in ("id", "position", "findings", "refs", "dangling"):
            with self.subTest(edit=edit):
                case = deepcopy(DEMO)
                if edit == "id":
                    case["evidence"][1]["id"] = "E-01"
                if edit == "position":
                    case["evidence"][1].update(sheet="LedgerA", row=2)
                if edit == "findings":
                    case["findings"][1]["id"] = "F-01"
                if edit == "refs":
                    case["findings"][0]["evidence_ids"] = ["E-01","E-01"]
                if edit == "dangling":
                    case["findings"][0]["evidence_ids"] = ["E-01","E-05"]
                with self.assertRaises(ValueError):
                    build(case)

    def test_value_types_scopes_and_numeric_boundaries(self):
        for field, value, valid in [("amount-minor",MAX_MINOR,True),("amount-minor",-MAX_MINOR,True),
                ("amount-minor",MAX_MINOR+1,False),("amount-minor",True,False),
                ("amount-minor",1.0,False),("amount-minor","100",False),
                ("date","2024-02-29",True),("date","2025-02-29",False),("date","24/02/29",False),
                ("currency","usd",False),("grain","line/item",False),("scope","note with spaces",False)]:
            with self.subTest(field=field,value=value):
                case = deepcopy(DEMO)
                case["evidence"][-1].update(field=field,value=value)
                if valid:
                    build(case)
                else:
                    with self.assertRaises(ValueError):
                        build(case)

    def test_forged_digest_rejected_unless_independent_pin_replaced(self):
        original = build(DEMO)
        case = deepcopy(DEMO)
        case["evidence"][1]["value"] = "EUR"
        forged = build(case)
        with self.assertRaisesRegex(ValueError, "trusted commitment"):
            verify(forged, original["sha256"])

    def test_tampering_payload_summary_and_digest(self):
        original = build(DEMO)
        for variant in ("cell", "disposition", "manifest", "digest", "order", "missing", "extra"):
            with self.subTest(variant=variant):
                changed = deepcopy(original)
                packet = changed["packet"]
                if variant == "cell":
                    packet["evidence"][0]["value"] = "EUR"
                elif variant == "disposition":
                    packet["findings"][0]["disposition"] = "approved"
                elif variant == "manifest":
                    del packet["manifest"]["E-01"]
                elif variant == "digest":
                    changed["sha256"] = "0"*64
                elif variant == "order":
                    packet["evidence"].reverse()
                elif variant == "missing":
                    packet["evidence"].pop()
                elif variant == "extra":
                    packet["evidence"].append(deepcopy(DEMO["evidence"][-1]))
                with self.assertRaises(ValueError):
                    verify(changed, original["sha256"])

    def test_unexpected_keys_or_free_text_are_rejected_without_echoing_values(self):
        args = [sys.executable, str(HERE / "bundle.py"), "build", "-"]
        for raw in (b'{"review_id":"a","review_id":"b"}', b'{"findings":NaN}', b"\xff", b"["*20000, b" "*2_000_001):
            result = subprocess.run(args, input=raw, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
        case = deepcopy(DEMO)
        case["evidence"][0]["sheet"] = "not a safe token"
        result = subprocess.run(args, input=json.dumps(case).encode(), capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"not a safe token", result.stderr)

    def test_build_verify_cli_known_fixture_and_whitespace(self):
        args = [sys.executable, str(HERE / "bundle.py")]
        first = subprocess.run(args+["build",str(HERE/"demo.json")], capture_output=True, check=True)
        result = json.loads(first.stdout)
        known = "e66067bf7375cc03cd84f364c0d3f6136fbdc3e488aa687a613dbba10a351499"
        self.assertEqual(result["sha256"], known)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"packet.json"
            path.write_text(json.dumps(result,indent=4))
            ok = subprocess.run(args+["verify",str(path),"--pin",known],capture_output=True,check=True)
            self.assertTrue(json.loads(ok.stdout)["verified"])
            fail = subprocess.run(args+["verify",str(path),"--pin","0"*64],capture_output=True)
            self.assertEqual(fail.returncode,2)
            self.assertEqual(fail.stdout,b"")


if __name__ == "__main__":
    unittest.main()
