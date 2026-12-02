"""Build and verify a minimal handoff for synthetic workbook discrepancies."""

import argparse
from datetime import date
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys

VERSION = "review-evidence-bundle/v1"
MAX_BYTES = 2_000_000
MAX_ROWS = 1_000_000
MAX_MINOR = 10**12
MAX_FINDINGS = 200
MAX_EVIDENCE = 1000
MAX_PER_FINDING = 2
TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
PIN = re.compile(r"[0-9a-f]{64}")
CURRENCY = re.compile(r"[A-Z]{3}")
FIELDS = {"record-id", "date", "currency", "amount-minor", "grain", "scope"}
REQUESTS = {
    "missing-evidence": "locate-source-or-mark-unavailable",
    "field-conflict": "compare-sources-and-record-basis",
    "duplicate-record": "inspect-row-identity-before-merging",
    "unmatched-record": "locate-corresponding-record-or-explain-gap",
}


def exact(obj, names, where):
    if not isinstance(obj, dict) or set(obj) != set(names):
        raise ValueError(f"{where}: unexpected or missing keys")


def token(value, where, pattern=TOKEN):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{where}: invalid token")
    return value


def choice(value, options, where):
    if not isinstance(value, str) or value not in options:
        raise ValueError(f"{where}: invalid choice")
    return value


def bounded_int(value, lo, hi, where):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"{where}: invalid integer")
    return value


def rows(value, hi, where, minimum=1):
    if not isinstance(value, list) or not minimum <= len(value) <= hi:
        raise ValueError(f"{where}: expected {minimum}..{hi} entries")
    return value


def field_value(field, value, where):
    if field == "amount-minor":
        return bounded_int(value, -MAX_MINOR, MAX_MINOR, where)
    if field == "currency":
        return token(value, where, CURRENCY)
    if field == "date":
        token(value, where, DATE)
        try:
            date.fromisoformat(value)
        except ValueError:
            raise ValueError(f"{where}: invalid calendar date") from None
        return value
    if field == "record-id":
        return token(value, where, re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}"))
    return token(value, where)


def evidence_rows(raw):
    evidence = {}
    positions = set()
    for index, obj in enumerate(rows(raw, MAX_EVIDENCE, "evidence")):
        where = f"evidence[{index}]"
        if not isinstance(obj, dict):
            raise ValueError(f"{where}: expected object")
        state = choice(obj.get("state"), {"present", "missing"}, where + ".state")
        names = ["id", "sheet", "row", "field", "state"]
        exact(obj, names + (["value"] if state == "present" else []), where)
        ref = token(obj["id"], where + ".id")
        sheet = token(obj["sheet"], where + ".sheet")
        row = bounded_int(obj["row"], 1, MAX_ROWS, where + ".row")
        field = choice(obj["field"], FIELDS, where + ".field")
        position = (sheet, row, field)
        if ref in evidence or position in positions:
            raise ValueError(f"{where}: duplicate ID or cell reference")
        positions.add(position)
        evidence[ref] = {name: obj[name] for name in names}
        if state == "present":
            evidence[ref]["value"] = field_value(field, obj["value"], where + ".value")
    return evidence


def check_findings(kind, chosen, where):
    missing = [item for item in chosen if item["state"] == "missing"]
    present = [item for item in chosen if item["state"] == "present"]
    present_fields = {item["field"] for item in present}
    if kind == "missing-evidence" and len(chosen) == 1 and missing:
        return
    if kind == "field-conflict" and len(present_fields) == 1 and len({item["value"] for item in present}) == 2:
        return
    if kind == "duplicate-record" and present_fields == {"record-id"}:
        if (len(present) == 2 and present[0]["sheet"] == present[1]["sheet"]
                and present[0]["row"] != present[1]["row"]
                and present[0]["value"] == present[1]["value"]):
            return
    if kind == "unmatched-record" and len(chosen) == 1 and present_fields == {"record-id"}:
        return
    raise ValueError(f"{where}: evidence does not meet finding requirements")


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def build(obj):
    """Validate an annotated case and return an envelope with referenced excerpts only."""
    exact(obj, {"review_id", "findings", "evidence"}, "input")
    review_id = token(obj["review_id"], "review_id")
    all_evidence = evidence_rows(obj["evidence"])
    findings = {}
    needed = set()
    for index, row in enumerate(rows(obj["findings"], MAX_FINDINGS, "findings")):
        where = f"findings[{index}]"
        exact(row, {"id", "kind", "evidence_ids"}, where)
        fid = token(row["id"], where + ".id")
        kind = choice(row["kind"], REQUESTS, where + ".kind")
        refs = [token(ref, where + ".evidence_ids") for ref in rows(row["evidence_ids"], MAX_PER_FINDING, where + ".evidence_ids")]
        if fid in findings or len(set(refs)) != len(refs):
            raise ValueError(f"{where}: duplicate finding ID or evidence reference")
        if any(ref not in all_evidence for ref in refs):
            raise ValueError(f"{where}: dangling evidence reference")
        check_findings(kind, [all_evidence[ref] for ref in refs], where)
        needed.update(refs)
        findings[fid] = {"id": fid, "kind": kind, "evidence_ids": sorted(refs),
                         "requested_review": REQUESTS[kind], "disposition": "pending-manual-review"}
    evidence = [all_evidence[ref] for ref in sorted(needed)]
    packet = {"version": VERSION, "review_id": review_id, "findings": [findings[fid] for fid in sorted(findings)],
              "evidence": evidence, "manifest": {item["id"]: digest(item) for item in evidence}}
    return {"packet": packet, "sha256": digest(packet)}


def verify(envelope, trusted_pin):
    """Verify strict schema, canonical semantic content and a separately trusted digest."""
    token(trusted_pin, "trusted pin", PIN)
    exact(envelope, {"packet", "sha256"}, "envelope")
    stated = token(envelope["sha256"], "envelope.sha256", PIN)
    packet = envelope["packet"]
    exact(packet, {"version", "review_id", "findings", "evidence", "manifest"}, "packet")
    if packet["version"] != VERSION:
        raise ValueError("packet: unsupported version")
    findings = []
    for index, row in enumerate(rows(packet["findings"], MAX_FINDINGS, "packet.findings")):
        exact(row, {"id", "kind", "evidence_ids", "requested_review", "disposition"}, f"packet.findings[{index}]")
        findings.append({key: row[key] for key in ("id", "kind", "evidence_ids")})
    expected = build({"review_id": packet["review_id"], "findings": findings, "evidence": packet["evidence"]})
    # Compare canonical bytes, not Python structural equality (True == 1).
    if canonical(packet) != canonical(expected["packet"]):
        raise ValueError("packet: noncanonical, malformed, unreferenced or manifest-mismatched evidence")
    if not hmac.compare_digest(stated, expected["sha256"]):
        raise ValueError("packet: stated commitment does not match")
    if not hmac.compare_digest(trusted_pin, expected["sha256"]):
        raise ValueError("packet: trusted commitment does not match")
    return {"verified": True, "sha256": stated, "findings": len(findings),
            "evidence": len(packet["evidence"]), "trust_scope": "integrity-only"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON: duplicate key")
        result[key] = value
    return result


def nonfinite(_value):
    raise ValueError("JSON: invalid constant")


def load(filename):
    if filename == "-":
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
    else:
        with Path(filename).open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("document exceeds byte limit")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)
    except UnicodeDecodeError:
        raise ValueError("document must be UTF-8") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    builder = subs.add_parser("build", help="select evidence and emit a pinned envelope")
    builder.add_argument("input", help="case JSON file or - for stdin")
    verifier = subs.add_parser("verify", help="verify a received envelope using an independent pin")
    verifier.add_argument("input", help="envelope JSON file or - for stdin")
    verifier.add_argument("--pin", required=True, help="independently trusted lowercase SHA-256")
    args = parser.parse_args(argv)
    try:
        payload = load(args.input)
        output = build(payload) if args.command == "build" else verify(payload, args.pin)
        print(json.dumps(output, sort_keys=True, indent=2, allow_nan=False))
    except (ValueError, OSError, RecursionError) as error:
        print(f"review-evidence-bundle: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
