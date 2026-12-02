# Review Evidence Bundle

Pass only the cells needed to review a workbook discrepancy, and verify that the recipient received those same cells. This local tool takes pre-annotated findings, emits a minimal bundle and SHA-256 commitment, and always leaves disposition pending manual review.

面向合成账表的交接底座：只打包复核所需的字段；用独立保存的指纹核对收到的内容。它不决定哪一条记录是真的，不提供金融建议、不做授信、身份识别、审核通过或拒绝。

Python 3.9+; standard library only; no server, model, account, or keys.

## Try the fictional case

```sh
python bundle.py build demo.json > packet.json
python bundle.py verify packet.json --pin e66067bf7375cc03cd84f364c0d3f6136fbdc3e488aa687a613dbba10a351499
python -m unittest -v
```

The two finding types in the example are a CNY/USD discrepancy and a blank date. The input carries four annotated cells; the bundle contains only the three referred to by findings. This property is verified in tests: copying every input cell would include the unrelated fourth cell; an envelope checked only against its own hash could be rewritten and rehashed. The test rejects that rehashed envelope when using the original independent pin. This is a literal baseline on one synthetic case, not a product benchmark.

For a new case, the sender builds once in a trusted environment and preserves the resulting outer `sha256` separately (for example in a review system with controlled writes). The reviewer verifies using the digest from that independent record, **not** the hash that accompanied an untrusted packet. The CLI emits JSON only on success, with exit 0; malformed input or a verification failure exits 2 with no JSON. Both commands accept `-` for stdin.

## Data contract

Input is a bounded UTF-8 JSON object with exactly `review_id`, `findings` and `evidence`. Review, finding, evidence and sheet identifiers are 1–32 ASCII letters/digits/underscores/hyphens, starting with a letter. Generate synthetic opaque tokens; this is a format constraint, not a privacy classifier. Only send records that are safe to disclose. Full texts, formulas, notes, and arbitrary metadata are not accepted.

Each evidence object has exactly `id`, `sheet`, `row`, `field`, `state`, plus `value` only if its state is `present`. A `missing` cell refers to an expected coordinate, not a claimed observed value. Positions are logical normalized workbook cells: `sheet`, one-based positive row (at most 1,000,000), and canonical field. Both evidence IDs and cell positions are unique across the input.

| Field | Typed value |
|---|---|
| `record-id` | Token starting with an ASCII letter or digit. Preserve leading zeros with a JSON string. |
| `date` | Valid ISO calendar date, exactly `YYYY-MM-DD`. |
| `currency` | Three uppercase letters. No code-registry check or conversion. |
| `amount-minor` | Signed integer within ±10^12, never float or Boolean. |
| `grain`, `scope` | Short ASCII tokens with the same grammar as sheet name. |

Each finding has a unique `id`, a `kind`, and `evidence_ids` with distinct references. Provide no extra excerpt for a finding; reuse a cell across findings when needed. Use a separate finding for each pair when more than two cells disagree.

| Kind | Required evidence | Requested manual action |
|---|---|---|
| `missing-evidence` | One explicitly missing expected cell | Locate the source or mark it unavailable |
| `field-conflict` | Two present cells of the same field with unequal values | Compare sources and record what supports the resolution |
| `duplicate-record` | Two present equal record IDs at distinct rows of the same sheet | Inspect row identity before merging |
| `unmatched-record` | One present record ID | Find the counterpart or explain the gap |

Input limits: 2,000,000 bytes, 200 findings, 1,000 supplied evidence cells. Duplicate JSON keys, malformed rows, unexpected keys and dangling references are rejected. Even unused rows must pass format validation. Programmatic calls `build(case)` and `verify(envelope, trusted_pin)` return dictionaries and raise `ValueError` when the schema or commitment is invalid.

## Integrity model

The packet contains version, review ID, normalized findings, referenced evidence, and a manifest keyed by evidence ID. Evidence and findings sort by ID; the references within each finding sort as well. Each evidence digest hashes its canonical JSON. The outer SHA-256 hashes the canonical packet (excluding the outer hash). Canonical JSON uses ASCII escaping, recursively sorted object keys, separators `(",", ":")`, and no final newline in the hashed content. The verifier checks the strict normalized structure, manifest and expected commitment. Wire JSON whitespace and object-key order do not affect the digest; reordering envelope arrays from their required canonical order is rejected.

A matching trusted digest proves integrity of the exact packet under this contract. It says nothing about who wrote it, workbook version authenticity, whether two positions are truly comparable, or whether omitted evidence should have been cited. The tool preserves only the selected annotation, not source worksheets. Treat the packet as plain readable text. A hash is not encryption or a signature and should not be relied on to hide low-entropy cell values.

MIT · walker512
