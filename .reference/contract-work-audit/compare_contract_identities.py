"""Compare the proposed normative contract edits without changing repository files.

Run with the candidate checkout's installed environment, for example:
  .venv/bin/python ../audit-evidence/compare_contract_identities.py --repo .

Only the two edited schema documents are swapped in this isolated Python process.
Other installed schemas and the identity algorithm must match the candidate.
This measures identity changes, not native migration or custody qualification.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from fishhat_contracts.discovery import (
    admission_contract,
    owner_contract_schemas,
    require_v1_decision_reader,
)
from fishhat_contracts.handoffs import schema_identity
from fishhat_contracts.validation import SCHEMAS

BASELINE = "84f633f7d79f49ad109a5a79015ecbe161392a47"
CANDIDATE = "be8e2c0f5669163d18f017b2b00f2330627eb6fe"
DOCUMENTS = ("workflow-journal.schema.json", "adapter-process.schema.json")
SCHEMA_ROOT = "packages/fishhat-contracts/src/fishhat_contracts/contracts/"
URI_ROOT = "https://fishhat.invalid/contracts/"
URIS = (
    URI_ROOT + "workflow-journal.schema.json",
    URI_ROOT + "workflow-journal.schema.json#/$defs/Command",
    URI_ROOT + "workflow-journal.schema.json#/$defs/JournalRecord",
    URI_ROOT + "adapter-process.schema.json",
)


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True)


def snapshot() -> dict:
    boundaries = owner_contract_schemas()
    require_v1_decision_reader()
    return {
        "selected": {uri: schema_identity(uri) for uri in URIS},
        "owner_contract_schemas": boundaries,
        "admission_contract": admission_contract(boundaries),
        "protected_v1_decision_reader": "unchanged-compatible",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--baseline", default=BASELINE)
    parser.add_argument("--candidate", default=CANDIDATE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    refs = {
        "baseline": git(args.repo, "rev-parse", args.baseline).strip(),
        "candidate": git(args.repo, "rev-parse", args.candidate).strip(),
    }
    documents = {
        label: {
            name: json.loads(git(args.repo, "show", ref + ":" + SCHEMA_ROOT + name))
            for name in DOCUMENTS
        }
        for label, ref in refs.items()
    }
    SCHEMAS.update(documents["baseline"])
    baseline = snapshot()
    SCHEMAS.update(documents["candidate"])
    candidate = snapshot()
    isolated = {}
    for name in DOCUMENTS:
        SCHEMAS.update(documents["baseline"])
        SCHEMAS[name] = documents["candidate"][name]
        partial = snapshot()
        isolated[name] = [
            key
            for key, identity in baseline["owner_contract_schemas"].items()
            if identity != partial["owner_contract_schemas"][key]
        ]
    result = {
        "method": "Candidate environment and schema set; substitute only the two edited documents from exact git revisions in process memory.",
        "scope": "Reference schema identities only; no journal mutation, deployment migration or native qualification.",
        "revisions": refs,
        "edited_documents": list(DOCUMENTS),
        "baseline": baseline,
        "candidate": candidate,
        "owner_boundaries_changed_by_each_document": isolated,
    }
    data = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(data)
    print(data, end="")


if __name__ == "__main__":
    main()
