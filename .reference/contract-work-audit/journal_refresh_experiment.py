"""Compare eager certificate prerequisite work on the maintained reference path.

Not a production timing benchmark. Counters include real record transport,
signature, disk append and synchronization in the existing WorkflowRun fixture;
native authority and independent checkpoints are synthetic fixture context.

Source selection: run from the selected checkout with its editable packages
active and PYTHONPATH=.; the positional argument labels that source, it does not
switch it. The baseline run was made from fishhat at clean commit
84f633f7d79f49ad109a5a79015ecbe161392a47 before editing the reducer. The proposed
run used the same checkout and environment after removing the eager certificate
guard and its now-unused current-round certificate alias. No wall-clock timings
or production/native qualification are claimed. For a repeat comparison, use
separate checkouts/environments at that baseline and at the proposed PR revision.
"""

import json
import sys
import tempfile
from pathlib import Path

from fishhat_contracts.validation import ContractError
from tests.workflow_journal_support import LogicalWorkload, WorkflowRun, WorkMeter


def exercise(owners):
    meter = WorkMeter()
    workload = LogicalWorkload(owners=owners, children=1, evidence_bytes=256)
    with tempfile.TemporaryDirectory(prefix="fishhat-refresh-") as directory:
        run = WorkflowRun(Path(directory), workload, meter)
        try:
            run.prepare()
            original = run.gate.call("round", {"to_phase": "draining"}, fresh=True)
            for member in run.members:
                vote = member.call("vote", {"round": original}, fresh=True)
                run.gate.call("vote", {"vote": vote})
            decision = run.gate.call("decision")
            before = dict(meter.values)
            blocked = None
            with meter.account():
                try:
                    # The intended path needs the refreshed barrier, and has not
                    # requested any old certificate. Baseline refuses it.
                    refreshed = run.gate.call("round", {"to_phase": "draining"}, fresh=True)
                except ContractError as exc:
                    blocked = str(exc)
                    # Exclude the diagnostic rejection from equivalent-work
                    # counters; retain its separately recorded observation.
                    before = dict(meter.values)
                    for member in run.members:
                        run.gate.call(
                            "certificate",
                            {"owner": member.target.owner, "round_id": original["id"]},
                        )
                    refreshed = run.gate.call("round", {"to_phase": "draining"}, fresh=True)
            delta = {key: value - before.get(key, 0) for key, value in meter.values.items()}
            source = run.gate.target._round_sources[original["id"]]
            assert source["decision"] == decision
            assert len(source["votes"]) == owners
            assert refreshed["body"]["to_phase"] == "draining"
            assert len(run.gate.target._round_sources) == 2
            for member in run.members:
                vote = member.call("vote", {"round": refreshed}, fresh=True)
                run.gate.call("vote", {"vote": vote})
            new_decision = run.gate.call("decision")
            for member in run.members:
                certificate = run.gate.call(
                    "certificate",
                    {"owner": member.target.owner, "round_id": refreshed["id"]},
                )
                assert certificate["body"]["decision"] == new_decision
                member.call("apply", {"certificate": certificate}, fresh=True)
                assert member.target.phase == "draining"
            return {
                "owners": owners,
                "baseline_prerequisite_refusal": blocked,
                "measured_boundary": "committed old decision to refreshed round publication",
                "equivalent_result": "refreshed draining barrier subsequently committed and applied by every owner",
                "old_complete_decision_retained": True,
                "old_certificates_materialized": len(source["certificates"]),
                "measured_work": delta,
            }
        finally:
            run.close()


results = {"source": sys.argv[1], "scope": __doc__, "cases": [exercise(n) for n in (2, 4)]}
print(json.dumps(results, indent=2, sort_keys=True))
