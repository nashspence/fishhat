# Contract work audit evidence

Two bounded experiments support removing an unused-certificate prerequisite and permitting reuse of artifact byte verification under continuously maintained immutable custody. This reference branch holds the research scripts, observations and local validation receipt. It is separate from the proposed product changes.

## Revisions and provenance

| Role | Git identity |
| --- | --- |
| Baseline | `84f633f7d79f49ad109a5a79015ecbe161392a47` |
| Locally tested candidate commit | `320e31af3b6cb96a8b74936d170b4e742e495aa5` |
| Published candidate commit | `be8e2c0f5669163d18f017b2b00f2330627eb6fe` |
| Exact candidate Git tree | `bbd61e9563cfd1527d275bc9b62b31471122edfd` |

The GitHub publication API created a commit with different commit metadata from the local commit. Its Git tree was compared with the locally tested tree and is identical. The original receipts and observations retain the actual local commit identity; use the published candidate for reproduction. The baseline and candidate contain the same pinned Python 3.12.3 and locked dependencies.

The local measurements use the maintained reference implementation and synthetic owner authority/checkpoint context. The adapter witness additionally exercises real Linux memfd seals. None of this qualifies native deployment, persistent custody, crash recovery, rolling upgrades or product latency. No new performance threshold, runtime accounting system or validation gate is proposed.

## 1. Materialize certificates when requested

### Owning requirement and change

`workflow-journal.schema.json` owns the rule at `$defs.ProtocolRules.const.rounds`. The baseline requires every member certificate to be durably minted before an ordinary next or refresh round. `WorkflowGate._accept` enforces that prerequisite even when the preceding decision will never be applied and its certificates will never be requested.

The candidate removes that prerequisite and the redundant current-round certificate alias. The existing per-round index retains each original round, votes, decision and any materialized certificates. A requested certificate still selects an exact owner and `round_id`, is signed and durably retained before acknowledgment, and cannot be replaced by a different request identity. The convenience `WorkflowGate.certificate()` method selects the current round; historical requests use the explicit certificate command.

This changes when a derived certificate must exist. Complete member voting, the committed shared decision, local reservations, current permission, phase adjacency, expiry, native protection, replay identity, checkpoint continuity and exclusive writer authority remain required. A certificate for a round without a complete committed decision remains invalid. Late certificate creation preserves the original decision and grants no renewed authority.

### Experiment and results

`journal_refresh_experiment.py` uses the existing `WorkflowRun`, real signed transport and journal store, and `WorkMeter`. It prepares a workflow, commits a draining decision without requesting its member certificates, then attempts to publish a refreshed draining round. Baseline refresh is refused until all old certificates are minted. The candidate directly publishes the refresh. After the measured interval, both variants commit the refreshed barrier and apply it at every owner.

The measured interval is **the already committed old decision through publication of the refreshed round**. The refused baseline probe is recorded separately and excluded from the equivalent-work counters. Children per owner and evidence payload are held at 1 and 256 bytes; owner counts are 2 and 4.

| Owners | Work within measured interval | Baseline | Candidate |
| ---: | --- | ---: | ---: |
| 2 | Old certificates materialized | 2 | 0 |
| 2 | Journal frames and signatures, each | 3 | 1 |
| 2 | Journal fsync calls | 9 | 3 |
| 2 | Fixture staging fsync calls | 3 | 1 |
| 2 | Journal bytes written | 6,817 | 1,407 |
| 2 | Wire bytes | 24,679 | 7,069 |
| 4 | Old certificates materialized | 4 | 0 |
| 4 | Journal frames and signatures, each | 5 | 1 |
| 4 | Journal fsync calls | 15 | 3 |
| 4 | Fixture staging fsync calls | 5 | 1 |
| 4 | Journal bytes written | 12,228 | 1,408 |
| 4 | Wire bytes | 42,293 | 7,073 |

The original complete decision and votes remain retained. These results show removal of the N-certificate prerequisite for this refresh path. They do not remove the complete owner vote barrier or show that an entire workflow is constant cost. A certificate requested later still incurs its materialization cost; the permanent saving applies to certificates that are never requested. The test fixture does not measure a production independent checkpoint service.

`journal_refresh_baseline.json` records the clean baseline run before the reducer edit. `journal_refresh_candidate.json` records the final locally committed candidate. `candidate_experiment_runs.json` records the candidate invocation and its elapsed time: approximately 7.78 seconds for the complete two-case experiment, including setup and completion outside the counted interval. This is not a product latency comparison.

### Relevant regression evidence

The updated barrier test still rejects incomplete and duplicate preparation/votes. It now shows that opening the next gate round without old certificates does not let an unapplied member skip its local phase. The new regression checks cold restoration, historical materialization, unchanged original decision, lost replies and exact replay, expiry, newer local reservation/generation, immutable certificate identity and absence of native admissions. Existing selected tests cover lost native fences, current read permission, native acceptance deadline/control checks and admission renewal without reexecuting accepted work.

## 2. Reuse byte verification only under continuous immutable custody

### Owning requirement and change

The root description of `adapter-process.schema.json` previously required full artifact byte verification on every launch and repeated receiving-material gate. Both raw-stream helpers perform that work even if the same owner already retains the exact bytes.

The candidate permits the same owner to reuse a complete verification of a content-addressed Artifact only while it continuously holds the same immutable byte object, retains the original digest and size, and independently maintains confinement and native lifetime through every use. Object replacement, restart or uncertain custody requires full verification again. New transfers and private value handoffs remain outside this permission.

Every launch still verifies request/configuration/manifest bytes and current authority, complete input membership, exact invocation/executor bindings, applicable schema/role validation and resource admission. Current receiving authority, complete selected output closure and committed custody still govern materialization and success. A matching path, digest label, read-only mode or historical verification assertion does not prove that lifetime.

The production helper implementations do not change. Their docstrings clarify that raw streams supply no continuous native lifetime proof, so both helpers continue verifying all bytes on each call. This is permission for a separately qualified owner optimization, not an implemented cache or a helper bypass.

### Actual helper work

`adapter_custody_probe.py` calls `verify_process_inputs` and `verify_process_outputs` independently with a 1,048,576-byte Artifact. The manifest is 240 bytes. The following are artifact bytes and read calls, excluding separate manifest work:

| Uses | Input helper bytes | Retained-output helper bytes | Read calls per helper |
| ---: | ---: | ---: | ---: |
| 1 | 1,048,576 | 1,048,576 | 17 |
| 2 | 2,097,152 | 2,097,152 | 34 |
| 16 | 16,777,216 | 16,777,216 | 272 |

These are separate measurements; they do not assert that every real invocation necessarily executes both gates. Within one call, repeated contextual identities already share one physical digest file. The avoidable additional work is the repeated complete byte pass across uses when actual custody continuity can be proved.

### Native lifetime witness and negative controls

The second arm populates a Linux memfd with 1 MiB, applies write/grow/shrink/seal seals, retains the original descriptor continuously, and runs the actual `verify_artifact_stream` helper over the complete object once. Each later use checks a synthetic current authorization decision, object identity/size and seals, then reads a 64-byte header.

At 16 uses, this performs one 1 MiB population and one 1 MiB full verification, zero recurring content-rehash bytes, 16 authorization checks, 16 `fstat` checks, 16 seal checks, and 1,024 useful header bytes. The kernel rejects in-place mutation. The witness rejects an equal-size replacement object, absent seals and revoked synthetic authorization. The unchanged raw-stream helper separately rejects equal-size substituted bytes, truncation and trailing bytes.

`adapter_custody_candidate.json` contains the results. Its `baseline` array names the unchanged raw-helper arm, and its `baseline_commit` field records the actual candidate checkout used for that arm; it does not refer to the repository baseline revision. The approximately 0.23-second candidate elapsed observation covers the whole finite script, not a product comparison. The object is volatile, authorization is synthetic, and the experiment launches no adapter. It does not implement or count as avoided the complete per-launch manifest, scope, schema, closure, admission or custody-commit work. Persistent custody and native isolation remain independently required.

## Contract identity and retained-state implications

`compare_contract_identities.py` compares the exact two edited documents from baseline and candidate while retaining the candidate's other schemas and identity algorithm. `contract_identity_comparison.json` records the observed identities. Normative descriptions participate in closure hashing, although these edits change no command/record fields, disk framing or SQL schema.

The workflow edit changes journal root, command and record identities; owner request, response and CLI discovery identities; and the aggregate fresh-admission pin. Owner source identity stays unchanged. The adapter edit changes the process identity but none of the four owner discovery boundaries. The frozen v1 decision reader guard still passes. All 37 supplied adapter process pins and the existing interface/engineering/operation/check projections are refreshed in the candidate.

Current caller and owner policies must approve the coordinated pins. Exact accepted replay still checks current read permission and resolves retained input before fresh-admission revision checks, preserving original bytes and attribution. Opening older journal custody against a new expected schema requires an independently installed reader keyed to the original URI and digest. Historical recovery also requires qualified recovery readers and the original semantic reducer/header. The candidate installs no upgrade reader, rewrites no accepted records and does not qualify an actual cross-revision deployed upgrade. Missing approved readers would block adoption of older custody.

## Local confidence checks

`local-confidence-receipt.json` is the original clean-source focused receipt. `local-confidence-tests.txt` is the command output. **191 tests passed in 209.22 seconds**; the validation wrapper recorded 211.10 seconds. The receipt deliberately reports `full_check_passed: false` and `production_qualified: false`. It contains the exact test selection, phases, fixture measurements, scope and outcome data.

The selection covers the adapter process and descriptor suites, component/protected-state policy, workflow recovery compatibility, a complete workflow through disk restart/lost replies, the changed/new certificate tests, vote replay, native fences, current permission, acceptance deadline/control checks, historical gate readers/reducer, and refresh/transfer admission renewal. Existing adapter growth checks ran as part of the selected process suite; no new growth requirement is introduced.

`static-checks.json` summarizes observed passing schema/fixture consistency, protected-state history policy, current generated projections, Ruff lint/format, focused mypy and whitespace checks. Full repository check-in gates, distribution smoke, exhaustive growth matrices, native qualification and CI watching were not run, as authorized for this proposed contract review. There is no claim of complete integration acceptance.

## Reproduction

Use separate baseline and candidate checkouts with the repository-pinned environment installed in each. The journal script imports the selected checkout's editable packages; its positional argument is a provenance label and does not switch source. Save this reference directory outside either measured checkout.

From each selected checkout, with `audit_reference` set to the absolute path of this directory:

```sh
PYTHONPATH=. .venv/bin/python "$audit_reference/journal_refresh_experiment.py" "$(git rev-parse HEAD)"
.venv/bin/python "$audit_reference/adapter_custody_probe.py"
```

For identity comparison, run from the candidate checkout with both revisions available:

```sh
.venv/bin/python "$audit_reference/compare_contract_identities.py" --repo . \
  --baseline 84f633f7d79f49ad109a5a79015ecbe161392a47 \
  --candidate be8e2c0f5669163d18f017b2b00f2330627eb6fe
```

The exact focused test selection is in the receipt's `selection.tests`. The scripts are finite research witnesses, not new maintained benchmark entrypoints.

## Other reviewed costs

No wider relaxation is supported by this evidence. Independent checkpoint continuity, positive writer exclusion, current per-request authentication, native acceptance ordering, private-value comparison and actual effect/hold custody protect distinct failure obligations. Safe group commit is already permitted by the owning journal contract. Cleanup planning already permits complete graph capture once with current protected checks under actual exclusion, so possible rescanning needs implementation evidence before another contract amendment. Removing certificates entirely or weakening fresh process isolation would expand the change beyond the demonstrated unnecessary work.
