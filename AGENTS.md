# Developer guide

Read [README.md](README.md) for an introduction to fishhat.

The README explains fishhat’ intended system boundaries. This guide explains how to work inside them, for human contributors and automated agents alike. It states repository-wide work rules and points to the sources that own detailed behavior.

The current implementation is a reference scaffold. Declared operations, reference models, and installed-package checks do not qualify native deployment or recovery. [Release policy](release.toml) owns that boundary.

## Start from the source that owns the answer

Before editing, read the relevant implementation, public contracts, and scoped policy tests. Enforceable repository policy belongs in clearly named tests.

Keep hand-maintained documentation focused on context that cannot be recovered easily from executable sources. Release reference belongs with the release it describes, not as a separate reference manual on `main`. [Licensing](LICENSE) keeps its own role.

Generated reports and audit findings describe declared contracts; they do not create new public promises. Do not introduce a separate registry to repeat rules already owned by contracts or tests.

Change `README.md` or `AGENTS.md` only to correct material drift or when the maintainer explicitly directs broader work.

## Keep work tracking outside the repository

Repository files describe the current system, not the work queue or the history of retired designs.

Do not store work-tracking information in source, tests, fixtures, configuration, or documentation. That includes TODO or FIXME reminders, progress checklists, future-work plans, issue or pull-request references, and descriptions of obsolete architecture. Explain current design reasons where useful, not the history of getting there.

GitHub issue bodies own scope, decisions, and acceptance. Preserve existing bodies; record later decisions in comments. Use native sub-issues, dependencies, and milestones rather than copying their state into parent checklists or title prefixes. Checklists cover only acceptance steps owned by that issue.

Additional work after completion belongs in a linked follow-up issue, not a reopened or rewritten completed issue.

## Put each change with its owner

Products, applications, and components integrate through public contracts, not imports of one another’s implementation code. Reusable packages must not import those implementations. Put shared behavior in a focused package.

Keep core behavior separate from how requests arrive, results are presented, and outside systems are called. Applications own their workflows and state. Components selected independently retain separate identities and authority even when they share packaging.

Keep interpretation with its owner, too. Generic code should not acquire file-format or provider-specific rules that belong to a component. Public code stays generic; provider selection, private deployment identity, and deployment layout belong with their owners.

The [component policy tests](tests/test_component_policy.py) and [component inventory](policy/components.toml) define the precise ownership and dependency rules.

Product-owned implementations live under `fishhat/`, reusable packages under `packages/`, and supplied independent implementations under `some-implementations/fishhat/`. The receiving owner explicitly approves installation, instance configuration, and scoped binding; application source cannot enroll an adapter or replace its instance configuration.

## Preserve custody and independent recovery

Act only on the exact inputs and within the current permissions granted to the operation. A known identity or an earlier authorization does not replace the checks required by its contract.

Preserve confirmed outcomes across retries. A timeout does not prove that work failed, and a cancellation request does not prove execution has stopped. Release data or execution resources only when the owning contract says it is safe.

Local owners retain authority over their accepted work. Optional reporting, discovery, and client state must not become authorization or recovery prerequisites. The [contracts](packages/fishhat-contracts/) and [owner-state tests](tests/test_engineering.py) define the maintained reference behavior.

Never expose secrets or private deployment identity in public code, fixtures, logs, examples, or generated contracts.

## Bound the work, not the collection

Large collections should not require processing everything at once. *Bounded work* handles a limited portion at a time; a page of results does not limit the total number of results. Long operations make complete progress through bounded execution quanta. Recovery reconstructs accepted work from authoritative custody; a yield or internal phase does not automatically require a durable cursor or a separately resumable transaction.

List bounds may limit a chunk or page only while preserving the complete collection. Any other list bound requires explicit maintainer approval before acceptance or merge, including a total-count cap or a cap enforced through explicit rejection. An operation-owned declaration or operator configuration does not supply that approval. Record the exact proposed bound and its effect on extent in the pull request. Resource limits must not silently omit data; deployment-specific limits that affect accepted work belong in operator configuration.

The operation-owned declarations, [engineering projection](scripts/engineering.py), and [engineering tests](tests/test_engineering.py) identify the maintained bounds and extent proofs.

## Avoid unnecessary work

Prefer straightforward, maintainable implementations that avoid unnecessary total work while satisfying the operation's required outcomes and failure guarantees. Consider preparation, execution, persistence, verification and cleanup across the complete operation, including relevant retries and descendants. Bounded steps and acceptable growth alone do not establish reasonable practical cost.

Investigate material duplication or amplification identified by review or evidence. Consider removing work, safe reuse, grouping, batching or recomputation when they reduce cost while preserving required ordering, identity, current authority, custody, resource bounds, complete extent and independent verification. Reuse must remain valid throughout its actual lifetime and invalidation boundary; an unchanged digest or earlier authorization alone does not establish that.

Use judgment proportionate to the decision. Simplicity, maintainability, isolation, responsiveness and independent evidence can justify additional work. This principle does not require proving global minimality or adding runtime accounting, a registry, recurring benchmarks or an approval gate. Use available evidence and targeted measurements to resolve concrete uncertainties. Apply the same discipline to validation machinery while preserving required proofs; changes to product promises require explicit review.

## Separate execution, authority and optional recovery

Persistence and recovery design belong to the operation that owns the required result and failure guarantees. Keep bounded execution, authoritative commitments and optional saves distinct. A yield or internal phase does not automatically require a durable cursor, signed event or separately resumable transaction.

Choose persistence boundaries for the obligations they protect, considering safe grouping and reuse of existing commitments. Preserve required acknowledgement and effect ordering, exact accepted data and identities, current permission, positive writer exclusion, uncertain effects and held resources. Optional recovery saves may retain independently reconstructible derived state to avoid safe recomputation; they must not become sole custody of authoritative facts or confer current authority.

Internal phases may be fused and safe work batched or recomputed when the owning contracts remain satisfied. Preserve bounded resource use, cancellation responsiveness and necessary renewal or fencing. Required checkpoints and backups remain governed by their owning promises.

Keep optional progress reporting, recovery acceleration, and logging independently disableable throughout the owned execution scope. Suppress disabled work before preparation, not merely at output. Determine optionality from the required outcomes and failure guarantees; do not duplicate required work or introduce absent features to provide an off mode.

## Preserve declared growth bounds

Limiting the size of each step does not guarantee that the total work stays manageable.

A *growth bound* describes how an operation’s work increases as its input grows. All implementations must meet the growth requirements in [release policy](release.toml). Costs must be declared and justified by the operation’s owner with measured work at increasing input extents, including complete runs across pages and retries. Extent checks alone are not growth evidence. Reference models have no exemption; missing or failing growth proofs block an implementation. Keep their scan costs explicit; do not present them as bounded native implementations.

Reason about these bounds and test them with the maintained implementation. Include difficult inputs, resource limits being reached, interruptions, and retries. Do not hide repeated whole-resource work behind batching, concurrency, or caches.

If linear growth cannot be achieved, stop and obtain explicit maintainer approval before accepting a different bound or merging the implementation. Record the measured gap and proposed exception in the pull request; do not infer approval from passing correctness tests, timing observations, or a request to integrate.

Violating a declared growth bound is a validation failure. Approved production performance contracts are separate from growth bounds and advisory timing observations. Neither contract permits incomplete results, weaker custody or authorization, or hidden total-size limits.

## Make clean pre-v1 changes

Before the first v1 release, make *hard cuts*: replace the previous model completely rather than supporting old and new forms together. For example, a renamed field should not leave its old spelling accepted.

Update affected code, contracts, tests, examples, documentation, and dependent components together. Do not preserve obsolete interfaces, aliases, old readers or writers, parallel formats, or upgrade paths for abandoned pre-v1 designs. If a dependency cannot change with the rest, report the blocker rather than retaining the obsolete design.

A hard cut does not permit deleting durable user data or changing protected commitments. Review contract changes explicitly. Regenerating contracts or updating expected test results does not authorize changing a [protected state boundary](tests/test_component_policy.py). Keep [maintained interfaces consistent](policy/interfaces.json) with the same operation.

## Change durable state deliberately

Each durable database belongs to one owner. The [state inventory](state/inventory.toml) identifies the owner, schema authority, and packaged Alembic history.

Keep the existing process and tests for upgrading databases between supported releases. Those tests must prove that existing data survives and interrupted upgrades can be handled safely.

New databases require explicit initialization. Store open checks identity and schema; it does not silently upgrade or erase existing data. Adopt and upgrade existing state explicitly through its owner’s migration history.

Preserved fixtures and introduced migration revisions are immutable. Transitions are forward-only; do not add downgrades or discard accepted work to make a schema change easier. The [component policy](scripts/project_policy.py) and [database qualification tests](tests/test_migrations.py) define the precise behavior.

## Meet approved performance contracts

Approved wall-clock maxima for complete production operations in qualified environments are required contracts. Ordinary profiling and validation-duration targets remain advisory.

Use the [shared performance contract](https://github.com/nashspence/all/blob/main/docs/performance.md). Establish practical limits independently of the implementation. Measure actual production work through completion, including required persistence and resource receiving.

Investigate misses by examining and reducing actual work. Do not weaken required outcomes or approved workloads, or introduce runtime accounting to regulate unnecessary work.

Report verified work, elapsed time, resource use, and measurement conditions. Compare only against matching measured references. The [measurement rules](scripts/run_stats.py), [profiling tests](tests/test_performance_measurement.py), and [maintained targets](policy/performance.toml) define the local diagnostic behavior.

## Account for validation evidence

Checks record their results and timing as they run, without repeating work just to measure it. The [validation runner](scripts/validation.py) records source identity, selection, results, and exit status without replacing contracts owned by individual operations.

Independent proof obligations should not unnecessarily multiply unrelated validation work. Apply the same discipline to enforcement itself without introducing recursive validation requirements.

Normal pytest runs must emit elapsed and CPU time, memory measurements, test phases, and fixture timings, with explicit measurement scopes and I/O availability. Missing or invalid required collection fails validation; misses of developer-performance targets do not.

The [operation coverage map](scripts/operation_qualification.py) and [engineering projection](scripts/engineering.py) require actual passing proofs from a complete, clean, current-source unit receipt. Focused, dirty, stale, or skipped results cannot substitute for those proofs. Native operations remain unqualified until their own evidence exists.

Keep correctness, growth-contract conformance, production performance contracts, and advisory elapsed-time observations separate. Correctness failures, growth violations, failed required production budgets, and invalid required evidence fail validation. Missing or unqualified required performance evidence cannot establish acceptance.

Passing a test establishes only what its checks actually show. Tests can protect public behavior, internal rules, repository policy, or the tools used for validation—sometimes within the same test. Neither a test’s name nor where it runs determines what it proves. Evidence for a public promise must point to its owning contract and demonstrate the relevant behavior under the recorded conditions. Agreement between implementations proves only agreement unless that agreement is itself promised. Keep promises without sufficient proof visible, and preserve other required checks.

The [check accounting](scripts/check_evidence.py) reconciles actual collection and maintained Make/Actions entrypoints. Review source-local purpose, authority, scope and relationship declarations before refreshing the collection snapshot. New checks, parameter cases and jobs require review. Mixed checks use explicit assertion groups; classification alone supplies no proof.

Report elapsed time even when no numerical target or comparable reference exists. Use credible performance evidence to recommend investigation or improvement. The stronger the evidence and the more serious its likely consequences, the stronger the recommendation may be.

Record significant findings and recommendations in GitHub. Advisory performance targets do not create approval-to-proceed conditions. Neither advisory targets nor required budgets authorize weakening required tests, workloads, or safety limits.

## Validate the change you actually deliver

Use the versions of tools and libraries fixed by the repository rather than relying on whatever happens to be installed locally. The [mise configuration](mise.toml), [workspace dependencies](pyproject.toml), and [uv lock](uv.lock) own those versions; ship only the runtime content the component needs.

Use `make help` for setup, validation, reporting, and argument conventions. The [Makefile](Makefile) owns that command guidance.

Run focused tests while working. Cover relevant failure, interruption, and retry paths as well as success. New components must enter the existing validation gates, not sit outside them. Check built and installed software where packaging, platform behavior, or handoffs are affected. A declared operation is not evidence that it ran correctly.

Commits have no validation hook. Before pushing, run the complete local validation described by `make help`, including its change-specific checks. Substantial integration, handoff and release work also requires exhaustive qualification of each claimed native profile; reference tests and prerequisite probes do not substitute for that evidence.

Review operation bindings and engineering declarations before explicitly refreshing their generated maps. A generated map is not execution evidence.

After pushing, watch that exact commit’s required GitHub Actions checks through completion. Fix failures before handing work back. A skipped or blocked check is not a pass; report the gap rather than claiming complete validation. Do not remove required coverage or weaken a check merely to make a result green.

Include correctness results, required growth evidence, applicable production-budget verdicts, and timing observations in the handoff. Identify failed or unqualified required production measurements; record significant advisory performance concerns as evidence-backed recommendations.

## Keep authorization separate from validation

[Release governance](release.toml) and the [workflows](.github/workflows/) define branch, qualification, and publication requirements. Changes to `main` go through pull requests and gated squash auto-merge. Do not push directly to `main`, use administrator bypasses, or weaken required checks.

The repository is public; issue and pull-request creation are limited to collaborators. Keep private deployment identity and configuration outside it.

Successful validation supplies evidence; it does not authorize native operations or release publication. Native release publication remains disabled by release policy. Publication work requires separate authorization, the protected publication environment, and a complete governance check. Published release identities must remain immutable.
