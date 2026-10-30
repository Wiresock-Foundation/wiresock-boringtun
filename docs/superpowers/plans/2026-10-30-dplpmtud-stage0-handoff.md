# Ready-to-use stage-0 design-only handoff

**NOT AUTHORIZED FOR IMPLEMENTATION.** The owner approved R3 and the recommended choices and authorized a separate documentation commit. The containing commit completes task 0; this handoff records that completed design gate and its continuing execution boundary. It must not be used to launch a coding agent.

```text
Task / plan step / mode: DPLPMTUD plan task 0; design-only contract review and completion.
Goal and observable result: Preserve the independently reviewed and owner-approved
  R3 E protocol, additive ABI and scope/default decisions, with exact approval
  provenance in the separate documentation commit. Implementation stays unstarted.
Repository / workspace / branch / exact base SHA:
  Wiresock-Foundation/wiresock-boringtun.
  C:/Users/vadim/.codex/worktrees/dplpmtud-stage0/wiresock-boringtun.
  Managed detached worktree at 3f60a4269b402ff25415948c189acf8af130d7c8;
  source branch docs/dplpmtud-plan-2026-10-30, product ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d.
  Approved-documentation head is the commit containing this handoff; recheck
  actual HEAD rather than using the base as the latest approved revision.
Authorization and prerequisites:
  Current owner's pasted coordinator starter permits inspection/design/review.
  Direct subsequent owner message approves R3 and recommended choices and says:
  "Do not start implementation yet." Approved reviewed snapshot: R3, SHA-256
  c1c8a44290f7ef0ce2a0a8cb4981264a3a9b7acab0fa6b119387af83b43967d7;
  Independent design acceptance has no remaining material findings. The exact
  snapshot remains verbatim after the approval marker in the contract file.
  Wire, ABI, initial scope, fallback, timers and IPv6 choices are owner-approved;
  later R/I contracts, runtime qualification and implementation permission are not.
  No implementation, push, PR, merge, release or privileged network permission.
Required reading, in order:
  Applicable AGENTS.md, .agents/skills and repository release policies if present;
  docs/superpowers/specs/2026-10-30-dplpmtud-design.md;
  docs/superpowers/plans/2026-10-30-dplpmtud.md;
  docs/superpowers/specs/2026-10-30-dplpmtud-review.md;
  docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md;
  docs/superpowers/specs/2026-10-30-dplpmtud-stage0-audit.md.
  Source: boringtun/src/noise/{budget,session,mod,timers,amnezia,op_report}.rs,
  boringtun/src/ffi/{mod,packet_info}.rs, boringtun/src/wireguard_ffi.h,
  boringtun/src/device/{mod,peer,udp_diagnostics}.rs; inspect affected callers.
Scope: Edit only the wire contract, stage-0 audit/handoff, necessary plan/spec
  approval references, and packaging/boringtun/release-intent.json.
  Coordinator owns these files; reviewer is read-only. Product code, Cargo,
  dependencies, workflows, release content and network settings are excluded.
Contract and invariants:
  Full UDP payload U; no fragmented probe or invented receipt; exact E matching;
  R/I deferred unless separately contracted; L confirmed U absent; preserve
  replay/session/path isolation, response bounds, legacy disabled behavior,
  finite every-output caps and no same-path increase on fallback/rekey.
  Preserve Rust 1.75/Win7 core-FFI build obligation; socket support unqualified.
Work:
  1. Recheck HEAD, branch, dirt and all current draft hashes; preserve others' work.
  2. Review exact bytes/lengths/version negotiation, session/path races, AWG
     candidate parsing, response amplification, bootstrap and activity timers.
  3. Review controller/ABI structures, errors, all entrypoint enforcement,
     ownership, early ACK/completion races, bounded queues and inner feedback.
  4. Resolve engineering omissions; independently review the resulting bytes.
  5. Preserve the recorded direct owner approval of exact R3; do not reopen
     settled choices or infer broader permission from the documentation commit.
  6. Verify the containing docs-only commit and completed task-0 checklist.
     Do not dispatch or begin implementation without separate task-specific
     authorization. No implementation work is included in this handoff.
Acceptance criteria:
  Every message/ABI field has length/endianness/ownership/error semantics;
  exact AWG size and negative vectors; lifecycle and timer precedence; no
  forged/unsent/stale evidence; no response amplification or bootstrap loop;
  explicit first platforms and deferred secondary adapters; owner decisions
  recorded with provenance; material independent findings resolved.
Verification, exact commands (PowerShell; read-only):
  git rev-parse HEAD
  git -c core.fsmonitor=false status --short --branch
  git diff --check
  git diff --name-status
  git ls-files --others --exclude-standard
  python -c "from pathlib import Path; import hashlib; p=Path('docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md'); b=p.read_bytes(); b.decode('utf-8'); print(hashlib.sha256(b).hexdigest())"
  Current managed-worktree Git status/diff has a sandbox context failure.
  Do not interpret a failure as clean. The validated read-only fallback is:
  Set-Location -LiteralPath 'D:/projects/wiresock-boringtun'
  python 'C:/Users/vadim/.codex/visualizations/2026/10/30/01a18d46-c057-7ac3-a086-81a9f10db31a/verify_stage0_approval.py'
  It compares all base blobs and the full file inventory, validates docs and
  the release transition, and prints hashes plus exit status. Run subsequent
  relative-path commands from the intended worktree, not the primary checkout.
  Before approved commit, run boringtun_version.check_transition against the
  exact base with a read-only worktree reader using Git-blob bytes for unchanged
  Cargo.lock/manifests; inspect and include every untracked draft path.
  After an approved commit only:
  python scripts/boringtun_version.py --base 3f60a4269b402ff25415948c189acf8af130d7c8 --source FULL_APPROVED_COMMIT_SHA
  Expect exit 0, schema 1 / bump none / unchanged 0.8.0 and docs-plus-intent only.
  Validate UTF-8, balanced fences, all relative links and cited source anchors.
  Product/network tests: not applicable to a documentation-only handoff; unrun,
  not passed. Future task commands remain those in the implementation plan.
  Artifact paths: stage0 audit and locally retained verification transcript;
  record exact SHA-256, command, OS/tool versions and exit code in the audit.
Review/stop gates:
  Stop dependent implementation on any unapproved wire/ABI/scope choice,
  material finding, source drift, unsafe action or missing qualification.
  The earlier fetch denial is recorded; do not retry without materially new
  applicable authorization. Keep working on independent safe design tasks.
Delivery:
  Exact base/HEAD and dirty state; document hashes; actual diff and files;
  independent findings/resolutions; checks/exit statuses and evidence paths;
  recorded owner approvals or pending decisions. No unapproved push/merge/release.
  Approved commit SHA: the documentation commit containing this handoff;
  obtain its full SHA from git log/rev-parse and the coordinator's final result.
```
