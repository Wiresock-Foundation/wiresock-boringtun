# DPLPMTUD stage-0 audit and decision register

Date: 2026-10-30 (Europe/Belgrade). **R3 and recommended choices OWNER APPROVED; task 0 completed by the containing documentation commit. Implementation NOT AUTHORIZED.**

## Repository state and authority

The user supplied the coordinator starter in this chat and explicitly identified its pasted text as the request. This authorized inspection, design documentation, a design-only handoff and fresh independent review. The subsequent explicit owner message below approves R3 and the recommended choices and authorizes their separate documentation commit. Product implementation, a coding-agent dispatch, push, PR, merge, release and network/security changes remain unauthorized. Historical publication permission applies to the earlier documentation task only. No implementation agent was launched.

Initial checkout `D:/projects/wiresock-boringtun` was clean on `master` at `5adbdf0ae2b4048a81a04a52caf0b1c15407c24d`, tracking `origin/master`; remote `git@github.com:Wiresock-Foundation/wiresock-boringtun.git`. During inspection an external `pull --progress -v --no-rebase -- origin` fast-forwarded it to `ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d`, recorded in reflog at 2026-10-30 15:46:56 +0100. The coordinator did not run that pull. The resulting primary checkout was clean. GitHub's read-only connector independently reported master at the same SHA.

GitHub documentation branch `docs/dplpmtud-plan-2026-10-30` resolves to `3f60a4269b402ff25415948c189acf8af130d7c8`. Connector comparison and local inspection show three documentation commits above the product baseline: original proposal, compatibility refinement `66d0d343860036eab50fdcc24fe45803c967bcec`, coordinator starter. Only four Markdown documents and `packaging/boringtun/release-intent.json` differ from the product baseline. The latest commit adds the starter and publication/review notes; it does not implement the proposal.

An isolated managed worktree was created at `C:/Users/vadim/.codex/worktrees/dplpmtud-stage0/wiresock-boringtun`, detached at `3f60a4269b402ff25415948c189acf8af130d7c8`. The approved contract belongs there. Do not use the older local-master SHA as an implementation base. Recheck branch/HEAD/dirt before any later dispatch. Approval is recorded below; the commit containing this record is the separate approved-documentation commit, with that exact base as its parent.

One attempted `git fetch origin refs/heads/docs/dplpmtud-plan-2026-10-30` in the primary checkout stopped with exit 1: `cannot open '.git/FETCH_HEAD': Permission denied`. Status: **denied; not retried**. No automatic-approval rejection was returned. Read-only connector access continued; the external pull later made the target commit locally available. The managed worktree was created from those available objects, without retrying the denied fetch or bypassing its write restriction.

No `AGENTS.md` or `.agents/skills` was found in the repository or checked applicable ancestors. Relevant release policy is `docs/BORINGTUN_RELEASES.md` and `.github/pull_request_template.md`: documentation uses fresh schema-1 `bump: none` at 0.8.0. Previous schema-2 release-presentation permission is inapplicable. No Cargo, source, workflow or published-release changes belong in this stage.

## Owner approval provenance

Source: direct human owner message in Codex chat `01a18d46-c057-7ac3-a086-81a9f10db31a`, immediately following the coordinator's R3 approval request. Recorded 2026-10-30 16:12:14 Europe/Belgrade / 15:12:14 UTC using the current clock; the message did not supply its own timestamp.

> Approved. Record my approval of R3 and the recommended choices, then commit the documentation separately. Do not start implementation yet.

Approved subject: R3 of `docs/superpowers/specs/2026-10-30-dplpmtud-wire-contract.md`, SHA-256 `c1c8a44290f7ef0ce2a0a8cb4981264a3a9b7acab0fa6b119387af83b43967d7`, including every recommended choice in its section 1 and the final coordinator decision table. The hash was rechecked before recording approval. Independent reviewer `/root/stage0_protocol_review` accepted that exact R3 after closing all material findings; the owner's message, not the review verdict, supplies approval. No exceptions or technical amendments were requested.

The wire-contract file adds an approval notice while retaining all reviewed R3 bytes after its snapshot marker. Validation must reproduce the approved hash from those bytes. Administrative changes in this commit update approval status, provenance and plan gates only. Approval includes E first, initial configured/local-bound L, deferred R/I and OS-hint ingestion, Linux direct-UDP CLI qualification first with portable core/additive FFI and Rust 1.75/Win7 build obligations, disabled/default selection policy, exact R3 wire/controller/ABI/timer/rate/activation rules, initial 1500-byte outer cap, and explicit unsupported inner IPv6 below MPS 1280. R/I wire/authentication contracts and their implementation remain deferred, not implicitly approved.

Authorized action: one separate local documentation commit with schema-1 `bump: none`, version 0.8.0. Task-0 completion is established by that commit containing this approval record and reviewed contract. No implementation work or agent dispatch may begin under this authorization. Push, PR, merge, release, deployment, privileged networking and broader credentials remain outside scope.

## Decision register

| Decision | Recommendation | Evidence | Owner approval | Blocker |
| --- | --- | --- | --- | --- |
| Deployment priority | Retain E first; useful secondary assistance later | User starter; design/review record owner clarification 2026-10-30 13:59:19 UTC | Settled in current request and recorded history | None; do not reopen |
| Permission scope | Design/review/handoff plus separate local documentation commit | Direct owner message above | Granted | Implementation explicitly withheld |
| Private control carrier | Exact non-IP eight-byte magic, encrypted transport and 104-byte header in R3 section 4 | Existing post-AEAD IP validator; source; reviewed R3 | Approved, 2026-10-30 | No design blocker; implementation authorization absent |
| Capability/session/path lifecycle | Directional version negotiation, paired nonces, original receive U, fresh IDs, strict deadlines | Reviewed R3 and endpoint/session source | Approved, 2026-10-30 | Runtime verification later |
| Initial hosts | Portable core/FFI and Linux CLI direct-UDP first | R3 qualification matrix; Rust 1.75 crate floor; Windows build CI | Approved, 2026-10-30 | Real-socket qualification remains unrun |
| E/L versus R/I | Initially E plus configured/local-bound L; defer R/I and OS hint ingestion to task 7 | R3 initial scope and separate task-7 gate | Approved, 2026-10-30 | R/I unavailable until separate contracts and authorization |
| Opt-in and fallback | Disabled default; explicit preferred -> L or required with no alternate tier; no same-path cap increase | R3 selection/recovery and disabled-create rules | Approved, 2026-10-30 | Implementation and behavior tests later |
| Controller and C ABI | Pure bounded state machine; exclusive attachment, finite caps, versioned records and signature-preserving guards | R3 §§7-9; independent review | Approved, 2026-10-30 | Compiler ABI/runtime checks remain unrun |
| Timers and rates | R3 16/30/600-second profile, three attempts, 8-byte grid, leases, activation/readiness bounds and 1500-byte outer cap | R3 and plan quantitative acceptance | Approved, 2026-10-30 | Deterministic proof and capacity qualification later |
| Inner packet handling | Portable feedback/IPv4 fragmentation; IPv6 MPS <1280 explicitly unsupported | R3 delivery contract; task 3 | Approved, 2026-10-30 | No additional fragmentation extension approved |
| Wire and ABI vectors | Concrete plaintext vectors now; encryption KATs/compiler probes later | R3 section 11 and exact layouts | Design contract approved | Runtime/ciphertext/platform checks remain unrun |
| Review verdicts | Historical proposals plus fresh exact-R3 review | R1/R2/R3 findings and closure below | Owner approval recorded separately above | No remaining material design finding |
| Approved-contract commit | Separate approved contract/provenance documentation commit | Direct owner instruction above | Authorized, 2026-10-30 | Fulfilled by containing commit; no push authorized |

## Source inspected

Read the design, plan and review in order via connector at `3f60a42`, then inspected the locally available source at `ea0f5f8` / documentation-base worktree. Relevant files: `noise/budget.rs`, `session.rs`, `mod.rs`, `timers.rs`, `amnezia.rs`, `op_report.rs`, `ffi/packet_info.rs`, `wireguard_ffi.h`, `device/peer.rs`, crate manifests, release policy and version validator. These establish:

- Existing budgets cover complete UDP payload and mandatory admission before state consumption; zero is legacy unbounded.
- Existing sends consume cryptographic state at serialization, before actual socket outcome; no rollback after a failed send.
- AEAD/replay success precedes IP validation; arbitrary non-IP plaintext currently has no DPLPMTUD dispatch. Original datagram length must survive candidate/prefix/trailer handling.
- AWG padding/window observations and send acceptance are not delivery evidence.
- Public FFI metadata is 48 bytes and existing errors end at 19; the draft's separate records and error 20 are proposed additions, not discovered APIs.
- Existing timer wrappers and all other output producers need a later budget audit; no claim that current Device implements discovery.

## Fresh independent review

Reviewer `/root/stage0_protocol_review` received fresh context, exact base and R1 contract SHA-256 `345b3aa80a2e4ed7ea04185504fbe7a7898da972ae8066ad07b12256ba0bfa13`. It read the actual design/plan/review, concrete draft and relevant source, with no write permission or implementation assignment. R1 verdict: **changes requested before treating R1 as a frozen contract**. It found no additional concrete false-promotion defect in the exact-length, authenticated filler, trailer rejection, directional challenge, counter-based capability replacement, response-bound or probe-only-budget rules. That is a design-review observation, not runtime proof.

| Finding against R1 | R2 correction | Required future verification |
| --- | --- | --- |
| P1, lines 159/173-182: FFI cannot atomically authenticate/adopt/invalidate/dispatch | Tentative full candidate path/source in rx; library adoption after authentication; explicit authenticated/adopted flags; cookie and retired-socket rules | Forged/new-source CAP_REQ/old ACK/cookie/socket-replacement traces |
| P1, lines 70/74/88/145: idle suppression and reverse gating can strand one-way required activation | Absolute bounded activation demand survives retries/idle/rekey; explicit Activate; independent inbound base observation/outbound matched-ACK gates | Single initial packet with first two capability replies lost, no reverse data, rekey and idle resume |
| P2, lines 111-115/197-199: ordinary output handles unbounded/ownership unclear | Three class-specific outstanding slots, host ciphertext lifetime, finite cancellation queue, stale-buffer prohibition and receive availability | Delayed/duplicate completion, all slots occupied, WouldBlock followed by cap change |
| P2, line 151: universal error 20 contradicts bool/void signatures | Guard inventory with errors/false/no-op by existing signature, private owning path, update_v1 for supported setters; correct tunnel_free name | Attached refusal/no mutation and unattached ABI/behavior regression tests |
| P2, lines 163-203: result/status vocabulary incomplete | Error-code namespace, input-consumed truth table, event flags, encrypted fragment direction/partial-drop reasons, explicit lease/provenance/scope fields | Complete host traces and future ABI offset/compiler probes |

R2 (`f817ecd4f9fe668162b2bd5dcd52c565d3812e65866f6c87d4eb0c34ffa4f010`) closed the atomic-ingress, output-ownership and vocabulary issues. Its recheck found two residual corrections: base confirmation after the idle threshold could disappear before the host retried the first packet, and `set_static_private` was incorrectly listed as returning Result. R3 adds a bounded readiness handoff through the actual host retry (or explicit expiry), corrects the void/String-returning setter inventory, and includes Activate in the Rust event vocabulary. It also explicitly leaves disabled creation unattached and limits initial profile 1 to a 1500-byte outer cap; larger profiles remain a separate choice.

The same independent reviewer inspected R3 and its actual diff against R2 and returned: **Conditional design-review acceptance. No remaining material findings in R3.** It verified closure of all five original findings and both residuals, readiness invalidation/lease precedence, preserved setter signatures, the disabled-create rule, and layout arithmetic including the 192-byte status record. Reviewed contract SHA-256: `c1c8a44290f7ef0ce2a0a8cb4981264a3a9b7acab0fa6b119387af83b43967d7`. At that review's conclusion owner approval was pending; the later direct approval is recorded above. Runtime, compiler ABI and network qualification remain unrun. Review alone did not authorize implementation or complete task 0.

## Verification and limitations

Initial draft snapshot checks passed on Windows with Python 3.14.3 and Git 2.55.0.windows.2: all 201 tracked blobs compared against exact base (only normalizing checkout text CRLF), full file inventory including untracked drafts, then-four-file scope, UTF-8, balanced fences, six relative links, whitespace and `boringtun_version.check_transition` with schema 1 / none / 0.8.0. Historical design and plan Git-blob hashes reproduce the published review record. The approval-only update adds status references in the design and plan, making six changed paths; the reviewed R3 payload remains byte-identical. A separate read-only Python struct/arithmetic check reproduced the five plaintext header fixtures and R3 proposed record totals, including path 56, rx 104, status 192 and update 48; this is neither a ciphertext test nor a compiler ABI check.

Git status/diff from the managed worktree returned `must be run in a work tree`; explicit context also exposed `cannot come back to cwd: Permission denied`. Read-only metadata reports a valid non-bare worktree, but the exact sandbox/Git interaction is unresolved. No Git configuration was changed. Therefore no clean-worktree claim is derived from those commands. The full direct-file/base-blob audit is the verification source. Its read-only helper is `C:/Users/vadim/.codex/visualizations/2026/10/30/01a18d46-c057-7ac3-a086-81a9f10db31a/verify_stage0.py`, invoked from `D:/projects/wiresock-boringtun`; the final JSON transcript is retained alongside it. The primary checkout's own status and diff check passed and stayed clean.

Product tests, C/Rust ABI builds, encrypted golden vectors, OS socket qualification and privileged networking are not run for this documentation-only work. The approved isolated lab does not yet exist in this task. No unavailable platform is a pass.

Reproducible final commands, run from `D:/projects/wiresock-boringtun`:

```powershell
python 'C:/Users/vadim/.codex/visualizations/2026/10/30/01a18d46-c057-7ac3-a086-81a9f10db31a/verify_stage0_approval.py'
python 'C:/Users/vadim/.codex/visualizations/2026/10/30/01a18d46-c057-7ac3-a086-81a9f10db31a/verify_contract_layout.py'
git status --short --branch
git diff --check
```

The original `stage0-verification.json` and `contract-layout-verification.json` preserve pre-approval evidence. The approval check writes its separate six-file report to `stage0-approval-verification.json`, including exact document hashes, unchanged embedded R3 hash and check timestamp. R1/R2 copies retained there bind the correction history. JSON reports supply this audit document's own hash to avoid circular self-hashing. Commit verification must additionally inspect parent/base, staged/committed path scope, whitespace and `scripts/boringtun_version.py` against the exact committed SHA. No push or product change is authorized or claimed.

Task and reviewed base..head / worktree status: base `3f60a4269b402ff25415948c189acf8af130d7c8` to the containing documentation commit; six documentation/intent paths. This record intentionally identifies its commit by containment rather than a circular self-SHA. The final task response and commit verification report supply the resulting SHA and worktree status.

Verdict: **ACCEPTED FOR TASK 0 upon the containing separate documentation commit. Implementation remains NOT AUTHORIZED.** Evidence inspected/reproduced: source/documents at exact revisions, independent R1/R2/R3 review and closed findings, the direct owner approval, full snapshot/documentation/release checks and plaintext/layout arithmetic. No material R3 design finding remains; runtime acceptance criteria and platform qualification are unverified. R/I and OS-hint implementation/contracts remain deferred, and no socket lab is approved. The [design-only handoff](../plans/2026-10-30-dplpmtud-stage0-handoff.md) records the completed gate and remains an implementation stop. No implementation work starts until a separate explicit bounded authorization is received.
