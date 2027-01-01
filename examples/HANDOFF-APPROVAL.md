# Worked example: approval during an A2A agent handoff

A runnable demonstration of an approval gate sitting between one agent delegating a
task and another agent executing it. It draws on two repos, used as installed packages:

| Repo | What it provides | Clone |
| --- | --- | --- |
| **AlgoVoi-A2A-Task** | `task_ref`: a content-addressed A2A task delegation binding (`card_ref`, `instructions_hash`, `created_at_ms`) | https://github.com/chopmob-cloud/AlgoVoi-A2A-Task |
| **algovoi-compliance-gate-a2a** | the seven-field Compliance Receipt, `receipt_ref`, and the geo/payer references | https://github.com/chopmob-cloud/algovoi-compliance-gate-a2a |

## The handoff

Agent A (orchestrator) hands Agent B (worker) a task. The handoff carries
`task_ref = "sha256:" + SHA-256(JCS{card_ref, instructions_hash, created_at_ms})`, so the
delegation is bound to B's AgentCard, the exact instruction bytes, and a timestamp.

Before B executes, an approval gate screens the delegation and emits a Compliance Receipt
whose verdict is `ALLOW`, `REFER`, or `DENY`. The handoff is authorised only when all four
hold:

1. `task_ref` recomputes from the instructions actually presented (no task swap);
2. the receipt presented hashes to the `screen_ref` the handoff was approved against
   (no receipt substitution);
3. the handoff binding recomputes from `(task_ref, screen_ref)` (this decision ran against
   THIS screen for THIS task);
4. the screen verdict is `ALLOW` (`REFER` / `DENY` block).

Scope: recomputation proves consistency, not issuer authenticity. A production gate also
verifies a receipt signed by `screen_provider_did`; that signing layer is out of scope for
this open edition, as in `keystone_binding.py`.

The binding is `handoff_binding_ref = "sha256:" + SHA-256(JCS{decision_ref, screen_ref})`
with `decision_ref == task_ref`, the same consistency-by-reference pattern as
`keystone_binding.py`.

## Run

```bash
python -m venv .venv && . .venv/Scripts/activate   # Windows; use bin/activate on POSIX
pip install ./python                               # algovoi-compliance-gate-a2a
pip install git+https://github.com/chopmob-cloud/AlgoVoi-A2A-Task.git
python examples/handoff_approval.py
```

Exit 0 only if every before/after and mutation assertion holds. Expected output:

```
case                             handoff  reason
BEFORE  DENY screen              BLOCK    screen verdict DENY: handoff blocked
AFTER   ALLOW screen             PROCEED  ALLOW + binding recomputes: handoff authorised
MUTANT  swapped instructions     BLOCK    task_ref mismatch: instructions swapped after delegation
MUTANT  REFER screen             BLOCK    screen verdict REFER: handoff blocked
MUTANT  forged binding           BLOCK    binding mismatch: decision not bound to this screen/task
MUTANT  substituted receipt      BLOCK    receipt_ref mismatch: presented receipt is not the approved screen
```

The load-bearing mutant is the swapped instructions: the `ALLOW` receipt is still valid,
but the gate blocks because the task presented is no longer the task that was approved.

## License

Apache-2.0, as both repos.
