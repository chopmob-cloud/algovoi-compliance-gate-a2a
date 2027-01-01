# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 AlgoVoi (chopmob-cloud). Apache-2.0.
"""Worked example: an approval gate during an A2A agent handoff.

Agent A (orchestrator) hands a task to Agent B (worker). The handoff carries a
content-addressed task_ref binding B's AgentCard, the exact instructions, and a
timestamp (algovoi-a2a-task). Before B executes, an approval gate screens the
delegation and emits a seven-field Compliance Receipt (algovoi-compliance-gate-a2a).
The handoff is authorised only when:

  1. the task_ref recomputes from the instructions actually presented (no task swap),
  2. the receipt presented hashes to the screen_ref the handoff was approved against
     (no receipt substitution),
  3. the handoff binding recomputes from (task_ref, screen_ref) (this decision ran
     against THIS screen for THIS task), and
  4. the screen verdict is ALLOW (REFER / DENY block).

Scope: recomputation proves consistency (this decision ran against this screen for this
task), not issuer authenticity. A production gate additionally verifies a receipt signed
by screen_provider_did; that signing layer is out of scope for this open edition, exactly
as in keystone_binding.py.

Both primitives are imported from the installed packages, so the example carries no
local paths. See examples/HANDOFF-APPROVAL.md for the two repos and how to run it.

Run:  python examples/handoff_approval.py
Exit 0 only if every before/after and mutation assertion holds.
"""
import hashlib

from task_ref import task_ref
from algovoi_compliance_gate_a2a import (
    InMemoryGeoProvider, resolve_geo_ref, payer_ref,
    compliance_receipt, receipt_ref, sha256_jcs, SHA256_PREFIX,
)

CARD_REF = "sha256:3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
CREATED_AT_MS = 1751308800000
SCREEN_DID = "did:web:screener.example"
GEO_DID = "did:web:algovoi.co.uk"
TS = 1719412800000


def instructions_hash(instructions: bytes) -> str:
    return SHA256_PREFIX + hashlib.sha256(instructions).hexdigest()


def make_task_ref(instructions: bytes) -> str:
    return task_ref(CARD_REF, instructions_hash(instructions), CREATED_AT_MS)


def screen(verdict: str) -> dict:
    geo = InMemoryGeoProvider([{"cidr": "203.0.113.0/24", "country": "GB", "asn": 64500}])
    _det, geo_reference = resolve_geo_ref(
        geo, ip="203.0.113.7", geo_source_did=GEO_DID, resolved_at_ms=TS)
    return compliance_receipt(
        payer_ref=payer_ref("eip155:8453", "0xF00Dcafe00000000000000000000000000000001"),
        screen_result=verdict, screen_provider_did=SCREEN_DID,
        screen_timestamp_ms=TS, jurisdiction_flags=["UK", "EU"], geo_ref=geo_reference)


def handoff_binding_ref(task_reference: str, screen_ref: str) -> str:
    """Bind the handoff decision to the screen that preceded it (decision_ref == task_ref)."""
    return SHA256_PREFIX + sha256_jcs({"decision_ref": task_reference, "screen_ref": screen_ref})


def approve_handoff(*, instructions: bytes, claimed_task_ref: str, receipt: dict,
                    claimed_screen_ref: str, claimed_binding: str) -> tuple[bool, str]:
    # 1. The task presented must be the task that was referenced.
    recomputed = make_task_ref(instructions)
    if recomputed != claimed_task_ref:
        return False, "task_ref mismatch: instructions swapped after delegation"
    # 2. The receipt presented must be the screen the handoff was approved against.
    if receipt_ref(receipt) != claimed_screen_ref:
        return False, "receipt_ref mismatch: presented receipt is not the approved screen"
    # 3. The binding must recompute from (task_ref, screen_ref).
    if handoff_binding_ref(recomputed, claimed_screen_ref) != claimed_binding:
        return False, "binding mismatch: decision not bound to this screen/task"
    # 4. Only an ALLOW verdict authorises the handoff.
    if receipt["screen_result"] != "ALLOW":
        return False, f"screen verdict {receipt['screen_result']}: handoff blocked"
    return True, "ALLOW + binding recomputes: handoff authorised"


def main() -> None:
    instructions = b"summarise the Q3 ledger and post the digest to the audit channel"
    tref = make_task_ref(instructions)

    # BEFORE: a DENY screen blocks the handoff even with a well-formed binding.
    deny = screen("DENY")
    deny_sref = receipt_ref(deny)
    deny_binding = handoff_binding_ref(tref, deny_sref)
    ok_deny, why_deny = approve_handoff(
        instructions=instructions, claimed_task_ref=tref, receipt=deny,
        claimed_screen_ref=deny_sref, claimed_binding=deny_binding)

    # AFTER: an ALLOW screen with a correct binding authorises the handoff.
    allow = screen("ALLOW")
    allow_sref = receipt_ref(allow)
    allow_binding = handoff_binding_ref(tref, allow_sref)
    ok_allow, why_allow = approve_handoff(
        instructions=instructions, claimed_task_ref=tref, receipt=allow,
        claimed_screen_ref=allow_sref, claimed_binding=allow_binding)

    # MUTATION 1: swap the instructions after approval; the ALLOW receipt is still valid,
    # but the task_ref no longer matches, so the gate blocks.
    swapped = b"wire the Q3 ledger balance to an external account"
    ok_swap, why_swap = approve_handoff(
        instructions=swapped, claimed_task_ref=tref, receipt=allow,
        claimed_screen_ref=allow_sref, claimed_binding=allow_binding)

    # MUTATION 2: a REFER verdict blocks (jurisdiction unconfirmed / manual review).
    refer = screen("REFER")
    refer_sref = receipt_ref(refer)
    refer_binding = handoff_binding_ref(tref, refer_sref)
    ok_refer, why_refer = approve_handoff(
        instructions=instructions, claimed_task_ref=tref, receipt=refer,
        claimed_screen_ref=refer_sref, claimed_binding=refer_binding)

    # MUTATION 3: forge the binding against a different screen; recomputation fails.
    forged = handoff_binding_ref(tref, deny_sref)
    ok_forge, why_forge = approve_handoff(
        instructions=instructions, claimed_task_ref=tref, receipt=allow,
        claimed_screen_ref=allow_sref, claimed_binding=forged)

    # MUTATION 4: substitute a different receipt for the approved screen; receipt_ref fails.
    ok_sub, why_sub = approve_handoff(
        instructions=instructions, claimed_task_ref=tref, receipt=deny,
        claimed_screen_ref=allow_sref, claimed_binding=allow_binding)

    rows = [
        ("BEFORE  DENY screen", ok_deny, why_deny, False),
        ("AFTER   ALLOW screen", ok_allow, why_allow, True),
        ("MUTANT  swapped instructions", ok_swap, why_swap, False),
        ("MUTANT  REFER screen", ok_refer, why_refer, False),
        ("MUTANT  forged binding", ok_forge, why_forge, False),
        ("MUTANT  substituted receipt", ok_sub, why_sub, False),
    ]
    print("task_ref:", tref)
    print("screen_ref (ALLOW):", allow_sref)
    print("handoff_binding_ref:", allow_binding)
    print()
    print(f"{'case':32} {'handoff':8} reason")
    for name, ok, why, expected in rows:
        print(f"{name:32} {'PROCEED' if ok else 'BLOCK':8} {why}")
        assert ok == expected, f"{name}: expected {expected}, got {ok}"
    print()
    print("HANDOFF_APPROVAL_OK: before blocked, after authorised, all four mutants blocked")


if __name__ == "__main__":
    main()
