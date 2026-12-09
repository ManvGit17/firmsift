"""The deterministic template writer: a ``TriagePacket`` to a ``TriageNote`` with fixed phrasing
(Phase 8, ADR 0011).

This is the default writer and the CI/demo path — no model, no network, byte-stable output. It
is also the ground truth the optional LiteLLM writer is measured against, and the fallback when
the model is off or its output fails validation. It uses only fields from the packet's item, so
it never names a CVE outside the allowed set.
"""

from __future__ import annotations

from firmsift.schemas import TriageNote, TriagePacket

_PRESENT = ("present", "reachable")

# A remediation line per hygiene-rule family (the prefix before the first dot of the rule id).
_ACTIONS = {
    "cred": "Change the shipped credential and disable any default or empty login.",
    "svc": "Disable or restrict the exposed service; keep it off untrusted networks.",
    "key": "Rotate the key and generate a per-device key at first boot; never ship a shared one.",
    "crypto": "Enable strong encryption and turn on package-signature checking.",
    "secret": "Remove the hard-coded secret from the image and load it at runtime.",
    "perm": "Tighten the file's permissions; world-writable lets any process alter it.",
    "data": "Review the shipped database and move any per-user data out of the image.",
}


def _first_sentence(text: str, limit: int = 240) -> str:
    collapsed = " ".join(text.split())
    cut = collapsed.find(". ")
    sentence = collapsed if cut == -1 else collapsed[: cut + 1]
    return sentence[:limit].rstrip()


def note(packet: TriagePacket) -> TriageNote:
    """A grounded note built only from the packet."""
    item = packet.item
    cited = [e.value for e in item.evidence]
    if item.kind == "cve":
        return _cve_note(packet, cited)
    return _hygiene_note(packet, cited)


def _cve_note(packet: TriagePacket, cited: list[str]) -> TriageNote:
    item = packet.item
    if item.description:
        what = _first_sentence(item.description)
    else:
        what = f"{item.id} affects {item.subject}."
    if item.verdict in _PRESENT:
        rationale = (
            f"Kept: the reachability filter places the vulnerable code in this image "
            f"(verdict {item.verdict})."
        )
        action = f"Patch or upgrade {item.subject}; confirm against the fixed release."
    else:
        shown = item.verdict or "no verdict"
        rationale = f"Kept for review: reachability was not decided (verdict {shown})."
        action = (
            f"Review {item.subject} by hand: confirm whether the affected code is built "
            f"and reachable."
        )
    return TriageNote(
        id=item.id,
        kind="cve",
        subject=item.subject,
        severity=item.severity,
        confidence=item.confidence,
        verdict=item.verdict,
        what_it_is=what,
        rationale=rationale,
        suggested_action=action,
        cited=cited,
        cve_ids=[item.id],
        writer="template",
    )


def _hygiene_note(packet: TriagePacket, cited: list[str]) -> TriageNote:
    item = packet.item
    rule = item.id.split(":", 1)[0]
    family = rule.split(".", 1)[0]
    what = item.description or item.title
    rationale = f"Flagged by hygiene rule {rule} on {item.subject}, with file evidence."
    action = _ACTIONS.get(family, "Review the finding against the cited file and remediate.")
    return TriageNote(
        id=item.id,
        kind="hygiene",
        subject=item.subject,
        severity=item.severity,
        confidence=item.confidence,
        verdict=None,
        what_it_is=what,
        rationale=rationale,
        suggested_action=action,
        cited=cited,
        cve_ids=[],
        writer="template",
    )
