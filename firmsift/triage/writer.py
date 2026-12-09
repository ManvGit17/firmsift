"""Produce one grounded ``TriageNote`` per packet (Phase 8, ADR 0011).

The template writer is always the base and the fallback. In ``llm`` mode the client fills only
the three free-text fields; severity, confidence and verdict always stay as the pipeline set
them. The **grounding guard** then rejects any note that names a CVE id outside the packet's
allowed set, and any model or transport error falls back to the template note. So a model can
improve the prose but can never invent a CVE or flip a verdict.
"""

from __future__ import annotations

import re

from firmsift.schemas import TriageNote, TriagePacket
from firmsift.triage import prompt, template
from firmsift.triage.client import Client

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def write(packet: TriagePacket, mode: str, client: Client | None = None) -> TriageNote:
    """A grounded note for one packet. Anything but ``llm`` (with a client) uses the template."""
    base = template.note(packet)
    if mode != "llm" or client is None:
        return base
    try:
        raw = client.complete(prompt.messages(packet))
    except Exception:  # a model or transport error must never break triage
        return base
    candidate = _from_model(packet, base, raw)
    return candidate if _grounded(candidate, packet) else base


def _from_model(packet: TriagePacket, base: TriageNote, raw: dict[str, object]) -> TriageNote:
    what = str(raw.get("what_it_is") or base.what_it_is).strip()
    rationale = str(raw.get("rationale") or base.rationale).strip()
    action = str(raw.get("suggested_action") or base.suggested_action).strip()
    named = {m.upper() for field in (what, rationale, action) for m in _CVE_RE.findall(field)}
    return base.model_copy(
        update={
            "what_it_is": what,
            "rationale": rationale,
            "suggested_action": action,
            "cve_ids": sorted(named),
            "writer": "llm",
        }
    )


def _grounded(note: TriageNote, packet: TriagePacket) -> bool:
    """No CVE id outside the packet's allowed set may appear anywhere in the note's text."""
    allowed = {c.upper() for c in packet.allowed_cve_ids}
    for field in (note.what_it_is, note.rationale, note.suggested_action):
        if any(m.upper() not in allowed for m in _CVE_RE.findall(field)):
            return False
    return True
