"""Turn one ``TriageItem`` into a ``TriagePacket``: the closed set of facts the writer may use
(Phase 8, ADR 0011).

The packet is the whole world the triage writer sees for an item. In particular
``allowed_cve_ids`` is the *only* set of CVE ids a note for this item may name — a CVE item may
name its own id, a hygiene item may name none. The writer's grounding guard rejects anything
outside it, so a model cannot introduce a CVE the pipeline never matched.
"""

from __future__ import annotations

from firmsift.schemas import TriageItem, TriagePacket


def packet(item: TriageItem) -> TriagePacket:
    allowed = [item.id] if item.kind == "cve" else []
    return TriagePacket(item=item, allowed_cve_ids=allowed)
