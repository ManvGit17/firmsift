"""Map an NVD CVE match to FirmSift's four-level severity.

Prefer NVD's own qualitative rating; fall back to CVSS score bands when it is missing. Shared
by the triage writer (Phase 8) and the release diff (Phase 9) so both rank CVEs the same way.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from firmsift.schemas import CveMatch, Severity


def cve_severity(m: CveMatch) -> Severity:
    s = (m.severity or "").lower()
    if s in ("critical", "high"):
        return "high"
    if s == "medium":
        return "medium"
    if s == "low":
        return "low"
    score = m.cvss_score or 0.0
    if score >= 7.0:
        return "high"
    return "medium" if score >= 4.0 else "low" if score > 0.0 else "info"
