"""Cross-check FirmSift's offline CVE matching against NVD's own matcher (the NVD CVE API).

For every SBOM component that has a CPE with a version, ask the NVD API which CVEs it
considers vulnerable for that exact CPE (``cpeName`` + ``isVulnerable``; NVD evaluates the
version ranges itself). If NVD refuses a CPE name, fall back to ``virtualMatchString``.
Compare with the offline baseline's version-matched rows (``exact``, ``in_range``,
``all_versions``) and print, per component, the CVEs both found, offline only and API only.

Only CPE strings are sent, to ``services.nvd.nist.gov`` over https. Without an API key NVD
allows 5 requests per 30 s, so the script waits 6.5 s between requests (0.7 s with
``NVD_API_KEY``).

    uv run python eval/nvd_api_crosscheck.py SBOM.cdx.json BASELINE.csv [--tsv out.tsv]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from firmsift.intake.fetch import _AllowlistRedirects, validate_url

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HOSTS = frozenset({"services.nvd.nist.gov"})
PAGE = 2000
OFFLINE_KINDS = {"exact", "in_range", "all_versions"}
MAX_RESPONSE = 64 << 20


class NvdApi:
    def __init__(self, api_key: str) -> None:
        self._opener = urllib.request.build_opener(_AllowlistRedirects(HOSTS))
        self._key = api_key
        self._pause = 0.7 if api_key else 6.5
        self._last = 0.0
        self.requests = 0

    def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        url = f"{API}?{urllib.parse.urlencode(params, safe=':*')}"
        validate_url(url, HOSTS)
        wait = self._last + self._pause - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self._key} if self._key else {}
        request = urllib.request.Request(url, headers=headers)  # noqa: S310 - https, allowlisted
        try:
            with self._opener.open(request, timeout=120) as response:
                body = response.read(MAX_RESPONSE + 1)
        finally:
            self._last = time.monotonic()
            self.requests += 1
        if len(body) > MAX_RESPONSE:
            raise RuntimeError("NVD response too large")
        data: dict[str, Any] = json.loads(body)
        return data

    def vulnerable(self, cpe: str) -> tuple[set[str], str]:
        """CVE ids NVD says affect ``cpe``, and the query used."""
        for params, method in (
            ({"cpeName": cpe, "isVulnerable": ""}, "cpeName+isVulnerable"),
            ({"virtualMatchString": cpe}, "virtualMatchString"),
        ):
            try:
                return self._all(params), method
            except urllib.error.HTTPError as exc:
                if exc.code not in (400, 404):
                    raise
                print(f"  {method} refused for {cpe} (HTTP {exc.code})", file=sys.stderr)
        raise RuntimeError(f"NVD refused every query for {cpe}")

    def _all(self, params: dict[str, Any]) -> set[str]:
        ids: set[str] = set()
        start = 0
        while True:
            data = self._get({**params, "resultsPerPage": PAGE, "startIndex": start})
            ids.update(v["cve"]["id"] for v in data.get("vulnerabilities", []))
            start += int(data.get("resultsPerPage", 0))
            if start >= int(data.get("totalResults", 0)) or not data.get("resultsPerPage"):
                return ids


def sbom_targets(path: Path) -> list[tuple[str, str, str]]:
    """(bom_ref, name, cpe) of components with a CPE that carries a version."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for comp in doc.get("components", []):
        cpe = comp.get("cpe")
        if not cpe:
            continue
        fields = cpe.split(":")
        if len(fields) > 5 and fields[5] not in ("*", "-", ""):
            out.append((comp["bom-ref"], comp["name"], cpe))
    return sorted(out)


def baseline(path: Path) -> dict[str, dict[str, str]]:
    """bom_ref -> {cve: match_kind}."""
    found: dict[str, dict[str, str]] = defaultdict(dict)
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            found[row["bom_ref"]][row["cve"]] = row["match_kind"]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sbom", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--tsv", type=Path, help="write every disagreement here")
    args = parser.parse_args(argv)

    api = NvdApi(os.environ.get("NVD_API_KEY", "").strip())
    offline = baseline(args.baseline)
    rows: list[tuple[str, str, str, str]] = []
    totals = {"both": 0, "offline_only": 0, "api_only": 0}
    started = datetime.now(UTC).isoformat(timespec="seconds")
    print(f"NVD API queried {started}; baseline {args.baseline}")
    print(
        f"{'component':<16} {'cpe version':<12} {'both':>5} {'off-only':>8} {'api-only':>8}  query"
    )
    for bom_ref, name, cpe in sbom_targets(args.sbom):
        kinds = offline.get(bom_ref, {})
        mine = {cve for cve, kind in kinds.items() if kind in OFFLINE_KINDS}
        theirs, method = api.vulnerable(cpe)
        both, off_only, api_only = mine & theirs, mine - theirs, theirs - mine
        totals["both"] += len(both)
        totals["offline_only"] += len(off_only)
        totals["api_only"] += len(api_only)
        version = cpe.split(":")[5]
        counts = f"{len(both):>5} {len(off_only):>8} {len(api_only):>8}"
        print(f"{name:<16} {version:<12} {counts}  {method}")
        for cve in sorted(off_only):
            rows.append((name, cve, "offline_only", kinds[cve]))
        for cve in sorted(api_only):
            rows.append((name, cve, "api_only", kinds.get(cve, "")))
    print("totals:", json.dumps(totals), f"({api.requests} API requests)")
    for name, cve, side, kind in rows:
        print(f"  {side:<12} {name:<16} {cve:<18} offline kind: {kind or '-'}")
    if args.tsv:
        with args.tsv.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh, delimiter="\t", lineterminator="\n")
            writer.writerow(["component", "cve", "side", "offline_kind"])
            writer.writerows(rows)
        print(f"wrote {args.tsv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
