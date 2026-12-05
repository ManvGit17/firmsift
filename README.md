# FirmSift

**Firmware CVE triage that keeps only what is present and reachable.** FirmSift unpacks a router or IoT firmware image and builds a CycloneDX SBOM with correctly identified components. It matches CVEs from NVD, then checks the stripped binaries for whether each vulnerable function is actually there and reachable. The analyst gets a short, evidence-backed list instead of a long version-match dump.

> Status: **Phase 0 done** (prior art, legal rules, scaffold). Nothing is runnable beyond the dev tooling yet. See [PLAN.md](PLAN.md).

## Where it fits

[VPChecker](https://github.com/harshvp1621/VPChecker) (ACSAC 2025) showed that function-level reachability cuts CVE reports by about 30% for Debian x86-64 binaries. FirmSift asks whether that holds for **stripped, cross-architecture firmware**, and it measures the cost in **missed vulnerabilities**, using OpenWrt's own fix history as ground truth.

The details are in [docs/prior-art.md](docs/prior-art.md), including hands-on results for unblob, Syft, Grype, Trivy and cve-bin-tool, and EMBA's verifier modules.

## Development (WSL Ubuntu)

```sh
uv sync --locked      # dev environment (Python 3.12)
make check            # ruff + mypy --strict + pytest
cp .env.example .env  # then set POSTGRES_PASSWORD
make up               # Postgres (healthy) ; make down to stop
make fetch-sample     # download + verify the sample OpenWrt image into ~/firmsift-data/images
```

Firmware is untrusted input and is never committed or redistributed: see [docs/legal.md](docs/legal.md).

## Docs

- [Architecture](docs/architecture.md)
- [Architecture decision records](docs/adr/)
- [Learning log](docs/learning-log.md)

## Licence

Apache-2.0
