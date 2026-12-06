# FirmSift

**Firmware CVE triage that keeps only what is present and reachable.** FirmSift unpacks a router or IoT firmware image and builds a CycloneDX SBOM with correctly identified components. It matches CVEs from NVD, then checks the stripped binaries for whether each vulnerable function is actually there and reachable. The analyst gets a short, evidence-backed list instead of a long version-match dump.

> Status: **Phase 2 done**: sandboxed unpacking and inventory (Phase 1), plus component identification and a validated CycloneDX 1.6 SBOM with a confidence value for each component. See [PLAN.md](PLAN.md).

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
make pull-unblob      # the pinned unblob image, by digest
```

### Submit an image (Phase 1)

```sh
make api              # terminal 1: intake API on 127.0.0.1:8000 (OpenAPI docs at /docs)
make worker           # terminal 2: sandboxed unpack worker, one job at a time

curl -F file=@$HOME/firmsift-data/images/<image>.bin 127.0.0.1:8000/jobs        # upload
curl -F url=https://downloads.openwrt.org/... -F sha256=<hex> 127.0.0.1:8000/jobs  # by URL
curl 127.0.0.1:8000/jobs/<id>                                   # queued → unpacking → walking → succeeded | failed
curl '127.0.0.1:8000/jobs/<id>/files?kind=binary&rootfs_only=true'  # binary|library|kernel_module|script|config|cert_key|symlink|other
make clean-jobs       # delete the extracted-tree volumes
```

### SBOM of an image (Phase 2)

```sh
make fetch-corpus     # every image in eval/corpus/images.csv, SHA-256-verified
make sbom IMAGE=openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
                      # unpack + identify, write ~/firmsift-data/sboms/<sha256>.cdx.json
make identify JOB=<id>  # re-run identification on a finished job's kept tree
curl '127.0.0.1:8000/jobs/<id>/components?with_cpe=true'
curl 127.0.0.1:8000/jobs/<id>/sbom                               # application/vnd.cyclonedx+json
uv run python eval/sbom_check.py <file.cdx.json>                 # score against the hand-checked truth
```

On the 10 hand-checked components of OpenWrt 19.07.10, `eval/sbom_check.py` scores FirmSift 10/10 and Syft 1/10 ([docs/sbom-handcheck.md](docs/sbom-handcheck.md)). How components, versions and confidence are decided: [ADR 0005](docs/adr/0005-identification-and-sbom.md).

Each image is unpacked by unblob with no network, a read-only root, no capabilities, a non-root user, and memory/CPU/PID/file-size/time limits. The extracted tree lives only in a per-job Docker volume. See [ADR 0004](docs/adr/0004-intake-and-sandbox.md).

Firmware is untrusted input and is never committed or redistributed: see [docs/legal.md](docs/legal.md).

## Docs

- [Architecture](docs/architecture.md)
- [Architecture decision records](docs/adr/)
- [Learning log](docs/learning-log.md)

## Licence

Apache-2.0
