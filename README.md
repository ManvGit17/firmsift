# FirmSift

**Firmware CVE triage that keeps only what is present and reachable.** FirmSift unpacks a router or IoT firmware image and builds a CycloneDX SBOM with correctly identified components. It matches CVEs from NVD, then checks the stripped binaries for whether each vulnerable function is actually there and reachable. The analyst gets a short, evidence-backed list instead of a long version-match dump.

> Status: **Phase 4 done**:
> - sandboxed unpacking and inventory (Phase 1);
> - component identification and a validated CycloneDX 1.6 SBOM (Phase 2);
> - CVE matching against a verified, immutable NVD snapshot, saved as the pre-filter baseline (Phase 3);
> - binary analysis with Ghidra headless: imports, functions, call graphs and reachability for the binaries of CVE-matched components, cached by hash (Phase 4).
>
> See [PLAN.md](PLAN.md).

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

### CVEs of an image (Phase 3)

```sh
make nvd-sync         # mirror NVD's yearly feeds (SHA-256-checked), build the current SQLite snapshot
make cves IMAGE=openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
                      # match, write ~/firmsift-data/cves/<sha256>.csv + .meta.json
make match JOB=<id>   # re-match a finished job (after a newer sync; SNAPSHOT=<id> to pin one)
curl '127.0.0.1:8000/jobs/<id>/cves?match_kind=in_range&min_score=7'
```

The baselines are in [eval/baselines/](eval/baselines/):

| Image | Version-matched pairs | Their unique CVEs |
|---|---|---|
| OpenWrt 19.07.10 | 10,484 | 5,586 |
| OpenWrt 24.10.8 | 1,925 | 1,395 |

NVD snapshot `b369373970a317f5`. NVD's own API agrees on every version-matched pair of both images ([docs/cve-matching.md](docs/cve-matching.md)). Every match says how strong its version evidence is: an unknown version is "needs review", never "affected" ([ADR 0006](docs/adr/0006-cve-matching.md)).

### Binaries of an image (Phase 4)

```sh
make build-ghidra     # the Ghidra 12.2 image (JDK 25, checksum-pinned download), ~1 GB
make analyze JOB=<id>         # analyse a finished job's CVE-matched ELF files (ALL=1: every ELF)
make binary SHA=<sha256>      # imports, exports, call graph of one analysed file (DOT=1: Graphviz)
curl 127.0.0.1:8000/jobs/<id>/binaries
curl 127.0.0.1:8000/binaries/<sha256>
uv run python eval/binary_measure.py <job> --label NAME   # corpus measurement report
```

The worker runs this stage after matching (`FIRMSIFT_ANALYZE=matched`, the default). The results were hand-checked on MIPS binaries compiled here. On the two OpenWrt images, 3.4–3.5 % of call sites stay unresolved, and indirect calls are over-approximated Sysfilter-style. Most OpenWrt userland is MIPS16e, which FirmSift seeds explicitly, and reachability in MIPS16e code is not yet validated against ground truth. Numbers: [docs/binary-analysis.md](docs/binary-analysis.md); decisions: [ADR 0007](docs/adr/0007-binary-analysis.md).

Each image is unpacked by unblob with no network, a read-only root, no capabilities, a non-root user, and memory/CPU/PID/file-size/time limits. The extracted tree lives only in a per-job Docker volume. See [ADR 0004](docs/adr/0004-intake-and-sandbox.md).

Firmware is untrusted input and is never committed or redistributed: see [docs/legal.md](docs/legal.md).

## Docs

- [Architecture](docs/architecture.md)
- [Architecture decision records](docs/adr/)
- [Learning log](docs/learning-log.md)

## Licence

Apache-2.0
