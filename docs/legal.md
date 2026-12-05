# Legal and ethical rules for firmware used in FirmSift

FirmSift analyses firmware images for defensive security research. Its purpose is to measure how much CVE noise can be removed safely. These rules apply to every image the project touches: in development, in the evaluation corpus, and in demos.

## Rules

1. **Only publicly and freely distributed firmware.**
   - Use only images that the vendor or project publishes for anyone to download, without a login, purchase, NDA, or bypassing access controls.
   - Examples: OpenWrt release images from `downloads.openwrt.org`, vendor support-page downloads, and deliberately vulnerable training images such as DVRF or IoTGoat.
2. **Record the source of every image.** Each image gets a row in `eval/corpus/images.csv` with:
   - the exact download URL,
   - its SHA-256,
   - its size,
   - where the hash came from (vendor-published or computed at first download),
   - the licence or distribution terms as stated by the source.
3. **Never redistribute images.**
   - Images and their extracted contents are never committed to this repository, attached to issues or releases, or published in reports.
   - Each user downloads them with `make fetch-sample` (or the corpus fetch script), which verifies the SHA-256 before use.
   - `.gitignore` blocks common firmware extensions as a second safeguard.
4. **Keep firmware off shared storage.** Images live in `~/firmsift-data/` on the WSL filesystem. Extracted trees live only in Docker named volumes. Neither is synced, backed up to cloud storage, or shared.
5. **Analysis only, no exploitation.**
   - FirmSift identifies components, matches known CVEs and decides whether vulnerable code is present and reachable.
   - It does not write exploits or proof-of-concept attacks, and it does not attack devices or networks.
   - Dynamic emulation, if ever added, runs only locally, in a sandbox with no network.
6. **Untrusted input.** Firmware is treated as hostile data. Unpacking and analysis run in containers with:
   - no network,
   - read-only input,
   - all capabilities dropped,
   - CPU, memory and PID limits.

   Nothing from an extracted image is ever executed, and no interpreter or build tool is run from inside an extracted tree.
7. **Reports stay factual.**
   - Findings describe which known CVE applies to which component and why it was kept or downgraded, with evidence.
   - Reports reproduce only small identifying strings (versions, symbol names, file paths), not substantial copyrighted content from an image.
   - Findings about a vendor's current products are reported to that vendor before being discussed publicly.
8. **Third-party research.** Papers and tools referenced in `docs/prior-art.md` are cited and linked, not copied.

## Licence notes for current images

| Image | Distribution terms |
|---|---|
| OpenWrt 19.07.10 ath79 (TP-Link Archer C7 v2) | Distributed by the OpenWrt project. OpenWrt is free software, mostly GPL-2.0 (packages carry their own licences). Freely downloadable without restriction. |

Disclaimer: this is a statement of intent and practice for a research project, not legal advice.
