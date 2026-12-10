# Console and release diff (Phase 9)

Method and decisions: [ADR 0012](adr/0012-console-and-diff.md). The console is a small React app
(in `console/`) served by the API at `/ui`; the release diff is a FastAPI endpoint the console,
the CLI and the docs all render.

```sh
make demo                         # bring up the stack, build the console, print links, serve /ui
make console                      # just build console/dist (FORCE=1 to rebuild)
make diff BASE=<job|image> TARGET=<job|image> [OUT=file]   # the diff as Markdown
firmsift diff <base> <target>     # same, by job id / image path / corpus name
curl 127.0.0.1:8000/diff?base=<id>&target=<id>             # the diff as JSON
```

`make demo` prints the console URL (`/ui`), the API docs (`/docs`) and a ready release-diff link
between the oldest and newest OpenWrt jobs it finds. It reuses the already-ingested corpus jobs
(`make eval-data` makes them) — no pipeline run, deterministic, inside the 6 GB budget.

## The three views
- **Images** — every finished job, with the OpenWrt release parsed from the name. Click one for
  its findings.
- **Findings** — the job's kept CVEs (Phase 5) and hygiene findings (Phase 7) in one list, each
  with **severity, confidence and the reachability verdict**. A kernel image keeps thousands of
  *undecided* high-CVSS CVEs, so the list has **filters** (severity, kind, reachable/present only)
  — that is what turns the raw kept set into something an analyst can read. Click a row to drill
  into its evidence: the component and version, the CVSS, the filter's one-line reason, or the
  file and line. No secret is shown — a hash is a classification, a weak-password hit is a list
  and line.
- **Diff** — pick a base and a target job; the endpoint classifies every kept finding.

## The release diff
`GET /diff?base=<job>&target=<job>` returns a `ReleaseDiff`. CVEs are keyed by
`(component, cve_id)` and hygiene by `(rule_id, subject)`; each is labelled:

| CVEs | meaning | Hygiene | meaning |
|---|---|---|---|
| `fixed` | in the base, gone in the target | `removed` | in the base, gone in the target |
| `introduced` | new in the target | `added` | new in the target |
| `still_open` | in both (both verdicts carried) | `unchanged` | in both |

The classification is server-side (`firmsift/diff/compare.py`), over each job's *full* kept set
(uncapped, unlike the triage scope). The same CVE id can appear under two components (e.g. `linux`
and `linux-backports`); the diff keys on component too, so each is a separate entry.

### Worked example (verified live, 2026-12-10)
OpenWrt **19.07.10 → 24.10.8** on the Archer C7 v2:

```
- CVEs: 3479 fixed, 491 introduced, 438 still open
- Hygiene: 3 added, 0 removed, 0 unchanged
```

The newer release clears thousands of old kernel CVEs (whole families like the 2015 `qca`/wifi
and ancient driver bugs), a few newer kernel and userland CVEs appear, and a few hundred remain
version-matched in both. This is the vendor's and the filter's word, exactly as the rest of the
pipeline reports it — the diff adds no new judgement, it only lines the two jobs up.

## Running the console in dev
`npm --prefix console run dev` serves it on Vite's port and proxies `/jobs`, `/diff`, `/binaries`
and `/healthz` to a `firmsift api` on :8000 (see `console/vite.config.ts`). For anything shipped,
`make console` builds `console/dist`, which the API serves at `/ui` when it exists; without a
build the API runs unchanged (so CI and the tests need no Node).
