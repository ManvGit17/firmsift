# ADR 0012: Analyst console and release-to-release diff

- Status: accepted
- Date: 2026-12-10 (Phase 9)
- Code: `console/` (built to `console/dist`), `firmsift/diff/`, `firmsift/intake/api.py` (`GET /diff`, `/ui` mount), `firmsift diff`, `eval/demo.py`
- Docs: [docs/console.md](../console.md)

## Context
By Phase 8 the pipeline exposes everything an analyst needs as JSON — jobs, kept CVEs with reachability verdicts, hygiene findings, grounded triage notes — but only as JSON. PLAN.md Phase 9 asks for the surface a person actually uses: a console that lists images, shows a job's findings with severity and confidence, drills into the evidence, and answers the question a release upgrade really raises — **what did the new firmware fix, introduce, or leave open?** Plus the FastAPI endpoints behind it and a `make demo` that runs in about three minutes.

The live triage run at the end of Phase 8 made the need concrete: a job's kept set is dominated by high-CVSS *undecided* CVEs (kept for review), so a flat list is unreadable. The console's value is the filtering and the diff, not just rendering rows.

## Decisions

| Decision | Reason |
|---|---|
| **The console is a static SPA served by FastAPI at `/ui`.** Vite + React + TypeScript in `console/`, built to `console/dist`, mounted with `StaticFiles(html=True)` only when the directory exists. | One process, one origin, no CORS, no second port — `make demo` is a single stack. The API runs normally without a build, so `make check`, the tests and a headless deployment need no Node. A dev can still `npm run dev` with a proxy (vite.config.ts). |
| **The release diff is classified server-side; the client only renders.** `firmsift/diff/compare.py` keys CVEs by `(component, cve_id)` and hygiene by `(rule_id, subject)`, labelling each fixed / introduced / still_open (CVEs) or added / removed / unchanged (hygiene). The verdict a CVE had on each side is carried, so a verdict change shows. | The judgement lives in one tested place, in Python, next to the data model — not duplicated in TypeScript. The console, the CLI (`firmsift diff`) and the docs all render the same `ReleaseDiff`. |
| **The diff compares each job's full kept set, uncapped.** `firmsift/diff/collect.py` pulls `jobs.list_cves(kept=True)` and every hygiene finding — unlike the Phase 8 triage scope, which caps and ranks for a short report. | A diff must account for every kept finding or its counts lie. The triage scope is for a readable note list; the diff is a complete ledger. |
| **`make demo` reuses the already-ingested corpus jobs.** `eval/demo.py` resolves the stored OpenWrt chain + IoTGoat to job ids and prints the console and release-diff links; `make demo` brings up the stack, builds the console if needed, and serves it. | A real pipeline run (unpack → SBOM → Ghidra → filter → hygiene) is far longer than three minutes and loads the machine; the demo shows the *view* path end to end (image → findings → evidence → diff) on real stored results, deterministically and inside the 6 GB budget. |
| **The diff endpoint takes job ids; the CLI also accepts image names.** `GET /diff?base=<uuid>&target=<uuid>`; `firmsift diff BASE TARGET` resolves names/paths via the existing `_find_job`. | The console always has ids (from `/jobs`), so the web layer stays free of filesystem lookups; the CLI keeps the human-friendly resolution every other subcommand has. |

## What this cannot do
- **It shows what the pipeline found, not ground truth.** A CVE "fixed" means it is no longer version-matched or kept in the newer job — the vendor's and the filter's word, as everywhere else; the eval (Phase 6) is where recall is measured.
- **It is not a second analysis.** The console renders stored verdicts and findings; it never re-runs reachability or the hygiene rules.
- **A duplicate CVE id across components is two entries.** The same CVE can match `linux` and `linux-backports`; the diff keys on component too, so each is tracked and rendered separately (different subject).

## Deviations / notes
- The console `/jobs/{id}/findings` fetch uses the endpoint's own `limit` ceiling (1000 for findings, 5000 for CVEs); a job beyond those is truncated in the view, which the filters still make usable. The diff reads server-side at a 10 000 ceiling.
- `console/dist` and `node_modules/` are git-ignored; `make console` builds on demand.

## Consequences
- `make demo`: image list → a job's filtered findings → evidence drill-down → a release diff between two OpenWrt versions, in one same-origin app.
- Verified live on 2026-12-10: 19.07.10 → 24.10.8 reports **3479 CVEs fixed, 491 introduced, 438 still open, 3 hygiene findings added** — the newer release clears thousands of old kernel CVEs while a few newer ones appear.
- Phase 10 (n8n) and Phase 11 (deploy/docs) build on these endpoints; the diff is the backbone of the "what changed" story in the write-up.
