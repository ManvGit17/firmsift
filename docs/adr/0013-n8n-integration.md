# ADR 0013: n8n integration — intake, review and release watch

- Status: accepted
- Date: 2026-12-10
- Code: `n8n/` (three exported workflows), `docker-compose.yml` (the `n8n` profile), `firmsift/store/reviews.py`, `firmsift/store/migrations/007_reviews.sql`, `firmsift/intake/api.py` (`POST`/`GET /jobs/{id}/reviews`), `firmsift/schemas.py`
- Docs: [docs/n8n.md](../n8n.md)

## Context
The pipeline ingests an image through the intake API, a worker runs it one job at a time, and the results are reachable as JSON and in the console. What was missing is the orchestration the architecture always intended n8n to provide: event-driven **intake** (watch a release page, accept a manual submit), **human-in-the-loop review** (hand an analyst the findings that need a decision and record their call), and a **release-watch** loop (diff a new version against the last and alert).

The reachability filter deliberately refuses to drop what it cannot positively show absent or unreachable, so the kept set is dominated by high-CVSS *undecided* CVEs held for review. Those are exactly the findings a human must rule on — and until now there was nowhere to record that ruling. The automated filter verdict (`cve_verdicts`) is the machine's view; it must not be overwritten by a human click, and a human decision must persist somewhere of its own.

## Decisions

| Decision | Reason |
|---|---|
| **A human decision is a new, separate record**, not an edit to the filter verdict. New `reviews` table and `store/reviews.py`; `POST /jobs/{id}/reviews` records an approve/dismiss, `GET` lists them. Keyed `(kind, ref, subject)` like the diff, so a re-click upserts. | The filter's verdict and the analyst's call are different facts with different provenance. Keeping them apart means neither erases the other, and the automated evidence stays intact for audit. |
| **n8n runs itself; the API does the work.** The workflows only call the intake API over HTTP — submit a job, read findings, post a decision, read a diff. No pipeline logic lives in n8n. | Keeps the one tested code path (Python) authoritative and the workflows thin and portable. n8n is the glue the architecture asked for, not a second implementation. |
| **Notifications go through a generic incoming-webhook HTTP node**, with the URL read from `$env.FIRMSIFT_NOTIFY_WEBHOOK`. | Every exported workflow is then credential-free — no e-mail, Slack or Telegram credential is stored in the JSON. A Slack/Telegram incoming webhook is a single URL the operator sets; native credentialed nodes can be swapped in (docs/n8n.md), but the default commits no secrets. |
| **The approve/dismiss links point at an n8n callback webhook**, which POSTs the decision to the API. | A card link is a GET the analyst clicks; keeping that GET inside n8n lets the API stay POST-only for a state change, and lets n8n own the click-to-call translation. |
| **n8n is self-hosted behind a Compose profile**, off by default (`make n8n-up`), pinned by digest, capped at 512 MB, reaching the host API via `host.docker.internal`. | The default `make up` stays Postgres-only and inside the 6 GB budget. n8n idles cheaply; the heavy work stays in the worker, and it never runs alongside Ghidra and Ollama. |
| **Intake submits; release-watch diffs the two newest succeeded jobs.** The watcher detects a new release and submits it; the running worker processes it with no manual step; release-watch then diffs the newest pair and alerts on fixed/introduced findings. | Each workflow stays simple and composes into the end-to-end loop. Diffing the newest pair is also what makes the loop demonstrable on the already-ingested chain, deterministically and inside the budget. |

## What this cannot do
- **The review record is a decision, not a re-analysis.** Recording approve/dismiss stores a human call with its reviewer and time; it does not change the filter verdict, the CVE's score, or whether it appears in the kept set.
- **The watcher parses a public index as it is today.** `01-intake.json` reads the OpenWrt releases index and a target's `sha256sums`; a future site layout change is a template edit, not a code change. It submits by URL + SHA-256, so the standing "ask before any new download / only public firmware" rule is honoured by the corpus host allow-list on the API side.
- **n8n stores its own state in its volume.** The encryption key is optional (auto-generated and kept in `n8ndata`); queue mode and a Postgres backend for n8n are left as optional scale-ups, not wired by default.

## Consequences
- A new release on the watched page becomes a queued job with no manual step; a finding that needs a human produces a review card whose approve/dismiss link records a persisted decision; a release upgrade produces an alert naming what was fixed or introduced.
- The exported workflows carry no credentials and are CI-guarded (`tests/test_n8n_workflows.py`) to stay that way: every host comes from `$env`, and no secret-shaped value is committed.
- The review endpoint and the three workflows are the orchestration layer the write-up's "intake → triage → watch" story rests on.
