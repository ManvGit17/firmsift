# n8n: intake, review and release watch

Method and decisions: [ADR 0013](adr/0013-n8n-integration.md). n8n is the orchestration layer —
it only calls the intake API over HTTP, so all the analysis stays in one tested Python path. Three
workflows are exported, credential-free, in [`n8n/`](../n8n):

| File | What it does |
|---|---|
| `01-intake.json` | A manual-submit webhook, and a scheduled OpenWrt release watcher. Both `POST /jobs`; the running worker picks the job up with no manual step. |
| `02-review.json` | Builds a review card for the newest succeeded job's **undecided CVEs** and **high-severity hygiene findings**, with approve/dismiss links; a callback webhook records each decision via `POST /jobs/{id}/reviews`. |
| `03-release-watch.json` | Diffs the two newest succeeded jobs and alerts when a release fixed or introduced findings. |

## Run it

```sh
make up          # Postgres (default stack)
make api         # the intake API on 127.0.0.1:8000 (n8n calls this)
make worker      # the sandboxed worker, in another shell, to process queued jobs
make n8n-up      # start n8n behind its profile on 127.0.0.1:5678
```

Then open `http://127.0.0.1:5678`, and in **Workflows → Import from File** import the three files in
`n8n/`. n8n is self-hosted, off by default, and capped at 512 MB; it reaches the host API through
`host.docker.internal`. Stop it with `make n8n-down` (its data volume is kept).

### Settings (no credentials in the exports)
The workflows read every host from the environment, set on the n8n container (see `.env`):

| Variable | Meaning |
|---|---|
| `FIRMSIFT_API_BASE` | Where n8n reaches the intake API (default `http://host.docker.internal:8000`). |
| `FIRMSIFT_NOTIFY_WEBHOOK` | A Slack or Telegram **incoming-webhook URL** that review cards and alerts post to. Leave empty to skip sending; decisions are still recorded through the API. |
| `N8N_ENCRYPTION_KEY` | Optional; n8n generates and keeps one in its volume if unset. |

To use e-mail, Slack or Telegram with native nodes instead of the generic webhook, replace the
**Send card** / **Send alert** HTTP Request node with the channel's node and add its credential in
n8n. The exported JSON stays credential-free; credentials live only in your n8n instance.

## The review loop
1. **A finding needs a human.** The kept set is dominated by high-CVSS CVEs the filter left
   *undecided* (it only drops what it can show absent or unreachable). `02-review.json` reads them
   with `GET /jobs/{id}/cves?kept=true&verdict=undecided` and the high-severity hygiene findings
   with `GET /jobs/{id}/findings?severity=high`.
2. **The card.** Each item gets an approve and a dismiss link pointing at the workflow's callback
   webhook (`/webhook/firmsift-review?job=…&kind=…&ref=…&subject=…&decision=…`).
3. **The decision.** Clicking a link hits the callback, which calls `POST /jobs/{id}/reviews`. The
   decision is persisted in the `reviews` table — a separate human layer that never changes the
   filter's own verdict. Read a job's decisions with `GET /jobs/{id}/reviews`.

```sh
# what the card's link does, by hand:
curl -X POST 127.0.0.1:8000/jobs/<job-id>/reviews \
  -H 'content-type: application/json' \
  -d '{"kind":"cve","ref":"CVE-2020-0001","subject":"busybox","decision":"dismiss","reviewer":"you"}'
curl 127.0.0.1:8000/jobs/<job-id>/reviews        # the recorded decisions
```

## The watch loop
- `01-intake.json`'s schedule reads the OpenWrt releases index, picks the newest version, resolves
  the watched target's sysupgrade image and its SHA-256 from that release's `sha256sums`, and — if
  that SHA-256 is not already a job — submits it. The worker then runs it unattended. The watched
  `target`/`profile` live in a **Set** node; change them there.
- `03-release-watch.json`'s schedule diffs the two newest succeeded jobs. When the watcher ingests a
  new release it becomes the newest job, so the next run diffs it against the previous one and, if
  anything was fixed or introduced, posts an alert naming the new high-severity issues.

Only publicly and freely distributed firmware is used; the API's host allow-list governs what a URL
submit may fetch (see [legal.md](legal.md)).
