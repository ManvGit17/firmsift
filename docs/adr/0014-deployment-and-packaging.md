# ADR 0014: deployment and packaging

- Status: accepted
- Date: 2026-12-11
- Code: `infra/api/Dockerfile`, `docker-compose.yml` (the `app` profile), `Makefile` (`stack`, `stack-down`)
- Docs: [docs/deploy.md](../deploy.md)

## Context
Every stage worked and was reachable as JSON and in the console, but "how do I run the whole thing" lived only in a scatter of Make targets and the knowledge that `make api` and `make worker` are separate host processes. The project needed a packaged, documented way to stand the service up — without contradicting the environment decisions in [ADR 0001](0001-environment-and-tooling.md): data on a Linux filesystem, extracted firmware only in Docker volumes, every firmware tool a pinned image, and the whole stack inside a 6 GB budget.

## Decisions

| Decision | Reason |
|---|---|
| **Containerise the API + console; keep the worker on the host.** `infra/api/Dockerfile` is a two-stage build (Node builds the console, uv/Python serves it); `make stack` runs it behind the Compose `app` profile with Postgres. | The API only talks to Postgres and the data dir, so it containerises cleanly. The worker spawns the sandboxed unblob and Ghidra containers and needs the host Docker socket; putting it in a container would mean handing that container the socket — more privilege, no benefit. The API never touches Docker. |
| **The containerised API and the host worker share state explicitly.** Postgres is shared via the Compose service name; the data dir is shared by setting `FIRMSIFT_DATA` to an absolute path the API bind-mounts at `/data` and the worker uses directly. | Uploads written by the API must be readable by the worker that unpacks them. Making the shared path explicit (and documenting the repo-local fallback as serve-only) avoids a silent "job queued but never unpacked". |
| **No new required Compose variable.** The `api` service reuses `POSTGRES_PASSWORD`, which Postgres already requires; `FIRMSIFT_DATA` defaults to a repo-local `./firmsift-data`. | Compose interpolates every service's variables regardless of profile, so a `${VAR:?}` in a profiled service would break the default `make up`. Reusing the already-required value keeps the default path working. |
| **The stack stays loopback-only and unauthenticated by design.** Every service binds to `127.0.0.1`; the deploy doc states the API must sit behind loopback or the operator's own authenticating proxy. | The API has no auth and is not meant to face the network. Saying so plainly is safer than bolting on a weak auth layer that invites exposure. |
| **Document from the running system; show real output.** The README's screenshots are captured from the live container; the write-up's numbers come from `make eval`. | Mocked screenshots and hand-typed numbers rot and mislead. A reader should be able to reproduce what the docs show. |

## What this cannot do
- **It is single-host.** One Postgres, one worker, one API. Horizontal scale (multiple workers, n8n queue mode, a managed database) is left as a documented scale-up, not wired by default.
- **The container API does not run the worker.** `make stack` serves the API and console; analysis still needs `make worker` on the host and the pinned tool images (`make pull-unblob`, `make build-ghidra`).
- **It adds no orchestration or secrets management.** Secrets stay in `.env`; TLS and auth are the operator's reverse proxy, not FirmSift's job.

## Consequences
- `make stack` + `make worker` is a documented two-command bring-up; `make demo` remains the guided, no-network walk-through on the stored corpus.
- The deployment contract (what runs where, what is shared, what is exposed) is written down once in [docs/deploy.md](../deploy.md) rather than inferred from Make targets.
- This is packaging and documentation: no pipeline behaviour changes, and `make check` is unaffected.
