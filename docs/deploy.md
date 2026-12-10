# Deploying FirmSift

FirmSift is a small stack: **Postgres** (store and job queue), the **API + console**, and a
**worker** that does the heavy, sandboxed analysis. This page is the runbook for running it —
locally for a demo, or as a long-lived service on one host.

It assumes the environment decisions in [ADR 0001](adr/0001-environment-and-tooling.md): the repo
and data live on a Linux filesystem (WSL Ubuntu ext4 here), Docker is available, and every firmware
tool runs from a pinned container image rather than a host install.

## What runs where

| Piece | How it runs | Why |
|---|---|---|
| Postgres | container (`postgres` service) | store + job queue (`FOR UPDATE SKIP LOCKED`); no Redis |
| API + console | container (`api` service, `infra/api/Dockerfile`) | FastAPI + the built React console at `/ui`; talks only to Postgres and the data dir |
| Worker | **host process** (`make worker`) | it spawns the sandboxed unblob and Ghidra containers and needs the host Docker socket; one Ghidra job at a time (6 GB budget) |
| n8n (optional) | container (`n8n` profile) | intake, review and release-watch workflows ([docs/n8n.md](n8n.md)) |

The worker is deliberately **not** containerised. Putting it in a container would mean giving that
container the host Docker socket so it could start sibling sandboxes — more privilege, no benefit.
It runs on the host, which already has Docker, and the API never touches Docker at all.

## Prerequisites

- Docker (Desktop with WSL integration, or Engine) and `docker compose`.
- `uv` and Python 3.12 for the host worker and the CLI (`uv sync --locked`).
- `.env` from `.env.example`, with at least `POSTGRES_PASSWORD` set.
- Memory: keep the whole stack inside ~6 GB. Postgres, the API and n8n cap at 512 MB each; the
  worker's Ghidra step is the big consumer (one at a time, `FIRMSIFT_GHIDRA_MEMORY=4g`).

## One command: the app stack

```sh
cp .env.example .env          # set POSTGRES_PASSWORD (and FIRMSIFT_DATA, see below)
make stack                    # build + start Postgres and the API/console on 127.0.0.1:8000
make worker                   # in another shell: the sandboxed analysis worker (host)
```

`make stack` builds `infra/api/Dockerfile` (a Node stage bundles the console, a uv/Python stage
serves it), applies migrations on start, and brings up Postgres + the API behind the Compose `app`
profile. Then:

- `http://127.0.0.1:8000/ui/` — the console (image list, findings, release diff).
- `http://127.0.0.1:8000/docs` — the OpenAPI docs.
- `curl -F file=@image.bin 127.0.0.1:8000/jobs` — submit an image; the running worker picks it up.

`make stack-down` stops the app stack (the `pgdata` volume is kept).

### Sharing the data directory with the worker

The API container writes uploaded images to `/data/store`; the host worker reads them back to unpack
them. They must point at the **same** directory:

- Set `FIRMSIFT_DATA` in `.env` to an **absolute** path (e.g. `/home/you/firmsift-data`). The API
  container bind-mounts it at `/data`, and the host worker uses it directly.
- Left empty, the API container falls back to a repo-local `./firmsift-data`, which the host worker
  (default `~/firmsift-data`) will not see — fine for serving an already-populated database, not for
  ingesting new images end to end.

Postgres is shared automatically: both the container API and the host worker talk to the same
`postgres` service (the API by service name inside the Compose network, the worker via
`127.0.0.1:5432`).

## Running everything on the host instead

The container API is a convenience, not a requirement. For development you can run every process on
the host, which is also how the worker always runs:

```sh
make up                       # Postgres only
make api                      # API + console on 127.0.0.1:8000
make worker                   # the analysis worker
```

`make demo` wraps this up for a walk-through: it brings up the stack, builds the console, seeds from
the already-ingested corpus jobs, prints the `/ui` and release-diff links, and serves the API.

## The pinned tool images

The worker needs these before it can analyse a job (they are large, built/pulled once):

```sh
make pull-unblob              # ghcr.io/onekey-sec/unblob, by digest
make build-ghidra             # firmsift/ghidra:12.2 (checksum-pinned download, ~1 GB)
```

Reference and vulnerability data the filter and matcher use are fetched by `make refdata` and
`make nvd-sync` into `$FIRMSIFT_DATA` (see the [README](../README.md) stage sections).

## n8n (optional)

```sh
make n8n-up                   # n8n on 127.0.0.1:5678, behind its profile
```

Import the three workflows in `n8n/`, set `FIRMSIFT_API_BASE` and `FIRMSIFT_NOTIFY_WEBHOOK`. When
the API runs in a container (`make stack`), set `FIRMSIFT_API_BASE=http://api:8000` so n8n reaches it
over the Compose network; when the API runs on the host, the default
`http://host.docker.internal:8000` is right. Details: [docs/n8n.md](n8n.md).

## Security posture

- **Everything binds to `127.0.0.1`.** The API has no authentication — it is meant to sit behind the
  loopback interface, or behind your own authenticating reverse proxy. Do not expose it directly.
- **Firmware is untrusted.** It is only ever unpacked and analysed inside the unblob/Ghidra sandboxes
  (`--network none`, read-only input, CPU/memory/time limits); nothing from an extracted image is
  executed. Extracted trees live in per-job Docker volumes, not on any host path.
- **URL submissions are host-allowlisted** (`FIRMSIFT_URL_HOSTS`, an SSRF guard) and size-capped.
- **Secrets live in `.env`** (git-ignored). The n8n workflow exports carry none.

## Backups and state

- `pgdata` (Postgres volume): findings, SBOMs, run history. The thing to back up.
- `$FIRMSIFT_DATA`: downloaded images, NVD snapshots, reference data — large and reproducible.
- `n8ndata` (if used): n8n's own workflows and encryption key.

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs the same `make check` (ruff, `ruff format --check`,
mypy `--strict`, pytest) against a Postgres service, pulling the unblob image, fetching the corpus and
building the Ghidra image first so the Docker- and Ghidra-marked tests run. It is the authority on
"green"; a skipped integration test is a failure there (`FIRMSIFT_REQUIRE_INTEGRATION=1`).
