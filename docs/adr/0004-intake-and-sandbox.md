# ADR 0004: Intake API, job queue and the unpack sandbox

- Status: accepted
- Date: 2026-12-05
- Code: `firmsift/intake/`, `firmsift/store/`, `firmsift/unpack/`

## Context
Intake accepts firmware from a client (n8n later), unpacks it and lists what is inside. A firmware image is attacker-controlled input to a complex parser stack (unblob plus about 15 extractors such as 7z, sasquatch and ubireader). A malicious or malformed image can try to:
- exhaust CPU, memory, PIDs or disk;
- exploit an extractor;
- write outside its directory (symlinks, `../`);
- reach the network.

The host has a 6 GB budget for WSL and Docker together (ADR 0001).

Facts checked before deciding (2026-12-05, read-only probes):
- unblob 26.11.26 is still the latest release. Image digest: `sha256:6d80501604a3…3bb9`.
- A read-only `--mount type=bind` of a WSL ext4 file works under Docker Desktop. A write fails with `EACCES`.
- A fresh named volume mounted at `/data/output` is owned by uid 1000, because Docker copies the image directory's ownership into it. No chown container is needed.
- unblob **exits 0** on random bytes and on a truncated image. Success can't be read from its exit code.
- unblob defaults to one worker per host CPU (22 here). With `-p 2` the sample peaked at 190 MB. the prior-art review, without `-p`, peaked at 585 MB.

## Decisions

| Decision | Reason |
|---|---|
| **The API and worker run on the WSL host** (`uv run`). Compose still runs only Postgres. | The worker starts sandbox containers. Putting the Docker socket into a container is root on the host. Containerising the worker (a socket proxy that allows only `create`/`start`/`inspect`, or rootless Docker) is left for the n8n integration/11, when n8n needs to reach it. |
| **One `docker run` builder** (`sandbox.docker_run_argv`) for every container that touches firmware. Flags: `--network none`, `--cap-drop ALL`, `no-new-privileges`, `--read-only`, a `noexec` tmpfs `/tmp` (256 MB), `--user 1000:1000`, `--memory` equal to `--memory-swap` (2 GB, no swap), `--cpus 2`, `--pids-limit 256`, `--ulimit fsize=2 GiB`, `--ulimit nofile`. The worker adds a wall-clock timeout (600 s unpack, 300 s walk) and kills the container when it expires. | One place to audit. The no-network test runs this exact builder with a probe instead of unblob. A control run with a network shows the probe isn't vacuous. unblob's own Landlock sandbox stays on as a second layer. |
| **The image is pinned by digest**, not tag. | A re-pushed tag can't change what parses firmware. |
| **Input:** the image is bind-mounted read-only from a content-addressed store `~/firmsift-data/store/<sha256>` (mode 0444). **Output:** a per-job named volume `firmsift-job-<id>`, labelled `firmsift.job=<id>`. | Keeps the rule that extracted trees live only in Docker volumes. A per-job volume makes cleanup and size accounting trivial (`make clean-jobs`), and isolates jobs from each other. Failed jobs delete their volume; successful ones keep it for identification+. |
| **The walker runs in the same pinned unblob image** (`python3 -I walk.py`, stdlib only), with the volume mounted read-only, under the same flags. | The host cannot read Docker Desktop volumes directly, and reading the tree on the host would break the sandbox rule. Reusing the unblob image (it ships Python 3.14) adds no image to pull or pin. The walker uses `lstat` and `O_NOFOLLOW`, never follows symlinks, skips device nodes and FIFOs, and reads bounded headers. Its JSON output is validated by Pydantic (`WalkOutput`) before anything is stored. |
| **Success means a root filesystem was found** (a directory containing `etc`, plus `bin` or `sbin`, plus `lib` or `usr`). Otherwise the job fails with `no_rootfs` and a message built from unblob's report (chunks found, unknown chunks, warnings). | unblob's exit code is 0 for junk. "Lists its root filesystem" is the intake goal, and a job without one has nothing for later stages. unblob warnings on a successful job are stored as `warnings`: unpack gaps are coverage findings, not hidden (ADR 0001). |
| **Postgres is the queue**: `UPDATE … WHERE id = (SELECT … FOR UPDATE SKIP LOCKED LIMIT 1)`. One worker processes one job at a time. On start-up, the worker fails any job left active as `worker_restarted`. | ADR 0001 rules out Redis. SKIP LOCKED is safe if a second worker is ever added. The start-up sweep assumes one worker. |
| **URL submissions are limited to an allowlist of hosts** (`FIRMSIFT_URL_HOSTS`, default `downloads.openwrt.org`). Also required: https on the default port, no credentials in the URL, every redirect re-checked against the allowlist, the size limit, and a mandatory SHA-256. | A URL field makes the host send requests (SSRF). An allowlist is simpler and stronger than resolving and blocking private IPs, which DNS rebinding defeats. Vendor hosts are added explicitly when a corpus needs them. |
| **Uploads are streamed and hashed into the store, and capped**: a `Content-Length` check before the body is read, and a byte cap while copying. Empty input gets 400, too large 413, a hash mismatch 422. The client's file name is stored for display only and never used as a path. | Untrusted input is never parsed outside the sandbox. |
| **Plain-SQL numbered migrations** (`firmsift/store/migrations/NNN_*.sql`), applied under an advisory lock and recorded in `schema_migrations`. psycopg 3, no ORM. | Two tables don't justify Alembic or SQLAlchemy. Tests run in a throw-away schema. |
| **Text from firmware is made safe for Postgres**: NUL characters are escaped (`scrub`), and undecodable file names are shown with `\xNN` escapes. | Postgres `text`/`jsonb` reject NUL. Firmware file names aren't guaranteed to be UTF-8. |

## Residual risks (accepted for intake)

| Risk | Current mitigation | Follow-up |
|---|---|---|
| **Disk exhaustion** by a decompression bomb. A named volume on Docker Desktop has no size quota. | Per-file `fsize` limit (2 GiB), the time limit, the `--memory` limit, and unblob's recursion depth (10). The volume size is visible with `docker system df -v`. | A quota-backed volume (loop device or XFS project quota), or a watchdog that kills the job above N GB. Revisit before running large vendor images. |
| **Container escape** through a kernel bug. | No capabilities, no privilege escalation, non-root user, read-only root, default seccomp/AppArmor, no network, and unblob's Landlock. | gVisor (`--runtime runsc`) if Docker Desktop supports it. |
| **No API authentication.** | Bound to 127.0.0.1. | Add a token (from `.env`) when n8n calls it. |
| **Abandoned-job sweep** assumes a single worker. | Documented. One worker by design (memory budget). | Use a lease column with heartbeats if workers are ever scaled out. |

## Consequences
- Every later stage reads extracted files from the job volume, mounted read-only, using the same sandbox builder.
- identification can use `job_files` (kind, ELF machine and interpreter, sha256, rootfs path) without re-walking.
- On the prior-art review sample, a submission now unpacks in about 4 s at a 190 MB peak.
- The inventory reproduces the prior-art review's independent count exactly: 864 regular files, 143 of them ELF (42 executables, 35 shared libraries, 66 kernel modules). This is asserted in `tests/test_pipeline.py`.
