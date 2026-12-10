# The intake API and the built console, served by uvicorn. Multi-stage: Node builds the
# console, then a uv/Python image runs the app. The worker is NOT containerised here — it
# spawns the sandboxed unblob/Ghidra containers and needs the host Docker socket, so it runs
# on the host (see docs/deploy.md).

# Stage 1: build the React console into /console/dist.
FROM node:22-alpine AS console
WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

# Stage 2: install the app with uv and serve it.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    FIRMSIFT_CONSOLE_DIR=/app/console/dist \
    FIRMSIFT_DATA=/data
WORKDIR /app

# Dependencies first (cached), then the project source.
COPY pyproject.toml uv.lock README.md ./
COPY firmsift/ ./firmsift/
RUN uv sync --locked --no-dev --no-editable

COPY --from=console /console/dist ./console/dist

EXPOSE 8000
# Apply migrations (idempotent), then serve the API + console on all interfaces in the container.
ENTRYPOINT ["/bin/sh", "-c", "uv run firmsift migrate && exec uv run firmsift api --host 0.0.0.0 --port 8000"]
