# Run from WSL (see docs/adr/0001-environment-and-tooling.md).
SHELL := /bin/bash
.DEFAULT_GOAL := help

UV ?= uv
COMPOSE ?= docker compose
SAMPLE ?= openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
UNBLOB_IMAGE ?= ghcr.io/onekey-sec/unblob:26.11.26@sha256:6d80501604a3c7ab1f780e9a3c755419e85ea2d5211777d54f2241e8ed613bb9
GHIDRA_IMAGE ?= firmsift/ghidra:12.2-1
# Load .env (git-ignored) into the environment of a recipe line, when it exists.
ENV := set -a; [ ! -f .env ] || . ./.env; set +a;

.PHONY: help sync lint format typecheck test test-unit check up down fetch-sample \
	fetch-corpus fetch-test-corpus pull-unblob migrate api worker clean-jobs sbom identify nvd-sync match cves \
	build-ghidra analyze binary refdata filter explain hygiene triage diff console demo \
	stack stack-down n8n-up n8n-down eval-data eval

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

sync: ## Install the locked dev environment
	$(UV) sync --locked

lint: ## Ruff lint + format check
	$(UV) run ruff check .
	$(UV) run ruff format --check .

format: ## Apply ruff formatting and safe fixes
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck: ## mypy --strict
	$(UV) run mypy

test: ## pytest, including Postgres/Docker tests (they skip if those are missing)
	$(ENV) $(UV) run pytest

test-unit: ## pytest without Postgres or Docker
	$(UV) run pytest -m "not db and not docker and not ghidra"

check: lint typecheck test ## Everything CI runs

up: ## Start the stack (needs .env, copy from .env.example)
	$(COMPOSE) up -d --wait

down: ## Stop the stack (volumes kept)
	$(COMPOSE) down

fetch-sample: ## Download + SHA-256-verify the prior-art review sample image into $$FIRMSIFT_DATA/images
	$(ENV) $(UV) run python -m firmsift.corpus --only $(SAMPLE)

fetch-corpus: ## Download + SHA-256-verify every image in eval/corpus/images.csv
	$(ENV) $(UV) run python -m firmsift.corpus

TEST_IMAGES := openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin openwrt-24.10.8-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin

fetch-test-corpus: ## Download + SHA-256-verify only the two images the tests use (CI)
	$(ENV) $(UV) run python -m firmsift.corpus $(addprefix --only ,$(TEST_IMAGES))

pull-unblob: ## Pull the pinned unblob image (by digest)
	docker pull $(UNBLOB_IMAGE)

migrate: ## Apply database migrations
	$(ENV) $(UV) run firmsift migrate

api: migrate ## Run the intake API on 127.0.0.1:8000
	$(ENV) $(UV) run firmsift api

worker: migrate ## Run the sandboxed unpack worker (one job at a time)
	$(ENV) $(UV) run firmsift worker

clean-jobs: ## Delete every job's extracted-tree volume (database rows are kept)
	docker volume ls -q --filter label=firmsift.job | xargs -r docker volume rm

sbom: ## CycloneDX SBOM of an image: make sbom IMAGE=<path|corpus name> [OUT=file] [FRESH=1]
	@test -n "$(IMAGE)" || { echo "usage: make sbom IMAGE=<path or corpus image name>"; exit 2; }
	$(ENV) $(UV) run firmsift sbom "$(IMAGE)" $(if $(OUT),--out "$(OUT)") $(if $(FRESH),--fresh)

identify: ## Re-run identification on a finished job: make identify JOB=<job id>
	@test -n "$(JOB)" || { echo "usage: make identify JOB=<job id>"; exit 2; }
	$(ENV) $(UV) run firmsift identify "$(JOB)"

nvd-sync: ## Mirror NVD's CVE feeds (SHA-256-verified) and build the current SQLite snapshot
	$(ENV) $(UV) run firmsift nvd-sync $(if $(YEARS),--years "$(YEARS)")

match: ## Re-match a finished job's components to CVEs: make match JOB=<job id|image> [SNAPSHOT=id]
	@test -n "$(JOB)" || { echo "usage: make match JOB=<job id, image path or corpus name>"; exit 2; }
	$(ENV) $(UV) run firmsift match "$(JOB)" $(if $(SNAPSHOT),--snapshot "$(SNAPSHOT)")

cves: ## CVE baseline CSV of an image: make cves IMAGE=<path|corpus name|job id> [OUT=file] [SNAPSHOT=id]
	@test -n "$(IMAGE)" || { echo "usage: make cves IMAGE=<path, corpus image name or job id>"; exit 2; }
	$(ENV) $(UV) run firmsift cves "$(IMAGE)" $(if $(OUT),--out "$(OUT)") $(if $(SNAPSHOT),--snapshot "$(SNAPSHOT)")

build-ghidra: ## Build the Ghidra 12.2 headless image (SHA-256-checked download, ~1 GB)
	docker build -t $(GHIDRA_IMAGE) infra/ghidra

analyze: ## Binary analysis of a finished job: make analyze JOB=<job id|image> [ALL=1]
	@test -n "$(JOB)" || { echo "usage: make analyze JOB=<job id, image path or corpus name>"; exit 2; }
	$(ENV) $(UV) run firmsift analyze "$(JOB)" $(if $(ALL),--all)

refdata: ## Fetch the filter's public reference data (OpenWrt tree, kernel sources, vulns.git, fix diffs): make refdata [JOB=<job id|image>]
	$(ENV) $(UV) run firmsift refdata $(if $(JOB),"$(JOB)")

filter: ## Re-run the reachability filter and write the filtered CSV: make filter JOB=<job id|image> [OUT=file]
	@test -n "$(JOB)" || { echo "usage: make filter JOB=<job id, image path or corpus name>"; exit 2; }
	$(ENV) $(UV) run firmsift filter "$(JOB)" $(if $(OUT),--out "$(OUT)")

explain: ## The filter's evidence for one CVE: make explain JOB=<job id|image> CVE=<CVE-id>
	@test -n "$(JOB)" -a -n "$(CVE)" || { echo "usage: make explain JOB=<job> CVE=<CVE id>"; exit 2; }
	$(ENV) $(UV) run firmsift explain "$(JOB)" "$(CVE)"

hygiene: ## Re-run the config/hygiene checks on a finished job: make hygiene JOB=<job id|image> [OUT=file]
	@test -n "$(JOB)" || { echo "usage: make hygiene JOB=<job id, image path or corpus name>"; exit 2; }
	$(ENV) $(UV) run firmsift hygiene "$(JOB)" $(if $(OUT),--out "$(OUT)")

triage: ## Grounded triage notes for a job's kept findings: make triage JOB=<job id|image> [OUT=file]
	@test -n "$(JOB)" || { echo "usage: make triage JOB=<job id, image path or corpus name>"; exit 2; }
	$(ENV) $(UV) run firmsift triage "$(JOB)" $(if $(OUT),--out "$(OUT)")

diff: ## Release diff of two jobs' kept findings: make diff BASE=<job id|image> TARGET=<job id|image> [OUT=file]
	@test -n "$(BASE)" -a -n "$(TARGET)" || { echo "usage: make diff BASE=<older job> TARGET=<newer job>"; exit 2; }
	$(ENV) $(UV) run firmsift diff "$(BASE)" "$(TARGET)" $(if $(OUT),--out "$(OUT)")

console: ## Build the React console into console/dist (only if missing; use FORCE=1 to rebuild)
	@test -z "$(FORCE)" -a -d console/dist || (cd console && npm ci && npm run build)

demo: up migrate console ## Demo: print the console + release-diff links, then serve them
	$(ENV) $(UV) run python eval/demo.py
	$(ENV) $(UV) run firmsift api

stack: ## Build + start the app stack (Postgres + API/console) on 127.0.0.1:8000
	$(ENV) $(COMPOSE) --profile app up -d --build --wait
	@echo "API + console: http://127.0.0.1:8000/ui/  (docs: /docs). Run the worker on the host: make worker"

stack-down: ## Stop the app stack (volumes kept)
	$(COMPOSE) --profile app down

n8n-up: ## Start n8n (intake, review, release watch) behind its profile on 127.0.0.1:5678
	$(ENV) $(COMPOSE) --profile n8n up -d --wait

n8n-down: ## Stop n8n (its data volume is kept)
	$(COMPOSE) --profile n8n stop n8n

binary: ## One file's analysis: make binary SHA=<sha256> [DOT=1]
	@test -n "$(SHA)" || { echo "usage: make binary SHA=<file sha256>"; exit 2; }
	$(ENV) $(UV) run firmsift binary "$(SHA)" $(if $(DOT),--dot)

eval-data: ## evaluation inputs (network): corpus images, pipeline jobs, refdata, build truth [FRESH=1]
	$(ENV) $(UV) run python eval/data.py $(if $(FRESH),--fresh)

eval: ## evaluation+7 evaluation (offline): CVE filter report + config/hygiene report
	$(ENV) $(UV) run python eval/run.py
	$(UV) run python eval/report.py
	$(ENV) $(UV) run python eval/hygiene.py
