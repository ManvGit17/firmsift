# Run from WSL (see docs/adr/0001-environment-and-tooling.md).
SHELL := /bin/bash
.DEFAULT_GOAL := help

UV ?= uv
COMPOSE ?= docker compose
SAMPLE ?= openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin

.PHONY: help sync lint format typecheck test check up down fetch-sample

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

test: ## pytest
	$(UV) run pytest

check: lint typecheck test ## Everything CI runs

up: ## Start the stack (needs .env, copy from .env.example)
	$(COMPOSE) up -d --wait

down: ## Stop the stack (volumes kept)
	$(COMPOSE) down

fetch-sample: ## Download + SHA-256-verify the Phase 0 sample image into $$FIRMSIFT_DATA/images
	$(UV) run python -m firmsift.corpus --only $(SAMPLE)
