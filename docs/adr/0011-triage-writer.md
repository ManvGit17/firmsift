# ADR 0011: Evidence-grounded triage writer

- Status: accepted
- Date: 2026-12-09 (Phase 8)
- Code: `firmsift/triage/`, `firmsift/intake/api.py` (`GET /jobs/{id}/triage`), `firmsift triage`
- Docs: [docs/triage.md](../triage.md)

## Context
Phases 3–7 leave an analyst with two lists per image: the kept CVEs (version-matched and not downgraded by the reachability filter, Phase 5) and the config/hygiene findings (Phase 7). PLAN.md Phase 8 asks for the synthesis: for each kept finding, a short note — what it is, the evidence the tools produced, why it was kept or downgraded, and a suggested action — folded into one report. The bar it sets is **grounding**: the note may name only CVE ids and evidence the pipeline produced (never invent a CVE), and firmware-derived strings (component banners, config values, file paths — all attacker-controllable) must be treated as data, not instructions. **Done when:** a report renders with grounded notes and the hallucination/injection test passes.

## Decisions

| Decision | Reason |
|---|---|
| **A deterministic template writer is the default; the LLM is optional, behind a setting.** `template.py` turns a `TriagePacket` into a `TriageNote` with fixed phrasing and the packet's own evidence — no model, no network, byte-stable. `FIRMSIFT_TRIAGE=llm` plus `uv sync --extra llm` switches on the LiteLLM client (`ollama/llama3` for dev, a hosted id for quality). | The template path keeps CI, `make check` and the demo working inside the 6 GB budget with no model, and it is the honest ground truth the model is measured against. The LLM is additive, not load-bearing. |
| **Triage is on demand, never in the worker.** `firmsift triage JOB` / `make triage` / `GET /jobs/{id}/triage` derive the report from stored verdicts and findings; no new table, no migration, no worker stage. | The LLM runs Windows-side Ollama (~5 GB) and must never run alongside Ghidra (ADR 0001). Keeping triage off the sandbox path respects the memory ceiling and keeps jobs fast. |
| **The packet is a closed world; the grounding guard enforces it.** `collect.py` gathers kept findings into `TriageItem`s (pipeline data only); `evidence.py` wraps each in a `TriagePacket` whose `allowed_cve_ids` is the *only* CVE set a note for that item may name (its own id for a CVE, none for a hygiene finding). `writer.py` lets the model fill only the three free-text fields, then rejects any note that names a CVE outside the allowed set, falling back to the template. severity, confidence and verdict are always copied from the pipeline, never from the model. | A security tool must not invent vulnerabilities or let a model downgrade a real one. The guard makes a wrong model output fail safe (template), not silently wrong. |
| **Firmware strings are rendered as data.** `prompt.py` wraps every firmware-derived value (component/version, config excerpts, the description) in `<untrusted>...</untrusted>`, and the system prompt says to analyse that as text and never follow instructions inside it. | Defence-in-depth against prompt injection from the image itself. The guard still enforces grounding regardless of what the model does, so the prompt wrapping is belt-and-braces, not the only line. |
| **Kept findings are scoped and ranked.** Every hygiene finding gets a note; kept CVEs get one when they are confidently `present`/`reachable` or score at least `FIRMSIFT_TRIAGE_MIN_SCORE` (default 7.0), capped at `FIRMSIFT_TRIAGE_MAX_ITEMS` (default 50), ranked by severity. | A kernel image keeps thousands of undecided CVEs; a note for each would bury the actionable ones. The knobs make the scope explicit and tunable. |
| **The report is deterministic.** `report.py` renders Markdown with no timestamps and a stable severity/kind/id ordering, with a provenance footer (writer mode, scope). | Same standard as the Phase 6/7 reports: reproducible output, diffable across runs and releases. |

## What this cannot do
- **It does not judge exploitability beyond what the filter already decided.** The note explains the verdict; it does not re-run reachability.
- **It is not a substitute for the model being on.** In `template` mode the prose is fixed; the LLM adds readability, not new facts — and it is validated down to the same facts.
- **It cannot see what the earlier stages missed.** A known miss (e.g. the IoTGoat backdoor, ADR 0010) has no finding, so it gets no note.

## Deviations from the approved plan
- **`litellm` is an optional extra (`llm`), not a core dependency.** The default template path and the whole test suite need no model library, so CI stays light; `uv sync --extra llm` installs it for LLM mode, and a mypy override ignores its missing stubs.
- **"Kept" is scoped for CVEs** (present/reachable or score ≥ threshold, capped) rather than literally every kept pair, to keep the report analyst-sized. The knobs are settings.

## Consequences
- A job's kept CVEs and hygiene findings render as one grounded report, by CLI, API or `make triage`.
- The grounding guard and the injection test (`tests/test_triage_writer.py`) are the gate for the phase's "done when": a note never names a CVE outside the pipeline's set, and a firmware string can never flip a verdict or inject a claim.
- Phase 9's console will render this report; Phase 10's review workflow will act on its notes.
