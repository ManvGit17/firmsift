"""Runtime settings, read from the environment (see ``.env.example``).

Nothing here is secret except the database URL and the optional NVD API key, which come
from ``.env`` (git-ignored).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Pinned by digest so a re-tagged image can't change what runs on firmware (ADR 0004).
UNBLOB_IMAGE = (
    "ghcr.io/onekey-sec/unblob:26.11.26"
    "@sha256:6d80501604a3c7ab1f780e9a3c755419e85ea2d5211777d54f2241e8ed613bb9"
)

GHIDRA_IMAGE = "firmsift/ghidra:12.2-1"
ANALYZE_MODES = ("matched", "all", "off")
TRIAGE_MODES = ("template", "llm", "off")

MIB = 1 << 20
GIB = 1 << 30


def _env(name: str, default: str) -> str:
    value = os.environ.get(name, "").strip()
    return value or default


def _env_int(name: str, default: int) -> int:
    return int(_env(name, str(default)))


def _default_database_url() -> str:
    """Build the URL from the same POSTGRES_* variables Compose uses."""
    user = _env("POSTGRES_USER", "firmsift")
    password = os.environ.get("POSTGRES_PASSWORD", "")
    db = _env("POSTGRES_DB", "firmsift")
    port = _env("POSTGRES_PORT", "5432")
    auth = f"{user}:{password}" if password else user
    return f"postgresql://{auth}@127.0.0.1:{port}/{db}"


def _url_hosts() -> frozenset[str]:
    raw = _env("FIRMSIFT_URL_HOSTS", "downloads.openwrt.org")
    return frozenset(h.strip().lower() for h in raw.split(",") if h.strip())


def _console_dir() -> Path:
    """The built console (``console/dist``): the repo's by default, or FIRMSIFT_CONSOLE_DIR."""
    env = _env("FIRMSIFT_CONSOLE_DIR", "")
    return Path(env) if env else Path(__file__).resolve().parent.parent / "console" / "dist"


@dataclass(frozen=True)
class Settings:
    # repr=False: the URL holds the Postgres password; keep it out of logs and test output.
    database_url: str = field(
        default_factory=lambda: _env("FIRMSIFT_DATABASE_URL", "") or _default_database_url(),
        repr=False,
    )
    data_dir: Path = field(
        default_factory=lambda: Path(_env("FIRMSIFT_DATA", str(Path.home() / "firmsift-data")))
    )
    max_image_bytes: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_MAX_IMAGE_BYTES", 512 * MIB)
    )
    url_hosts: frozenset[str] = field(default_factory=_url_hosts)
    unblob_image: str = field(default_factory=lambda: _env("FIRMSIFT_UNBLOB_IMAGE", UNBLOB_IMAGE))
    sandbox_memory: str = field(default_factory=lambda: _env("FIRMSIFT_SANDBOX_MEMORY", "2g"))
    sandbox_cpus: str = field(default_factory=lambda: _env("FIRMSIFT_SANDBOX_CPUS", "2"))
    unpack_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_UNPACK_TIMEOUT_S", 600)
    )
    walk_timeout_s: int = field(default_factory=lambda: _env_int("FIRMSIFT_WALK_TIMEOUT_S", 300))
    identify_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_IDENTIFY_TIMEOUT_S", 300)
    )
    # Phase 4 (ADR 0007). Built locally by `make build-ghidra`; its image ID is part of the
    # analyser id, so a rebuilt image re-analyses instead of reusing old results.
    ghidra_image: str = field(default_factory=lambda: _env("FIRMSIFT_GHIDRA_IMAGE", GHIDRA_IMAGE))
    # matched: ELF files of components with exact/in_range CVEs; all: every ELF file; off.
    analyze_mode: str = field(default_factory=lambda: _env("FIRMSIFT_ANALYZE", "matched"))
    analyze_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_ANALYZE_TIMEOUT_S", 3600)
    )
    analyze_file_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_ANALYZE_FILE_TIMEOUT_S", 300)
    )
    # Ghidra's JVM heap; the container gets this plus room for the JVM and native helpers.
    ghidra_heap: str = field(default_factory=lambda: _env("FIRMSIFT_GHIDRA_HEAP", "2560m"))
    ghidra_memory: str = field(default_factory=lambda: _env("FIRMSIFT_GHIDRA_MEMORY", "4g"))
    # Phase 5 (ADR 0008): the reachability filter, and where its public reference data lives.
    filter_mode: str = field(default_factory=lambda: _env("FIRMSIFT_FILTER", "on"))
    refdata: str = field(default_factory=lambda: _env("FIRMSIFT_REFDATA", ""))
    # Phase 7 (ADR 0010): config and hygiene checks, and the password wordlists they test
    # shadow hashes against (inside the sandbox). Comma-separated absolute paths, or empty.
    config_checks_mode: str = field(default_factory=lambda: _env("FIRMSIFT_CONFIG_CHECKS", "on"))
    config_wordlists: str = field(default_factory=lambda: _env("FIRMSIFT_WORDLISTS", ""))
    config_checks_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_CONFIG_CHECKS_TIMEOUT_S", 300)
    )
    # Phase 8 (ADR 0011): the evidence-grounded triage writer. "template" (default, no model,
    # deterministic, CI/demo path), "llm" (LiteLLM: Ollama for dev, a hosted model for quality),
    # or "off". The LLM is never run from the worker (6 GB budget; never alongside Ghidra).
    triage_mode: str = field(default_factory=lambda: _env("FIRMSIFT_TRIAGE", "template"))
    triage_model: str = field(
        default_factory=lambda: _env("FIRMSIFT_TRIAGE_MODEL", "ollama/llama3")
    )
    triage_timeout_s: int = field(
        default_factory=lambda: _env_int("FIRMSIFT_TRIAGE_TIMEOUT_S", 120)
    )
    # Which kept findings get a note: all hygiene findings, plus kept CVEs that are confidently
    # present/reachable or score at least this, capped at triage_max_items (ranked by severity).
    triage_min_score: float = field(
        default_factory=lambda: float(_env("FIRMSIFT_TRIAGE_MIN_SCORE", "7.0"))
    )
    triage_max_items: int = field(default_factory=lambda: _env_int("FIRMSIFT_TRIAGE_MAX_ITEMS", 50))
    # Optional; only eval/nvd_api_crosscheck.py uses it (the feeds need no key).
    nvd_api_key: str = field(default_factory=lambda: _env("NVD_API_KEY", ""), repr=False)
    # Phase 9 (ADR 0012): the built React console. Served at /ui when the directory exists;
    # the API runs normally without it (no build needed for tests or a headless deployment).
    console_dir: Path = field(default_factory=_console_dir)

    @property
    def store_dir(self) -> Path:
        """Content-addressed store of submitted images (``<sha256>``, mode 0444)."""
        return self.data_dir / "store"

    @property
    def nvd_dir(self) -> Path:
        """NVD feed mirror and its SQLite snapshots (ADR 0006)."""
        return self.data_dir / "nvd"

    @property
    def refdata_dir(self) -> Path:
        """Reference data of the reachability filter (ADR 0008)."""
        return Path(self.refdata) if self.refdata else self.data_dir / "refdata"

    @property
    def wordlist_paths(self) -> list[Path]:
        """Password wordlists for the hygiene checks: the committed defaults, the mirror's
        mirai list (``make refdata``), and any explicitly configured. Missing files are
        dropped by the stage, so a fresh checkout without refdata still runs."""
        import firmsift.config_checks as cc  # noqa: PLC0415 - avoid an import cycle at module load

        paths = [
            Path(cc.__file__).with_name("defaults.txt"),
            self.refdata_dir / "wordlists" / "mirai-botnet.txt",
        ]
        paths += [Path(p) for p in self.config_wordlists.split(",") if p.strip()]
        return paths
