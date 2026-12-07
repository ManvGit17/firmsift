"""Collect configuration and hygiene evidence from an extracted firmware tree (Phase 7).

Like ``firmsift/identify/scan.py`` and ``walk.py``, this runs **inside the sandbox**
(``python3 -I``, read-only volume, no network), so it is standard-library only and must work
on Python 3.12-3.14. It reports *evidence*; turning evidence into findings happens on the
host (``firmsift.config_checks.rules``).

What it reads, per root filesystem:
- ``etc/passwd`` and ``etc/shadow`` (and backup copies) -> accounts, hash *state* only;
- ``etc/config/*`` (OpenWrt UCI) -> sections and options, secret values masked;
- ``etc/init.d/*`` and ``etc/rc.d/S*`` and ``etc/inittab`` -> what starts at boot;
- ``etc/opkg.conf`` / apk ``repositories`` -> package-signature settings;
- private-key and certificate material -> type and a SHA-256 of the key bytes, never the key;
- shipped SQLite databases -> path and size.

Rules, because the tree is attacker-controlled:
- ``lstat`` only; symlinks are never opened (``O_NOFOLLOW``); special files are skipped.
- Every read is bounded. Nothing found here is executed or imported.
- **Secrets never leave the sandbox in the clear.** Password hashes, key bytes and secret
  option values are reduced to a classification or a digest before output. A wordlist, if
  mounted, is tested against shadow hashes here; only the matching entry's index is emitted.

Output: one JSON document on stdout (see ``firmsift.schemas.HygieneOutput``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from typing import Any

try:  # as a package on the host, or as a plain file beside pwhash.py in the sandbox
    from firmsift.config_checks.pwhash import scheme_of, verify
except ImportError:  # pragma: no cover - the sandbox path
    # ``python3 -I`` drops the script's own directory from sys.path; re-add it so the
    # sibling pwhash.py (the only other file in this read-only mount) can be imported.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from pwhash import scheme_of, verify  # type: ignore[no-redef,import-not-found]

TEXT_LIMIT = 1 << 20  # one config / key file
DB_LIMIT = 256 << 10  # passwd/shadow
MAGIC_LIMIT = 16  # bytes read to sniff a file type
MAX_ACCOUNTS = 2000
MAX_CONFIGS = 500
MAX_OPTIONS = 5000
MAX_SERVICES = 500
MAX_KEYS = 500
MAX_DBS = 500
MAX_WORDS = 1_000_000
ROOTFS_MARKERS = (b"etc", (b"bin", b"sbin"), (b"lib", b"usr"))

SECRET_OPTIONS = ("password", "passwd", "key", "psk", "secret", "token", "passphrase")
SHADOW_BACKUP = re.compile(rb"^(passwd|shadow)([.\-~].*)?$|^(passwd|shadow)$")
PEM_PRIVATE = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
UCI_SECTION = re.compile(r"^\s*config\s+(\S+)(?:\s+'?([^'\s]+)'?)?")
UCI_OPTION = re.compile(r"^\s*(option|list)\s+'?([^'\s]+)'?\s+'?(.*?)'?\s*$")
SQLITE_MAGIC = b"SQLite format 3\x00"


def show(raw: bytes) -> str:
    return raw.decode("utf-8", "backslashreplace")


def is_rootfs(children: set[bytes]) -> bool:
    etc, bins, libs = ROOTFS_MARKERS
    return etc in children and any(b in children for b in bins) and any(x in children for x in libs)


def read_regular(path: bytes, limit: int) -> bytes | None:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        chunks, remaining = [], limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def exists_regular(path: bytes) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


# --- credentials ----------------------------------------------------------------------


def load_wordlists(paths: list[str]) -> list[tuple[str, list[tuple[int, bytes]]]]:
    """Each wordlist as (label, [(file line, password bytes)]).

    A line is taken as a password. Some lists (Mirai) are ``username password`` pairs, so a
    line with a space also contributes the part after the first space, under the same line
    number. Lines over 128 bytes or blank are dropped. The reported match carries the file
    line, so the evidence points back at the list."""
    lists: list[tuple[str, list[tuple[int, bytes]]]] = []
    for p in paths:
        raw = read_regular(os.fsencode(p), 8 << 20)
        if raw is None:
            continue
        words: list[tuple[int, bytes]] = []
        for lineno, line in enumerate(raw.split(b"\n")[:MAX_WORDS], 1):
            w = line.rstrip(b"\r")
            candidates = [w]
            if b" " in w:
                candidates.append(w.split(b" ", 1)[1])
            for c in candidates:
                if c and len(c) <= 128:
                    words.append((lineno, c))
        lists.append((os.path.basename(p), words))
    return lists


def crack(
    username: str, crypt_hash: str, wordlists: list[tuple[str, list[tuple[int, bytes]]]]
) -> dict[str, Any] | None:
    """Test a shadow hash against the username and each wordlist. Returns {list, line} or None.

    The matched password is never returned: only which list and which line it was on."""
    if not crypt_hash.startswith(("$1$", "$5$", "$6$")):
        return None
    candidates: list[tuple[str, int, bytes]] = [("username", 0, username.encode())]
    for label, words in wordlists:
        candidates += [(label, line, w) for line, w in words]
    for label, line, word in candidates:
        try:
            if verify(word, crypt_hash):
                return {"list": label, "line": line}
        except ValueError:
            return None
    return None


def accounts(
    rootfs: bytes, wordlists: list[tuple[str, list[tuple[int, bytes]]]]
) -> list[dict[str, Any]]:
    passwd_raw = read_regular(os.path.join(rootfs, b"etc/passwd"), DB_LIMIT)
    if passwd_raw is None:
        return []
    shells: dict[str, tuple[str, int, str, int]] = {}
    for lineno, line in enumerate(show(passwd_raw).splitlines(), 1):
        parts = line.split(":")
        if len(parts) >= 7:
            name, _, uid_s, _gid, _gecos, _home, shell = parts[:7]
            try:
                shells[name] = (shell, int(uid_s), "etc/passwd", lineno)
            except ValueError:
                continue
    out: list[dict[str, Any]] = []
    shadow_raw = read_regular(os.path.join(rootfs, b"etc/shadow"), DB_LIMIT)
    seen = set()
    for lineno, line in enumerate(show(shadow_raw or b"").splitlines(), 1):
        parts = line.split(":")
        if len(parts) < 2:
            continue
        name, field = parts[0], parts[1]
        seen.add(name)
        shell, uid, _p, _ln = shells.get(name, ("", -1, "", 0))
        state = scheme_of(field)
        rec: dict[str, Any] = {
            "user": name,
            "uid": uid,
            "shell": shell,
            "hash_state": state,
            "path": "etc/shadow",
            "line": lineno,
        }
        if state in ("md5crypt", "sha256crypt", "sha512crypt") and wordlists:
            match = crack(name, field, wordlists)
            if match is not None:
                rec["weak"] = match
        out.append(rec)
        if len(out) >= MAX_ACCOUNTS:
            break
    for name, (shell, uid, path, lineno) in shells.items():
        if name not in seen:
            out.append(
                {
                    "user": name,
                    "uid": uid,
                    "shell": shell,
                    "hash_state": "no_shadow_entry",
                    "path": path,
                    "line": lineno,
                }
            )
    return out


def credential_backups(rootfs: bytes) -> list[dict[str, Any]]:
    """Backup copies of passwd/shadow that still carry hashes (``.bak``, ``.og``, ``~`` ...)."""
    etc = os.path.join(rootfs, b"etc")
    out: list[dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(etc), key=lambda e: e.name)
    except OSError:
        return out
    for entry in entries:
        base = entry.name
        if base in (b"passwd", b"shadow") or not SHADOW_BACKUP.match(base):
            continue
        raw = read_regular(entry.path, DB_LIMIT)
        if raw is None:
            continue
        has_hash = any(
            len(ln.split(b":")) >= 2 and ln.split(b":")[1].startswith(b"$")
            for ln in raw.splitlines()
        )
        if has_hash:
            out.append({"path": "etc/" + show(base), "kind": "credential_backup"})
    return out


# --- UCI configs ----------------------------------------------------------------------


def uci_configs(rootfs: bytes) -> list[dict[str, Any]]:
    cfg_dir = os.path.join(rootfs, b"etc/config")
    out: list[dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(cfg_dir), key=lambda e: e.name)
    except OSError:
        return out
    options = 0
    for entry in entries[:MAX_CONFIGS]:
        raw = read_regular(entry.path, TEXT_LIMIT)
        if raw is None:
            continue
        rel = "etc/config/" + show(entry.name)
        section: dict[str, Any] | None = None
        sections: list[dict[str, Any]] = []
        for lineno, line in enumerate(show(raw).splitlines(), 1):
            sm = UCI_SECTION.match(line)
            if sm:
                section = {"type": sm.group(1), "name": sm.group(2), "line": lineno, "options": []}
                sections.append(section)
                continue
            om = UCI_OPTION.match(line)
            if om and section is not None and options < MAX_OPTIONS:
                options += 1
                name, value = om.group(2), om.group(3)
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                # A secret-named option whose value is a filesystem path (e.g. uhttpd's
                # `option key /etc/uhttpd.key`) is a reference, not a secret: show it.
                is_path = value.startswith(("/", "./", "../"))
                if (
                    name.lower() in SECRET_OPTIONS
                    and value
                    and not value.startswith("$p$")
                    and not is_path
                ):
                    section["options"].append(
                        {
                            "kind": om.group(1),
                            "name": name,
                            "line": lineno,
                            "secret": True,
                            "value_len": len(value),
                            "value_type": _value_type(value),
                        }
                    )
                else:
                    section["options"].append(
                        {"kind": om.group(1), "name": name, "value": value, "line": lineno}
                    )
        out.append({"path": rel, "sections": sections})
    return out


def _value_type(value: str) -> str:
    if value.startswith("$"):
        return "crypt_hash"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", value):
        return "hex"
    return "literal"


# --- boot services --------------------------------------------------------------------

PROG_RE = re.compile(r"""^\s*PROG\s*=\s*['"]?([^'"\s]+)""", re.MULTILINE)
COMMAND_RE = re.compile(r"""procd_set_param\s+command\s+['"]?([^'"\s]+)""")
SERVICE_START_RE = re.compile(r"""service_start\s+['"]?(\$\{?PROG\}?|[^'"\s]+)""")
BIND_SHELL_RE = re.compile(
    r"""\b(nc|ncat|netcat|busybox\s+nc)\b[^\n|;&]*?(-l|-ll)[^\n|;&]*?(-e|-c|exec)\b"""
    r"""|\btelnetd\b[^\n|;&]*-l\s*(/bin/|/usr/)"""
)


def init_services(rootfs: bytes) -> list[dict[str, Any]]:
    initd = os.path.join(rootfs, b"etc/init.d")
    rcd = os.path.join(rootfs, b"etc/rc.d")
    enabled: dict[str, str] = {}
    try:
        for entry in os.scandir(rcd):
            if entry.name.startswith(b"S"):
                try:
                    target = os.readlink(entry.path)
                except OSError:
                    continue
                enabled[os.path.basename(target).decode("utf-8", "replace")] = show(entry.name)
    except OSError:
        pass
    out: list[dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(initd), key=lambda e: e.name)
    except OSError:
        entries = []
    for entry in entries[:MAX_SERVICES]:
        raw = read_regular(entry.path, TEXT_LIMIT)
        if raw is None:
            continue
        text = show(raw)
        name = show(entry.name)
        prog = None
        for rx in (PROG_RE, COMMAND_RE, SERVICE_START_RE):
            m = rx.search(text)
            if m:
                prog = m.group(1)
                break
        bind = bool(BIND_SHELL_RE.search(text))
        out.append(
            {
                "name": name,
                "path": "etc/init.d/" + name,
                "prog": prog,
                "enabled_as": enabled.get(name),
                "bind_shell": bind,
            }
        )
    inittab = read_regular(os.path.join(rootfs, b"etc/inittab"), TEXT_LIMIT)
    inittab_lines = []
    for lineno, line in enumerate(show(inittab or b"").splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            inittab_lines.append({"line": lineno, "text": line.strip()[:200]})
    return out, inittab_lines  # type: ignore[return-value]


# --- package signatures, keys, databases ----------------------------------------------


def package_signing(rootfs: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    opkg = read_regular(os.path.join(rootfs, b"etc/opkg.conf"), TEXT_LIMIT)
    if opkg is not None:
        text = show(opkg)
        out["opkg"] = {
            "check_signature": bool(re.search(r"^\s*option\s+check_signature", text, re.MULTILINE))
        }
    apk_repos = read_regular(os.path.join(rootfs, b"etc/apk/repositories"), TEXT_LIMIT)
    apk_installed = os.path.join(rootfs, b"lib/apk/db/installed")
    if apk_repos is not None or exists_regular(apk_installed):
        out["apk"] = {"present": True}
    return out


KEY_DIRS = (b"etc", b"root", b"www", b"usr/lib/lua", b"usr/share")
MAX_WALK_ENTRIES = 100_000


def walk_rootfs(rootfs: bytes, subdirs: tuple[bytes, ...]) -> list[tuple[bytes, str]]:
    """Regular files under the named subdirs, bounded; (absolute path, rootfs-relative str)."""
    out: list[tuple[bytes, str]] = []
    stack = [os.path.join(rootfs, d) for d in subdirs]
    seen = 0
    while stack and seen < MAX_WALK_ENTRIES:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            seen += 1
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)
            elif stat.S_ISREG(st.st_mode):
                out.append((e.path, show(os.path.relpath(e.path, rootfs))))
    return out


def key_material(rootfs: bytes) -> list[dict[str, Any]]:
    """Private keys and host keys, by content. Public certificate bundles are skipped."""
    out: list[dict[str, Any]] = []
    for abspath, rel in walk_rootfs(rootfs, KEY_DIRS):
        if len(out) >= MAX_KEYS:
            break
        base = rel.rsplit("/", 1)[-1]
        looks_key = (
            (base.startswith("dropbear_") and base.endswith("_host_key"))
            or base == "authorized_keys"
            or base.endswith((".key", ".pem", ".priv"))
            or base.startswith("id_")
        )
        head = read_regular(abspath, MAGIC_LIMIT)
        if not looks_key and not (head and head.startswith(b"-----BEGIN")):
            continue
        raw = read_regular(abspath, TEXT_LIMIT)
        if raw is None:
            continue
        kind = None
        if PEM_PRIVATE.search(raw):
            kind = "pem_private_key"
        elif base.startswith("dropbear_") and base.endswith("_host_key"):
            kind = "dropbear_host_key" if raw else "dropbear_host_key_empty"
        elif base == "authorized_keys" and raw.strip():
            kind = "authorized_keys"
        if kind is not None:
            out.append(
                {
                    "path": rel,
                    "kind": kind,
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest() if raw else None,
                }
            )
    return out


DB_DIRS = (b"www", b"usr/lib/lua", b"etc", b"root", b"var", b"srv")


def databases(rootfs: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for abspath, rel in walk_rootfs(rootfs, DB_DIRS):
        if len(out) >= MAX_DBS:
            break
        head = read_regular(abspath, MAGIC_LIMIT)
        if head and head.startswith(SQLITE_MAGIC):
            try:
                size = os.lstat(abspath).st_size
            except OSError:
                size = -1
            out.append({"path": rel, "kind": "sqlite", "size": size})
    return out


# --- driver ---------------------------------------------------------------------------


def find_rootfs(root: bytes) -> list[bytes]:
    found: list[bytes] = []
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        names = {e.name for e in entries}
        if is_rootfs(names):
            found.append(d)
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
            except OSError:
                continue
    return found


def scan(root: str, wordlist_paths: list[str]) -> dict[str, Any]:
    wordlists = load_wordlists(wordlist_paths)
    roots = find_rootfs(os.fsencode(root))
    out_roots: list[dict[str, Any]] = []
    for rootfs in roots:
        services, inittab = init_services(rootfs)
        rel_prefix = show(os.path.relpath(rootfs, os.fsencode(root)))
        out_roots.append(
            {
                "path": rel_prefix,
                "accounts": accounts(rootfs, wordlists),
                "credential_backups": credential_backups(rootfs),
                "configs": uci_configs(rootfs),
                "services": services,
                "inittab": inittab,
                "package_signing": package_signing(rootfs),
                "keys": key_material(rootfs),
                "databases": databases(rootfs),
            }
        )
    return {"roots": out_roots, "wordlists": [label for label, _ in wordlists]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="the unblob extract directory")
    parser.add_argument("--wordlist", action="append", default=[])
    args = parser.parse_args(argv)
    result = scan(args.root, args.wordlist)
    json.dump({"version": 1, **result}, sys.stdout, separators=(",", ":"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
