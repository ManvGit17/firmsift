"""The sandboxed hygiene scanner (firmsift/config_checks/scan.py), run host-side on a
synthetic extracted tree. It emits evidence only; these tests pin the parsing and, above
all, that no secret (hash, key bytes, secret value) ever leaves the scanner."""

from __future__ import annotations

from pathlib import Path

from firmsift.config_checks import scan
from firmsift.config_checks.pwhash import md5_crypt

ADMIN_HASH = md5_crypt(b"admin", "abcdefgh")  # a hash of the password "admin"


def _rootfs(tmp_path: Path) -> Path:
    root = tmp_path / "extract" / "squashfs-root"
    for d in (
        "bin",
        "lib",
        "etc/config",
        "etc/init.d",
        "etc/rc.d",
        "etc/dropbear",
        "www",
        "usr/lib/lua",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/ash\n"
        "backdoor:x:0:0::/root:/bin/ash\n"
        "nobody:*:65534:65534:nobody:/var:/bin/false\n"
    )
    (root / "etc/shadow").write_text(
        f"root:{ADMIN_HASH}:18000:0:99999:7:::\n"
        "svc:*:18000:0:99999:7:::\n"
        "empty::18000:0:99999:7:::\n"
    )
    (root / "etc/shadow.bak").write_text("root:$1$oldsalt$abcdefghijklmnopqrstuv:1:0:9:7:::\n")
    (root / "etc/config/dropbear").write_text(
        "config dropbear\n\toption PasswordAuth 'on'\n\toption RootPasswordAuth 'on'\n"
    )
    (root / "etc/config/wireless").write_text(
        "config wifi-iface\n\toption ssid 'Home'\n\toption encryption 'none'\n"
    )
    (root / "etc/config/upnpd").write_text(
        "config upnpd config\n\toption enabled 1\n\toption enable_upnp 1\n"
        "\toption secure_mode 0\n"
        "config perm_rule\n\toption action allow\n\toption int_addr 0.0.0.0/0\n"
    )
    (root / "etc/config/wshaper").write_text(
        'config wshaper\n\toption key "/etc/secret.key"\n\toption secret "mysecret123"\n'
    )
    (root / "etc/config/uhttpd").write_text(
        "config uhttpd main\n\tlist listen_http 0.0.0.0:80\n\toption redirect_https 0\n"
    )
    (root / "etc/init.d/shellback").write_text("#!/bin/sh\nSTART=95\nPROG=/usr/bin/shellback\n")
    (root / "etc/init.d/backd").write_text("#!/bin/sh\nnc -l -p 5515 -e /bin/sh\n")
    (root / "etc/rc.d/S95shellback").symlink_to("../init.d/shellback")
    (root / "etc/rc.d/S96backd").symlink_to("../init.d/backd")
    (root / "etc/inittab").write_text("::askconsole:/usr/libexec/login.sh\n")
    (root / "etc/opkg.conf").write_text("dest root /\n")  # no check_signature
    (root / "etc/dropbear/dropbear_rsa_host_key").write_bytes(b"\x00\x00\x00\x07ssh-rsaKEYBYTES")
    (root / "www/app.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
    return tmp_path / "extract"


def test_scan_extracts_accounts_and_cracks_against_a_wordlist(tmp_path: Path) -> None:
    extract = _rootfs(tmp_path)
    wl = tmp_path / "wl.txt"
    wl.write_text("root toor\nadmin\n1234\n")  # "admin" is line 2
    out = scan.scan(str(extract), [str(wl)])
    root = out["roots"][0]
    by_user = {a["user"]: a for a in root["accounts"]}
    assert by_user["root"]["hash_state"] == "md5crypt"
    assert by_user["root"]["weak"] == {"list": "wl.txt", "line": 2}
    assert by_user["empty"]["hash_state"] == "empty"
    assert by_user["svc"]["hash_state"] == "locked"
    # The raw hash never appears anywhere in the output.
    assert ADMIN_HASH not in __import__("json").dumps(out)


def test_scan_never_emits_secret_values_or_key_bytes(tmp_path: Path) -> None:
    extract = _rootfs(tmp_path)
    blob = __import__("json").dumps(scan.scan(str(extract), []))
    assert "mysecret123" not in blob  # a secret UCI value is masked
    assert "KEYBYTES" not in blob  # the key content is reduced to a digest
    assert "$1$abcdefgh" not in blob  # no password hash


def test_scan_reads_configs_services_keys_and_databases(tmp_path: Path) -> None:
    extract = _rootfs(tmp_path)
    root = scan.scan(str(extract), [])["roots"][0]
    names = {c["path"].rsplit("/", 1)[-1] for c in root["configs"]}
    assert {"dropbear", "wireless", "upnpd", "uhttpd"} <= names
    # A secret-named option with a path value is shown, not masked.
    wshaper = next(c for c in root["configs"] if c["path"].endswith("wshaper"))
    key_opt = next(o for s in wshaper["sections"] for o in s["options"] if o["name"] == "key")
    assert key_opt.get("secret") is not True
    sec_opt = next(o for s in wshaper["sections"] for o in s["options"] if o["name"] == "secret")
    assert sec_opt["secret"] is True and sec_opt["value_len"] == len("mysecret123")
    svc = {s["name"]: s for s in root["services"]}
    assert svc["shellback"]["prog"] == "/usr/bin/shellback"
    assert svc["shellback"]["enabled_as"] == "S95shellback"
    assert svc["backd"]["bind_shell"] is True
    assert any(k["kind"].startswith("dropbear_host_key") for k in root["keys"])
    assert any(db["path"].endswith("app.db") for db in root["databases"])
