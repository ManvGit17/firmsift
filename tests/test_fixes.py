"""Fix-data parsing for userland CVEs (ADR 0008)."""

from __future__ import annotations

import json
from pathlib import Path

from firmsift.reachability import fixes

DIFF = """\
From 1234 Mon Sep 17 00:00:00 2001
Subject: [PATCH] awk: fix use after free

---
diff --git a/editors/awk.c b/editors/awk.c
index 1..2 100644
--- a/editors/awk.c
+++ b/editors/awk.c
@@ -10,7 +10,7 @@ static void hash_remove(hash *h, const char *s)
 {
 \tint x;
-\tfree(h);
+\tfree(h->items);
 }
@@ -40,6 +40,10 @@ static int awk_getline(rstream *rsm, var *v)
 \treturn 0;
 }

+static int new_helper(int a)
+{
+\treturn a;
+}
 double getvar_i(var *v)
 {
-\treturn v->number;
+\treturn v ? v->number : 0;
 }
diff --git a/testsuite/awk.tests b/testsuite/awk.tests
--- a/testsuite/awk.tests
+++ b/testsuite/awk.tests
@@ -1 +1,2 @@
+testing "awk" "x"
diff --git a/editors/awk.h b/editors/awk.h
--- a/editors/awk.h
+++ b/editors/awk.h
@@ -1,3 +1,3 @@
-#define LIMIT 10
+#define LIMIT 20
"""


def test_parse_patch_functions_and_files() -> None:
    changes = {c.path: c for c in fixes.parse_patch(DIFF)}
    assert set(changes) == {"editors/awk.c", "editors/awk.h"}  # the test file is dropped
    awk = changes["editors/awk.c"]
    assert awk.functions == ("getvar_i", "hash_remove", "new_helper")
    assert awk.static == ("hash_remove", "new_helper")
    assert not awk.outside_functions
    assert changes["editors/awk.h"].outside_functions


def test_nested_aports_patch() -> None:
    inner = "--- a/libbb/x.c\n+++ b/libbb/x.c\n@@ -1 +1 @@ int sockaddr2str(void)\n-a;\n+b;\n"
    outer = "--- /dev/null\n+++ b/main/busybox/0001.patch\n@@ -0,0 +1,5 @@\n" + "".join(
        "+" + line + "\n" for line in inner.splitlines()
    )
    [change] = fixes.parse_patch(outer)
    assert change.path == "libbb/x.c" and change.functions == ("sockaddr2str",)


def test_upstream_filter() -> None:
    assert fixes.upstream_ok("dropbear", "https://github.com/mkj/dropbear/commit/abc.patch")
    assert not fixes.upstream_ok("dropbear", "https://github.com/mscdex/ssh2/commit/abc.patch")
    assert fixes.upstream_ok(
        "dnsmasq", "https://thekelleys.org.uk/gitweb/?p=dnsmasq.git;h=abc;a=commitdiff_plain"
    )
    assert fixes.upstream_ok("uhttpd", "https://github.com/x/uhttpd/commit/a.patch")
    assert not fixes.upstream_ok("uhttpd", "https://github.com/x/other/commit/a.patch")


def test_descriptions() -> None:
    text = (
        "A use-after-free in Busybox's awk applet leads to denial of service when "
        "processing a crafted awk pattern in the getvar_i function. Also via evaluate() "
        "and any applet that supports LZMA; the hash function is fine."
    )
    assert fixes.description_functions(text) == ["evaluate", "getvar_i"]
    assert fixes.description_applets(text) == ["awk"]


def test_fix_data_prefers_upstream_diffs(tmp_path: Path) -> None:
    own = "https://github.com/mkj/dropbear/commit/0123456.patch"
    other = "https://github.com/mscdex/ssh2/commit/89abcde.patch"
    (tmp_path / "a.patch").write_text(DIFF.replace("editors/awk", "src/scp"))
    (tmp_path / "b.patch").write_text("--- a/lib/kex.js\n+++ b/lib/kex.js\n@@ -1 +1 @@\n-a\n+b\n")
    patches = {own: {"file": "a.patch"}, other: {"file": "b.patch"}}
    refs = [
        "https://github.com/mkj/dropbear/commit/0123456",
        "https://github.com/mscdex/ssh2/commit/89abcde",
    ]
    fd = fixes.fix_data("dropbear", refs, patches, tmp_path, "desc")
    assert fd.source == "fix_diff" and fd.urls == (own,) and fd.ignored_urls == (other,)
    assert "getvar_i" in fd.functions
    only_other = fixes.fix_data("dropbear", refs[1:], patches, tmp_path, "the foo_bar function")
    assert only_other.source == "description" and only_other.functions == ("foo_bar",)
    assert fixes.fix_data("dropbear", [], patches, tmp_path, "nothing").source == "none"
    json.dumps(fd.as_dict())


def test_openwrt_projects() -> None:
    urls = [
        "https://git.openwrt.org/?p=project/ubus.git;h=abc;a=commitdiff_plain",
        "https://github.com/openwrt/luci/commit/abc.patch",
        "https://github.com/openwrt/openwrt/commit/abc.patch",
    ]
    paths = ["package/network/services/ead/src/ead.c", "package/system/ubus/Makefile", "main.c"]
    assert fixes.openwrt_projects(urls, [], paths) == ["ead", "luci", "ubus"]
