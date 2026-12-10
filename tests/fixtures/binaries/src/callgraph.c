/* FirmSift binary analysis fixture: a program whose call graph is known by construction.
 *
 *   main -> a -> b            direct calls
 *   main -> table[i](..)      one indirect call site; table = {d, e}, so d and e are
 *                             address-taken and reachable only through the indirect call
 *   c                         defined, kept (used attribute), never referenced: unreachable
 *   main -> cg_entry          import from libcg.so
 *   main -> printf, strcpy    imports from libc
 *
 * Built by build.sh (zig cc -target mips-linux-musleabi, soft float like OpenWrt). Not firmware: our own code.
 */
#include <stdio.h>
#include <string.h>

int cg_entry(char *dst, const char *src);

__attribute__((noinline)) static int b(int x) { return x * 2 + 5; }

__attribute__((noinline)) static int a(int x) { return b(x) + 1; }

__attribute__((noinline, used)) int c(int x) { return x - 7; }

__attribute__((noinline)) static int d(int x) { return x ^ 0x5a; }

__attribute__((noinline)) static int e(int x) { return x | 0x100; }

static int (*const table[2])(int) = {d, e};

int main(int argc, char **argv) {
    char buf[64];
    int r = a(argc);
    r += table[argc & 1](r);
    strcpy(buf, argc > 1 ? argv[1] : "firmsift");
    r += cg_entry(buf, "x");
    printf("%s %d\n", buf, r);
    return 0;
}
