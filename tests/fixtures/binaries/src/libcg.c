/* FirmSift binary analysis fixture: a shared library with known exports.
 *
 *   cg_entry -> helper        export calling an internal (static) function
 *   cg_entry -> strcpy, strlen imports from libc
 *   cg_unused_export          exported, called by nobody in this library (still an entry point)
 */
#include <string.h>

__attribute__((noinline)) static int helper(int x) { return x * 3 + 1; }

int cg_entry(char *dst, const char *src) {
    strcpy(dst + strlen(dst), src);
    return helper((int)strlen(dst));
}

int cg_unused_export(int x) { return x + 42; }
