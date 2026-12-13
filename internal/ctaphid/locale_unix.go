//go:build !windows

package ctaphid

/*
#include <locale.h>
#include <stddef.h>
static void set_utf8_ctype(void) {
	if (setlocale(LC_CTYPE, "en_US.UTF-8") == NULL) setlocale(LC_CTYPE, "C.UTF-8");
}
*/
import "C"

// hidapi device strings are wchar_t; go-hid converts them with wcstombs, which
// fails on non-ASCII text under the default "C" locale (GUI apps have no LANG).
func setUTF8Locale() { C.set_utf8_ctype() }
