// SPDX-License-Identifier: MPL-2.0

//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -I${SRCDIR}/include
#define FUZEENGINE_CGO_PREAMBLE 1
#include <stdlib.h>
#include "fuzeengine.h"

// Go cannot call a C function pointer directly.
static void fuze_call_log(fuze_log_fn fn, void *context, int32_t level, const char *code) {
	if (fn != NULL) {
		fn(context, level, code);
	}
}
*/
import "C"

import "unsafe"

// cLogSink forwards fixed codes to the extension's callback. The code is a
// C string valid only during the call; it is freed when the callback returns.
// A NULL callback disables logging.
func cLogSink(context unsafe.Pointer, fn C.fuze_log_fn) logFunc {
	if fn == nil {
		return nil
	}
	return func(level int32, code string) {
		text := C.CString(code)
		C.fuze_call_log(fn, context, C.int32_t(level), text)
		C.free(unsafe.Pointer(text))
	}
}
