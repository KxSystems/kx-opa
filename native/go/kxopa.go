// Layer A — the C-ABI surface of the kx.opa native binding. ABI 1.0.0.
//
// Every exported function takes/returns NUL-terminated UTF-8 JSON char*.
// Each returned char* is malloc'd (C.CString) and MUST be released by the
// caller (the C binary module) via kxopa_free after copying into a K. No Go
// pointer ever escapes to C; no K is ever touched here (that is the C layer's
// job).
//
// The exported functions live in this cgo file; all real logic is in the
// plain-Go files (registry.go / decide.go / partial.go / envelope.go) so the
// engine is unit-testable without the cgo build.
package main

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

//export kxopa_abi_version
func kxopa_abi_version() *C.char { return C.CString(abiVersion) }

//export kxopa_init
func kxopa_init(cfg *C.char) *C.char {
	return C.CString(toJSON(eng.doInit(C.GoString(cfg))))
}

//export kxopa_reload
func kxopa_reload(cfg *C.char) *C.char {
	return C.CString(toJSON(eng.doReload(C.GoString(cfg))))
}

//export kxopa_set_data
func kxopa_set_data(path, doc *C.char) *C.char {
	return C.CString(toJSON(eng.doSetData(C.GoString(path), C.GoString(doc))))
}

//export kxopa_decide
func kxopa_decide(query, input *C.char) *C.char {
	return C.CString(toJSON(eng.doDecide(C.GoString(query), C.GoString(input))))
}

//export kxopa_query
func kxopa_query(query, input *C.char) *C.char {
	return C.CString(toJSON(eng.doQuery(C.GoString(query), C.GoString(input))))
}

//export kxopa_partial
func kxopa_partial(query, unknowns, input *C.char) *C.char {
	return C.CString(toJSON(eng.doPartial(C.GoString(query), C.GoString(unknowns), C.GoString(input))))
}

//export kxopa_health
func kxopa_health() *C.char {
	return C.CString(toJSON(eng.doHealth()))
}

//export kxopa_free
func kxopa_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
