// SPDX-License-Identifier: MPL-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The extension compiles against include/fuzeengine.h while cgo derives its
// own prototypes from the //export functions. These tests keep the two, and
// the constants, in step on any host (api_darwin.go is parsed, not built).

var cTypes = map[string]string{
	"C.int32_t": "int32_t", "C.uint32_t": "uint32_t", "C.size_t": "size_t",
	"*C.uint8_t": "uint8_t *", "*C.uint16_t": "uint16_t *", "*C.char": "char *",
	"unsafe.Pointer": "void *", "C.fuze_log_fn": "fuze_log_fn",
	"*C.fuze_tunnel_status": "fuze_tunnel_status *",
}

func goTypeName(t *testing.T, expr ast.Expr) string {
	t.Helper()
	switch e := expr.(type) {
	case *ast.StarExpr:
		return "*" + goTypeName(t, e.X)
	case *ast.SelectorExpr:
		return e.X.(*ast.Ident).Name + "." + e.Sel.Name
	}
	t.Fatalf("unexpected exported type %T", expr)
	return ""
}

// normalizeC drops qualifiers and the parameter name: "const uint8_t
// *profile" becomes "uint8_t *".
func normalizeC(declaration string, named bool) string {
	fields := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(declaration, "*", " * "), "const ", " "))
	if named && len(fields) > 1 && fields[len(fields)-1] != "*" {
		fields = fields[:len(fields)-1]
	}
	return strings.Join(fields, " ")
}

func exportedSignatures(t *testing.T) (map[string]string, *ast.File) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "api_darwin.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	signatures := map[string]string{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Doc == nil || !slices.ContainsFunc(fn.Doc.List, func(c *ast.Comment) bool {
			return c.Text == "//export "+fn.Name.Name
		}) {
			continue
		}
		var params []string
		for _, field := range fn.Type.Params.List {
			for range max(1, len(field.Names)) {
				params = append(params, cTypes[goTypeName(t, field.Type)])
			}
		}
		result := "void"
		if fn.Type.Results != nil {
			result = cTypes[goTypeName(t, fn.Type.Results.List[0].Type)]
		}
		if len(params) == 0 {
			params = []string{"void"}
		}
		if slices.Contains(params, "") || result == "" {
			t.Fatalf("%s uses a type without a C equivalent", fn.Name.Name)
		}
		signatures[fn.Name.Name] = result + " " + fn.Name.Name + "(" + strings.Join(params, ", ") + ")"
	}
	return signatures, file
}

func readHeader(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("include/fuzeengine.h")
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`//[^\n]*`).ReplaceAllString(string(data), "")
}

func TestHeaderPrototypesMatchTheExports(t *testing.T) {
	header := readHeader(t)
	const guard = "#ifndef FUZEENGINE_CGO_PREAMBLE"
	start := strings.Index(header, guard)
	if start < 0 {
		t.Fatal("the prototypes are not guarded for the cgo preamble")
	}
	start += len(guard)
	end := start + strings.Index(header[start:], "#endif")
	if end < start || strings.Contains(header[start:end], "#if") || strings.Contains(header[end+1:], "fuze_set_logger(") {
		t.Fatal("unexpected layout of the guarded prototypes")
	}
	declared := map[string]string{}
	prototype := regexp.MustCompile(`(?s)([A-Za-z_][\w\s\*]*?)\b(fuze_\w+)\s*\(([^)]*)\)\s*;`)
	for _, match := range prototype.FindAllStringSubmatch(header[start:end], -1) {
		var params []string
		for param := range strings.SplitSeq(match[3], ",") {
			params = append(params, normalizeC(param, strings.TrimSpace(param) != "void"))
		}
		declared[match[2]] = normalizeC(match[1], false) + " " + match[2] + "(" + strings.Join(params, ", ") + ")"
	}
	exported, _ := exportedSignatures(t)
	if len(exported) != 25 {
		t.Fatalf("expected 25 exports, found %d", len(exported))
	}
	if !maps.Equal(declared, exported) {
		for name, signature := range exported {
			if declared[name] != signature {
				t.Errorf("export %s\n header: %q\n go:     %q", name, declared[name], signature)
			}
		}
		for name := range declared {
			if _, ok := exported[name]; !ok {
				t.Errorf("header declares %s, which is not exported", name)
			}
		}
	}
	if !strings.Contains(header, "typedef void (*fuze_log_fn)(void *context, int32_t level, const char *code);") {
		t.Fatal("unexpected log callback type")
	}
}

func TestHeaderConstantsMatchTheEngine(t *testing.T) {
	expected := map[string]int32{
		"FUZE_OK": codeOK, "FUZE_E_INVALID_CONFIG": codeInvalidConfig, "FUZE_E_ENGINE_CONFIG": codeEngineConfig,
		"FUZE_E_TUN": codeTun, "FUZE_E_ENGINE_START": codeEngineStart, "FUZE_E_ENGINE_STOPPED": codeEngineStopped,
		"FUZE_E_ENGINE_STATS": codeEngineStats, "FUZE_E_NETWORK": codeNetwork, "FUZE_E_BUSY": codeBusy,
		"FUZE_E_UNKNOWN_HANDLE": codeUnknownHandle, "FUZE_E_EXHAUSTED": codeExhausted,
		"FUZE_SPLIT_FAILED": splitFailed, "FUZE_SPLIT_ROUTED": splitRouted, "FUZE_SPLIT_UNCHANGED": splitUnchanged,
		"FUZE_LOG_DEBUG": logDebug, "FUZE_LOG_INFO": logInfo, "FUZE_LOG_WARN": logWarn, "FUZE_LOG_ERROR": logError,
	}
	defined := map[string]int32{}
	for _, match := range regexp.MustCompile(`#define (FUZE_\w+) \(?(-?\d+)\)?`).FindAllStringSubmatch(readHeader(t), -1) {
		value, err := strconv.ParseInt(match[2], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		defined[match[1]] = int32(value)
	}
	if !maps.Equal(defined, expected) {
		t.Fatalf("header constants %v, want %v", defined, expected)
	}
	if len(codeNames) != len(expected)-8 {
		t.Fatal("a return code has no diagnostic name")
	}
}

func TestHeaderStatusMatchesTheExport(t *testing.T) {
	header := readHeader(t)
	body := regexp.MustCompile(`(?s)typedef struct \{(.*?)\} fuze_tunnel_status;`).FindStringSubmatch(header)
	if body == nil {
		t.Fatal("fuze_tunnel_status not found")
	}
	var fields []string
	for line := range strings.SplitSeq(body[1], ";") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			fields = append(fields, line)
		}
	}
	want := []string{"int64_t last_handshake_unix_sec", "uint64_t rx_bytes", "uint64_t tx_bytes",
		"int32_t probe_passed", "int32_t stopped_code", "uint64_t refused_sends", "uint32_t last_handshake_nsec",
		"uint64_t received_ip_packets"}
	if !slices.Equal(fields, want) {
		t.Fatalf("status fields %q", fields)
	}
	_, file := exportedSignatures(t)
	assigned := map[string]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		if assign, ok := node.(*ast.AssignStmt); ok {
			if selector, ok := assign.Lhs[0].(*ast.SelectorExpr); ok {
				if ident, ok := selector.X.(*ast.Ident); ok && ident.Name == "out" {
					assigned[selector.Sel.Name] = true
				}
			}
		}
		return true
	})
	for _, field := range want {
		if name := strings.Fields(field)[1]; !assigned[name] {
			t.Errorf("fuze_tunnel_status_get does not write %s", name)
		}
	}
}
