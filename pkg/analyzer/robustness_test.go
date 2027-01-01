package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const unsafeImport = "package p\nimport \"unsafe\"\n"
const cgoImport = "package p\nimport \"C\"\nimport (\n\"runtime/cgo\"\n\"unsafe\"\n)\nvar _ = unsafe.Pointer(nil)\n"

func rulesOf(vs []Violation) string {
	var ids []string
	for _, v := range vs {
		ids = append(ids, string(v.Rule[:9]))
	}
	return strings.Join(ids, " ")
}

func TestScopesAndEscapes(t *testing.T) {
	for _, tt := range []struct{ name, src, want string }{
		{"shadowed in an inner block", unsafeImport + `func f(p *int) { u := uintptr(unsafe.Pointer(p)); { u := p; _ = unsafe.Pointer(u) }; _ = u }`, ""},
		{"outer variable after a shadow", unsafeImport + `func f(p *int) { u := uintptr(unsafe.Pointer(p)); { u := p; _ = u }; _ = unsafe.Pointer(u) }`, "CLINO-001"},
		{"assigned in an inner block", unsafeImport + `func f(p *int, c bool) { var u uintptr; if c { u = uintptr(unsafe.Pointer(p)) }; _ = unsafe.Pointer(u) }`, "CLINO-001"},
		{"sibling blocks", unsafeImport + `func f(p *int) { { u := uintptr(unsafe.Pointer(p)); _ = u }; { u := p; _ = unsafe.Pointer(u) } }`, ""},
		{"parameter of a closure", unsafeImport + `func f(p *int) { u := uintptr(unsafe.Pointer(p)); g := func(u *int) { _ = unsafe.Pointer(u) }; g(p); _ = u }`, ""},
		{"captured by a closure", unsafeImport + `func f(p *int) { u := uintptr(unsafe.Pointer(p)); g := func() { _ = unsafe.Pointer(u) }; g() }`, "CLINO-001"},
		{"range value", unsafeImport + `func f(p *int, xs []*int) { u := uintptr(unsafe.Pointer(p)); for _, u := range xs { _ = unsafe.Pointer(u) }; _ = u }`, ""},
		{"field with the same name", unsafeImport + `type h struct{ u *int }; func f(p *int, x h) { u := uintptr(unsafe.Pointer(p)); _ = u; _ = unsafe.Pointer(x.u) }`, ""},
		{"index is not the value", unsafeImport + `func f(xs []*int, u uintptr) { _ = unsafe.Pointer(xs[u]) }`, ""},
		{"copy of a uintptr parameter", unsafeImport + `func f(a uintptr) { b := a + 8; _ = unsafe.Pointer(b) }`, "CLINO-001"},
		{"function that returns a pointer", unsafeImport + `func at(p *byte, n uintptr) *byte { return p }; func f(p *byte, n uintptr) { _ = unsafe.Pointer(at(p, n)) }`, ""},
		{"package variable declared below", unsafeImport + `func f() { _ = unsafe.Pointer(base) }; var base uintptr`, "CLINO-001"},
		{"offset from a short declaration", unsafeImport + `func f(p *int, xs []int) { n := len(xs); o := uintptr(n) * 8; _ = unsafe.Pointer(uintptr(unsafe.Pointer(p)) + o) }`, ""},
		{"offset from a loop index", unsafeImport + `func f(p *int, xs []int) { for i := range xs { o := uintptr(i) * 8; _ = unsafe.Pointer(uintptr(unsafe.Pointer(p)) + o) } }`, ""},
		{"address kept in an int", unsafeImport + `func f(p *int) { n := 0; n = int(uintptr(unsafe.Pointer(p))); u := uintptr(n); _ = unsafe.Pointer(u) }`, "CLINO-001"},
		{"handle never created", cgoImport + `func f() { var h cgo.Handle; _ = h.Value() }`, ""},
		{"handle leaked", cgoImport + `func f() { h := cgo.NewHandle(1); _ = h.Value() }`, "CLINO-008"},
		{"handle assigned to a declared variable leaked", cgoImport + `func f() { var h cgo.Handle; h = cgo.NewHandle(1); _ = h.Value() }`, "CLINO-008"},
		{"handle leaked in a block", cgoImport + `func f() { if true { h := cgo.NewHandle(1); _ = h.Value() }; h := cgo.NewHandle(2); h.Delete() }`, "CLINO-008"},
		{"handle stored in a struct", cgoImport + `type o struct{ h cgo.Handle }; func f() *o { h := cgo.NewHandle(1); x := &o{h: h}; return x }`, ""},
		{"handle stored in a package variable", cgoImport + `var g cgo.Handle; func f() { h := cgo.NewHandle(1); g = h }`, ""},
		{"handle sent on a channel", cgoImport + `func f(c chan cgo.Handle) { h := cgo.NewHandle(1); c <- h }`, ""},
	} {
		got, err := New(ModeStrict).AuditSource("x.go", []byte(tt.src))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if rulesOf(got) != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, rulesOf(got), tt.want)
		}
	}
}

func TestSuppressionComments(t *testing.T) {
	body := func(before, same string) string {
		return unsafeImport + "func f(u uintptr) {\n" + before + "\n_ = unsafe.Pointer(u) " + same + "\n}\n"
	}
	for _, tt := range []struct {
		name, src        string
		found, supressed int
	}{
		{"same line", body("", "// clino:ignore CLINO-001 -- reviewed"), 0, 1},
		{"line above", body("// clino:ignore CLINO-001 -- reviewed", ""), 0, 1},
		{"reason over two lines", body("// clino:ignore CLINO-001 -- reviewed,\n// see the design note", ""), 0, 1},
		{"block comment over two lines", body("/* clino:ignore CLINO-001 --\n reviewed */", ""), 0, 1},
		{"all rules", body("", "// clino:ignore"), 0, 1},
		{"other rule", body("", "// clino:ignore CLINO-002"), 1, 0},
		{"misspelt rule", body("", "// clino:ignore CLINO-01"), 1, 0},
		{"comment about the directive", body("", "// do not use clino:ignore here"), 1, 0},
		{"longer word", body("", "// clino:ignored"), 1, 0},
	} {
		rep, err := New(ModeStrict).AuditSourceReport("x.go", []byte(tt.src))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if len(rep.Violations) != tt.found || rep.Summary.Suppressed != tt.supressed {
			t.Errorf("%s: %d found, %d suppressed; want %d and %d", tt.name, len(rep.Violations), rep.Summary.Suppressed, tt.found, tt.supressed)
		}
	}
}

func TestLineDirectivesDoNotMoveFindings(t *testing.T) {
	src := unsafeImport + "//line gen.y:900\nfunc f(u uintptr) {\n_ = unsafe.Pointer(u)\n}\n"
	got, err := New(ModeStrict).AuditSource("x.go", []byte(src))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v, %v", got, err)
	}
	if got[0].Line != 5 || got[0].Snippet != "_ = unsafe.Pointer(u)" {
		t.Errorf("line %d, snippet %q", got[0].Line, got[0].Snippet)
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestTypesFromOtherFilesOfThePackage(t *testing.T) {
	call := "package p\nimport \"C\"\nimport \"unsafe\"\nfunc f(r *rec) { C.use(unsafe.Pointer(r)) }\n"
	dir := writeTree(t, map[string]string{
		"a/call.go": call, "a/types.go": "package p\ntype rec struct{ next *rec }\n",
		"b/call.go": call, "b/types.go": "package p\ntype rec struct{ n int }\n",
		"b/ext_test.go": "package p_test\ntype rec struct{ next *rec }\n",
	})
	got, err := New(ModeStrict).AuditDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rulesOf(got) != "CLINO-002" || filepath.Base(filepath.Dir(got[0].File)) != "a" {
		t.Errorf("got %v, want one CLINO-002 in a", got)
	}
}

func TestBrokenFileDoesNotHideTheOthers(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"bad.go": "package p\nfunc {", "good.go": unsafeImport + "func f(u uintptr) { _ = unsafe.Pointer(u) }\n",
	})
	if err := os.Symlink("nowhere", filepath.Join(dir, ".#good.go")); err != nil {
		t.Fatal(err)
	}
	rep, err := New(ModeStrict).AuditDirectoryReport(dir)
	if err == nil || rep == nil || len(rep.Failures) != 1 || len(rep.Violations) != 1 || rep.Summary.FilesScanned != 1 {
		t.Fatalf("report %+v, error %v", rep, err)
	}
	if _, err := New(ModeStrict).AuditDirectory(dir); err == nil {
		t.Error("AuditDirectory hid the broken file")
	}
}

func TestSymlinkedRootIsAudited(t *testing.T) {
	dir := writeTree(t, map[string]string{"x.go": unsafeImport + "func f(u uintptr) { _ = unsafe.Pointer(u) }\n"})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	rep, err := New(ModeStrict).AuditDirectoryReport(link)
	if err != nil || rep.Summary.FilesScanned != 1 || len(rep.Violations) != 1 {
		t.Errorf("%+v, %v", rep, err)
	}
}

func TestSameLineFindingsAreStable(t *testing.T) {
	src := cgoImport + `func f() { a, b, c := cgo.NewHandle(1), cgo.NewHandle(2), cgo.NewHandle(3); _, _, _ = a.Value(), b.Value(), c.Value() }`
	first := ""
	for i := 0; i < 50; i++ {
		got, err := New(ModeStrict).AuditSource("x.go", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if s := fmt.Sprint(got); first == "" {
			first = s
		} else if s != first {
			t.Fatalf("run %d differs:\n%s\n%s", i, first, s)
		}
	}
}

// FuzzAuditSource requires that any file the Go parser accepts is audited without
// a panic, with the same result each time, and with positions inside the file.
func FuzzAuditSource(f *testing.F) {
	f.Add([]byte(cgoImport + `type r struct{ n *r }; func f(p *r, u uintptr) { h := cgo.NewHandle(p); C.reg(unsafe.Pointer(p), C.uintptr_t(h)); q := (*[1 << 30]byte)(unsafe.Pointer(u - 8)); _ = q }`))
	f.Add([]byte(unsafeImport + `import "reflect"; func f(s string) { h := (*reflect.StringHeader)(unsafe.Pointer(&s)); for i := range s { switch u := h.Data + uintptr(i); { case u > 0: _ = unsafe.Pointer(u) } } }`))
	f.Add([]byte("package p\n// clino:ignore CLINO-001, x -- y\n//line a:7\nvar a, b = f()\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		a := New(ModeStrict)
		got, err := a.AuditSource("x.go", src)
		if err != nil {
			return
		}
		lines := strings.Count(string(src), "\n") + 1
		for _, v := range got {
			if v.Line < 1 || v.Line > lines || v.Column < 1 {
				t.Fatalf("position outside the file: %+v", v)
			}
		}
		again, err := a.AuditSource("x.go", src)
		if err != nil || fmt.Sprint(again) != fmt.Sprint(got) {
			t.Fatalf("second run differs: %v, %v, %v", got, again, err)
		}
	})
}

// In sorted order p/sub/x.go stands between p/a.go and p/z.go, which split the
// package in two.
func TestSubdirectoryDoesNotSplitPackage(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"a.go":     "package p\nimport \"C\"\nimport \"unsafe\"\nfunc f(t T) { C.take(unsafe.Pointer(&t)) }\n",
		"sub/x.go": "package sub\n",
		"z.go":     "package p\ntype T struct{ s []byte }\n",
	})
	v, err := New(ModeStrict).AuditDirectory(dir)
	if err != nil || len(v) != 1 || v[0].Rule != RuleCGoInternalPointer {
		t.Fatalf("got %v %v, want one %s", v, err, RuleCGoInternalPointer)
	}
}
