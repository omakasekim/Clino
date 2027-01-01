package analyzer

import "testing"

// go vet reports every one of the bad lines; Clino knew only uintptr variables.
func TestStoredUintptrValuesAreFlagged(t *testing.T) {
	const decls = `package p
import "unsafe"
type stack struct{ lo, hi uintptr }
type g struct {
	stack
	sched stack
	regs  [4]uintptr
	next  *g
}
type gref uintptr
func (gp *g) base() uintptr { return gp.lo }
func addr() uintptr { return 0 }
func two() (int, uintptr) { return 0, 0 }
func use(...any) {}
`
	for _, c := range []struct {
		name, body string
		bad        bool
	}{
		{"field", "func f(gp *g) { use(unsafe.Pointer(gp.sched.hi)) }", true},
		{"promoted field", "func f(gp *g) { use(unsafe.Pointer(gp.next.lo + 8)) }", true},
		{"array element", "func f(gp *g, i int) { use(unsafe.Pointer(gp.regs[i])) }", true},
		{"map element", "func f(m map[string]uintptr) { use(unsafe.Pointer(m[``])) }", true},
		{"slice element in a loop", "func f(l []uintptr) { for _, u := range l { use(unsafe.Pointer(u)) } }", true},
		{"function result", "func f() { use(unsafe.Pointer(addr())) }", true},
		{"second result", "func f() { _, u := two(); use(unsafe.Pointer(u)) }", true},
		{"method result", "func f(gp *g) { use(unsafe.Pointer(gp.base())) }", true},
		{"named uintptr type", "func (r gref) ptr() *g { return (*g)(unsafe.Pointer(r)) }", true},
		{"dereferenced *uintptr", "func f(p *uintptr) { use(unsafe.Pointer(*p)) }", true},
		{"address of a uintptr field", "func f(gp *g) { use(unsafe.Pointer(&gp.sched.hi)) }", false},
		{"pointer field", "func f(gp *g) { use(unsafe.Pointer(gp.next)) }", false},
		{"field as an offset", "func f(gp *g, s stack) { use(unsafe.Pointer(uintptr(unsafe.Pointer(gp)) + s.lo)) }", false},
		{"first result", "func f() { n, _ := two(); use(n) }", false},
		{"hidden by a local", "func f(gp *g) { addr := func() *g { return gp }; use(unsafe.Pointer(addr())) }", false},
	} {
		got := auditRules(t, New(ModeStrict), decls+c.body+"\n")
		if (len(got) > 0) != c.bad {
			t.Errorf("%s: findings %v, want some: %v", c.name, got, c.bad)
		}
	}
}

// With live values in the fields, cgocheck panics on each bad form at run time
// ("Go pointer to unpinned Go pointer").
func TestCGoPointeeTypes(t *testing.T) {
	const decls = `package p
/*
#include <stdlib.h>
struct node { void *p; int v; };
static void take(void *p) {}
*/
import "C"
import "unsafe"
type inner struct{ next *int }
type T struct {
	n  int32
	in inner
	fl [4]int32
	ps []*int
	b  []byte
}
type names []string
func newT() *T { return nil }
func pair() (*T, error) { return nil, nil }
func (t *T) inn() *inner { return &t.in }
`
	for _, c := range []struct {
		body string
		bad  bool
	}{
		{"t := newT(); C.take(unsafe.Pointer(t))", true},
		{"t, _ := pair(); C.take(unsafe.Pointer(t))", true},
		{"t := newT(); p := unsafe.Pointer(t); C.take(p)", true},
		{"t := newT(); C.take(unsafe.Pointer(&t.in))", true},
		{"t := newT(); C.take(unsafe.Pointer(&(*t).in))", true},
		{"t := newT(); C.take(unsafe.Pointer(t.inn()))", true},
		{"t := newT(); C.take(unsafe.Pointer(&t.ps[0]))", true},
		{"t := newT(); ps := t.ps; C.take(unsafe.Pointer(&ps[0]))", true},
		{"t := new(T); C.take(unsafe.Pointer(&t.in.next))", true},
		{"a := [3]*int{}; C.take(unsafe.Pointer(&a[0]))", true},
		{"p := []*int{nil}; C.take(unsafe.Pointer(unsafe.SliceData(p)))", true},
		{"n := names{``}; C.take(unsafe.Pointer(&n[0]))", true},
		{"b := append([]*int(nil), nil); C.take(unsafe.Pointer(&b[0]))", true},
		{"for _, t := range []*T{newT()} { C.take(unsafe.Pointer(t)) }", true},
		{"m := map[string]*T{}; C.take(unsafe.Pointer(m[``]))", true},
		{"var i any = newT(); C.take(unsafe.Pointer(i.(*T)))", true},
		{"t := newT(); C.take(unsafe.Pointer(&t.n))", false},
		{"t := newT(); C.take(unsafe.Pointer(&t.fl[0]))", false},
		{"t := newT(); C.take(unsafe.Pointer(&t.b[0]))", false},
		{"n := (*C.struct_node)(C.malloc(C.sizeof_struct_node)); C.take(unsafe.Pointer(n))", false},
		{"t := (*T)(unsafe.Pointer(C.malloc(64))); C.take(unsafe.Pointer(t))", false}, // C memory
	} {
		got := auditRules(t, New(ModeStrict), decls+"func f() { "+c.body+" }\n")
		if hasRule(got, RuleCGoInternalPointer) != c.bad {
			t.Errorf("%s: findings %v, want CLINO-002: %v", c.body, got, c.bad)
		}
	}
}

// A type declared differently for two systems says nothing about a third file.
func TestTypesWithBuildVariantsAreNotGuessed(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"a_linux.go":   "package p\ntype st struct{ sp *byte }\n",
		"a_windows.go": "package p\ntype st struct{ sp uintptr }\n",
		"b.go":         "package p\nimport \"unsafe\"\nfunc f(s st) unsafe.Pointer { return unsafe.Pointer(s.sp) }\n",
	})
	if v, err := New(ModeStrict).AuditDirectory(dir); err != nil || len(v) != 0 {
		t.Fatalf("got %v %v", v, err)
	}
}
