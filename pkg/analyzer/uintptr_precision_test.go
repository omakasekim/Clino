package analyzer

import "testing"

// Patterns taken from the Go standard library (internal/runtime/maps, internal/runtime/syscall,
// cmd/internal/osinfo) that are valid under the unsafe.Pointer rules but used to raise CLINO-001.
func TestUintptrIntegerOffsetsAndAddressesStayClean(t *testing.T) {
	cases := map[string]string{
		"integer offset variable (maps.group)": `package p
import "unsafe"
func f(data unsafe.Pointer, i uint64, size uintptr) unsafe.Pointer {
	offset := uintptr(i) * size
	return unsafe.Pointer(uintptr(data) + offset)
}`,
		"len-derived offset": `package p
import "unsafe"
func f(b []byte) unsafe.Pointer {
	n := uintptr(len(b)) - 1
	return unsafe.Pointer(uintptr(unsafe.Pointer(&b[0])) + n)
}`,
		"address of package-level uintptr": `package p
import "unsafe"
var _zero uintptr
func f() unsafe.Pointer { return unsafe.Pointer(&_zero) }`,
		"address of local uintptr": `package p
import "unsafe"
func f() uintptr {
	var u uintptr
	return uintptr(unsafe.Pointer(&u))
}`,
	}
	a := New(ModeStrict)
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if got := auditRules(t, a, src); len(got) != 0 {
				t.Fatalf("expected no findings, got %v", got)
			}
		})
	}
}

// The precision fix must not hide real round trips through a variable.
func TestUintptrPointerRoundTripsStillFlagged(t *testing.T) {
	cases := map[string]string{
		"pointer-derived offset base": `package p
import "unsafe"
func f(b []byte) unsafe.Pointer {
	base := uintptr(unsafe.Pointer(&b[0]))
	return unsafe.Pointer(base + 1)
}`,
		"pointer-derived arithmetic variable": `package p
import "unsafe"
func f(p *int) unsafe.Pointer {
	q := uintptr(unsafe.Pointer(p)) + 8
	return unsafe.Pointer(q)
}`,
		"unknown-typed conversion stays conservative": `package p
import "unsafe"
func f(p *int) unsafe.Pointer {
	u := uintptr(unsafe.Pointer(p))
	return unsafe.Pointer(u)
}`,
	}
	a := New(ModeStrict)
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if got := auditRules(t, a, src); !hasRule(got, RuleIllegalUintptrCast) {
				t.Fatalf("expected %s, got %v", RuleIllegalUintptrCast, got)
			}
		})
	}
}

func TestUintptrLaunderedThroughIntConversionStillFlagged(t *testing.T) {
	src := `package p
import "unsafe"
func f(p *int) unsafe.Pointer {
	q := uintptr(int(uintptr(unsafe.Pointer(p))))
	return unsafe.Pointer(q)
}`
	if got := auditRules(t, New(ModeStrict), src); !hasRule(got, RuleIllegalUintptrCast) {
		t.Fatalf("expected %s, got %v", RuleIllegalUintptrCast, got)
	}
}
