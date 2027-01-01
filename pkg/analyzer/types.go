package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
)

// maxTypeDepth bounds lookups through nested expressions and type declarations.
const maxTypeDepth = 32

var (
	uintptrType = &ast.Ident{Name: "uintptr"}
	builtinType = map[string]bool{
		"bool": true, "string": true, "uintptr": true, "byte": true, "rune": true,
		"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
		"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
		"float32": true, "float64": true, "complex64": true, "complex128": true,
		"any": true, "error": true,
	}
)

// declaredType returns the type declared under name in the package, or nil.
func (fc *fileContext) declaredType(name string) ast.Expr {
	if st, ok := fc.structTypes[name]; ok {
		return st
	}
	if t, ok := fc.typeAliases[name]; ok {
		return t
	}
	if fc.pkg.variants[name] {
		return nil
	}
	if st, ok := fc.pkg.structs[name]; ok {
		return st
	}
	if t, ok := fc.pkg.others[name]; ok {
		return t
	}
	return nil
}

// underlying follows the type names declared in the package.
func (fc *fileContext) underlying(t ast.Expr) ast.Expr {
	for i := 0; i < maxTypeDepth; i++ {
		switch e := unwrapParen(t).(type) {
		case *ast.Ident:
			next := fc.declaredType(e.Name)
			if next == nil {
				return e
			}
			t = next
		case *ast.IndexExpr: // a generic type with its argument
			t = e.X
		case *ast.IndexListExpr:
			t = e.X
		default:
			return e
		}
	}
	return nil
}

func (fc *fileContext) isUintptrType(t ast.Expr) bool {
	if t == nil {
		return false
	}
	ident, ok := fc.underlying(t).(*ast.Ident)
	return ok && ident.Name == "uintptr"
}

// deref returns the type t points to, or t itself.
func (fc *fileContext) deref(t ast.Expr) ast.Expr {
	if t == nil {
		return nil
	}
	if star, ok := fc.underlying(t).(*ast.StarExpr); ok {
		return star.X
	}
	return t
}

// typeOf returns the type of expr as far as the package's own declarations tell,
// or nil. Imported packages are not looked at.
func (fc *fileContext) typeOf(s *funcScope, expr ast.Expr) ast.Expr {
	return fc.typeOfDepth(s, expr, 0)
}

func (fc *fileContext) typeOfDepth(s *funcScope, expr ast.Expr, depth int) ast.Expr {
	if expr == nil || depth > maxTypeDepth {
		return nil
	}
	sub := func(e ast.Expr) ast.Expr { return fc.typeOfDepth(s, e, depth+1) }
	switch e := unwrapParen(expr).(type) {
	case *ast.Ident:
		d, key := s.resolve(e.Name)
		if t := d.varTypes[key]; t != nil {
			return t
		}
		if d.parent == nil {
			return fc.pkg.vars[e.Name]
		}
	case *ast.SelectorExpr:
		if t := sub(e.X); t != nil {
			return fc.fieldType(t, e.Sel.Name, 0)
		}
	case *ast.IndexExpr:
		if t := sub(e.X); t != nil {
			switch u := fc.underlying(fc.deref(t)).(type) {
			case *ast.ArrayType:
				return u.Elt
			case *ast.MapType:
				return u.Value
			}
		}
	case *ast.SliceExpr:
		if t := sub(e.X); t != nil {
			if arr, ok := fc.underlying(fc.deref(t)).(*ast.ArrayType); ok {
				return &ast.ArrayType{Elt: arr.Elt}
			}
			return t
		}
	case *ast.StarExpr:
		if t := sub(e.X); t != nil {
			if star, ok := fc.underlying(t).(*ast.StarExpr); ok {
				return star.X
			}
		}
	case *ast.UnaryExpr:
		t := sub(e.X)
		if t == nil {
			return nil
		}
		switch e.Op {
		case token.AND:
			return &ast.StarExpr{X: t}
		case token.ARROW:
			if ch, ok := fc.underlying(t).(*ast.ChanType); ok {
				return ch.Value
			}
		case token.ADD, token.SUB, token.XOR:
			return t
		}
	case *ast.BinaryExpr:
		switch e.Op {
		case token.SHL, token.SHR:
			return sub(e.X)
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.AND, token.OR, token.XOR, token.AND_NOT:
			if t := sub(e.X); t != nil {
				return t
			}
			return sub(e.Y) // the other operand is a constant or unknown
		}
	case *ast.CompositeLit:
		return e.Type
	case *ast.TypeAssertExpr:
		return e.Type
	case *ast.FuncLit:
		return e.Type
	case *ast.CallExpr:
		return fc.resultType(s, e, 0, depth)
	}
	return nil
}

// fieldType finds a field of struct type t (or of what t points to), also
// through embedded structs of the package.
func (fc *fileContext) fieldType(t ast.Expr, name string, depth int) ast.Expr {
	st, ok := fc.underlying(fc.deref(t)).(*ast.StructType)
	if !ok || st.Fields == nil || depth > 4 {
		return nil
	}
	for _, f := range st.Fields.List {
		for _, n := range f.Names {
			if n.Name == name {
				return f.Type
			}
		}
		if len(f.Names) == 0 && typeName(f.Type) == name {
			return f.Type
		}
	}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			if found := fc.fieldType(f.Type, name, depth+1); found != nil {
				return found
			}
		}
	}
	return nil
}

// typeName returns the name of a (pointer to a) named type, or "".
func typeName(t ast.Expr) string {
	return formatRecvType(unwrapParen(t))
}

// resultType returns the type of result i of a call or conversion.
func (fc *fileContext) resultType(s *funcScope, call *ast.CallExpr, i, depth int) ast.Expr {
	switch fn := unwrapParen(call.Fun).(type) {
	case *ast.StarExpr, *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		return fn.(ast.Expr) // a conversion
	case *ast.Ident:
		if d, key := s.resolve(fn.Name); d.parent != nil || d.varTypes[key] != nil {
			// A local variable of this name hides the function or type.
			return fc.signatureResult(d.varTypes[key], i)
		}
		if ft, ok := fc.pkg.funcs[fn.Name]; ok {
			return fc.signatureResult(ft, i)
		}
		if fc.declaredType(fn.Name) != nil || builtinType[fn.Name] {
			return fn
		}
		if len(call.Args) > 0 {
			switch fn.Name {
			case "new":
				return &ast.StarExpr{X: call.Args[0]}
			case "make":
				return call.Args[0]
			case "append":
				return fc.typeOfDepth(s, call.Args[0], depth+1)
			}
		}
	case *ast.SelectorExpr:
		if fc.isUnsafeFunc(call, "Sizeof") || fc.isUnsafeFunc(call, "Offsetof") || fc.isUnsafeFunc(call, "Alignof") {
			return uintptrType
		}
		recv := fc.typeOfDepth(s, fn.X, depth+1)
		if recv == nil {
			return nil
		}
		if ft, ok := fc.pkg.funcs[typeName(recv)+"."+fn.Sel.Name]; ok {
			return fc.signatureResult(ft, i)
		}
		return fc.signatureResult(fc.fieldType(recv, fn.Sel.Name, 0), i) // a func field
	case *ast.FuncLit:
		return fc.signatureResult(fn.Type, i)
	}
	return nil
}

func (fc *fileContext) signatureResult(t ast.Expr, i int) ast.Expr {
	if t == nil {
		return nil
	}
	ft, ok := fc.underlying(t).(*ast.FuncType)
	if !ok || ft.Results == nil {
		return nil
	}
	for _, f := range ft.Results.List {
		if n := max(len(f.Names), 1); i < n {
			return f.Type
		} else {
			i -= n
		}
	}
	return nil
}

// recordInferredType notes the type of a variable that rhs (or its result i)
// initializes.
func (fc *fileContext) recordInferredType(s, d *funcScope, key string, rhs ast.Expr, i int, define bool) {
	if !define && d.varTypes[key] != nil {
		return
	}
	var t ast.Expr
	if call, ok := unwrapParen(rhs).(*ast.CallExpr); ok {
		t = fc.resultType(s, call, i, 0)
		if _, ok := unwrapParen(call.Fun).(*ast.StarExpr); ok {
			d.castPtrVars[key] = true
		}
	} else if i == 0 {
		t = fc.typeOf(s, rhs)
		if ident, ok := unwrapParen(rhs).(*ast.Ident); ok {
			from, fromKey := s.resolve(ident.Name)
			d.castPtrVars[key] = from.castPtrVars[fromKey]
		}
	}
	if t != nil {
		d.varTypes[key] = t
	}
}

// pointeeWithGoPointers describes pointer argument arg if the memory it points
// to is declared to hold Go pointers. A pointer made by a conversion may point
// to C memory and is left alone.
func (fc *fileContext) pointeeWithGoPointers(s *funcScope, arg ast.Expr) (string, bool) {
	arg = unwrapParen(arg)
	what := "a Go pointer"
	switch e := arg.(type) {
	case *ast.UnaryExpr:
		if e.Op != token.AND || s.isCAlloc(extractRootIdentName(e.X)) {
			return "", false
		}
		what = "the address of a field or element"
	case *ast.Ident:
		d, key := s.resolve(e.Name)
		if d.castPtrVars[key] || s.isCAlloc(e.Name) {
			return "", false
		}
		what = fmt.Sprintf("Go pointer %q", e.Name)
	case *ast.CallExpr:
		if _, ok := unwrapParen(e.Fun).(*ast.StarExpr); ok {
			return "", false
		}
		if fc.isUnsafeSliceDataCall(e) && len(e.Args) == 1 {
			if t := fc.typeOf(s, e.Args[0]); t != nil {
				if arr, ok := fc.underlying(t).(*ast.ArrayType); ok && fc.typeContainsGoPointer(arr.Elt, nil) {
					return "passing unsafe.SliceData of a slice whose element type contains Go pointers", true
				}
			}
			return "", false
		}
	}
	t := fc.typeOf(s, arg)
	if t == nil {
		return "", false
	}
	star, ok := fc.underlying(t).(*ast.StarExpr)
	if !ok || fc.isCTypeExpr(star.X) || !fc.typeContainsGoPointer(star.X, nil) {
		return "", false
	}
	return fmt.Sprintf("passing %s to memory whose type contains nested Go pointers", what), true
}
