package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

const oversizedFakeArrayThreshold int64 = 1 << 20 // 1,048,576 elements

type dedupKey struct {
	line int
	rule RuleID
}

type fileContext struct {
	fset                *token.FileSet
	filename            string
	lines               []string
	hasCGo              bool
	hasExportDirective  bool
	unsafePkgs          map[string]bool
	reflectPkgs         map[string]bool
	runtimePkgs         map[string]bool
	cgoPkgs             map[string]bool
	structTypes         map[string]*ast.StructType
	typeAliases         map[string]ast.Expr
	suppressions        map[int]map[RuleID]bool
	emitted             map[dedupKey]bool
	handledReflectNodes map[ast.Node]bool
	violations          []Violation
	suppressed          []Violation
	pkg                 *packageTypes // types declared in any file of the package
}

type sliceHeaderInfo struct {
	pos               token.Pos
	isString          bool
	fromLocalDecl     bool
	convertedToUnsafe bool
	alreadyReported   bool
}

type pinnerState struct {
	name          string
	pinned        bool
	pinPos        token.Pos
	unpinned      bool
	escaped       bool
	pinnedTargets map[string]bool
}

type handleState struct {
	name      string
	created   bool // NewHandle was called; a declared variable alone holds no handle
	createPos token.Pos
	deleted   bool
	escaped   bool
}

type funcScope struct {
	parent              *funcScope
	funcName            string
	taintedUintptr      map[string]string
	anyUintptr          map[string]bool
	unsafePtrVars       map[string]bool
	goPtrVars           map[string]bool
	containsGoPtrs      map[string]bool
	pointsToNestedGoPtr map[string]bool
	cAllocVars          map[string]bool
	sliceVars           map[string]ast.Expr
	stringVars          map[string]bool
	reflectValVars      map[string]bool
	sliceHeaderVars     map[string]*sliceHeaderInfo
	sliceHeaderPtrVars  map[string]bool
	pinnerVars          map[string]*pinnerState
	cgoHandleVars       map[string]*handleState
	frames              []map[string]string // block scopes, innermost last: name -> key in the maps above
	declared            map[string]int      // how many variables of a name this function declared so far
	funcVars            map[string]bool
	intVars             map[string]bool
	varTypes            map[string]ast.Expr
	castPtrVars         map[string]bool // pointers made by a conversion; they may point to C memory
}

func newFuncScope(parent *funcScope, name string) *funcScope {
	return &funcScope{
		parent:              parent,
		funcName:            name,
		taintedUintptr:      make(map[string]string),
		anyUintptr:          make(map[string]bool),
		unsafePtrVars:       make(map[string]bool),
		goPtrVars:           make(map[string]bool),
		containsGoPtrs:      make(map[string]bool),
		pointsToNestedGoPtr: make(map[string]bool),
		cAllocVars:          make(map[string]bool),
		sliceVars:           make(map[string]ast.Expr),
		stringVars:          make(map[string]bool),
		reflectValVars:      make(map[string]bool),
		sliceHeaderVars:     make(map[string]*sliceHeaderInfo),
		sliceHeaderPtrVars:  make(map[string]bool),
		pinnerVars:          make(map[string]*pinnerState),
		cgoHandleVars:       make(map[string]*handleState),
		frames:              make([]map[string]string, 1),
		declared:            make(map[string]int),
		funcVars:            make(map[string]bool),
		intVars:             make(map[string]bool),
		varTypes:            make(map[string]ast.Expr),
		castPtrVars:         make(map[string]bool),
	}
}

// resolve finds the variable a name refers to: the innermost declaration in this
// function or the functions around it, else a package variable. It returns the
// scope that holds what is known about the variable and its key there.
func (s *funcScope) resolve(name string) (*funcScope, string) {
	for cur := s; ; cur = cur.parent {
		for i := len(cur.frames) - 1; i >= 0; i-- {
			if key, ok := cur.frames[i][name]; ok {
				return cur, key
			}
		}
		if cur.parent == nil {
			return cur, name
		}
	}
}

func (s *funcScope) pushBlock() { s.frames = append(s.frames, nil) }
func (s *funcScope) popBlock()  { s.frames = s.frames[:len(s.frames)-1] }

// newKey reserves a key for a variable that bind makes visible.
func (s *funcScope) newKey(name string) string {
	s.declared[name]++
	if n := s.declared[name]; n > 1 {
		return name + "#" + strconv.Itoa(n)
	}
	return name
}

func (s *funcScope) bind(name, key string) {
	top := len(s.frames) - 1
	if s.frames[top] == nil {
		s.frames[top] = make(map[string]string)
	}
	s.frames[top][name] = key
}

func (s *funcScope) inCurrentBlock(name string) bool {
	_, ok := s.frames[len(s.frames)-1][name]
	return ok
}

func (s *funcScope) lookupTaintedUintptr(name string) (string, bool) {
	d, key := s.resolve(name)
	reason, ok := d.taintedUintptr[key]
	return reason, ok
}

func (s *funcScope) isAnyUintptr(name string) bool {
	d, key := s.resolve(name)
	return d.anyUintptr[key]
}

// isIntVar reports whether name was declared with a non-uintptr integer type.
func (s *funcScope) isIntVar(name string) bool {
	d, key := s.resolve(name)
	return d.intVars[key]
}

func (s *funcScope) isUnsafePtr(name string) bool {
	d, key := s.resolve(name)
	return d.unsafePtrVars[key]
}

func (s *funcScope) isGoPtr(name string) bool {
	d, key := s.resolve(name)
	return d.goPtrVars[key]
}

func (s *funcScope) hasGoPtrs(name string) bool {
	d, key := s.resolve(name)
	return d.containsGoPtrs[key]
}

func (s *funcScope) pointsToGoPtrs(name string) bool {
	d, key := s.resolve(name)
	return d.pointsToNestedGoPtr[key]
}

func (s *funcScope) isCAlloc(name string) bool {
	d, key := s.resolve(name)
	return d.cAllocVars[key]
}

func (s *funcScope) sliceElemType(name string) (ast.Expr, bool) {
	d, key := s.resolve(name)
	elt, ok := d.sliceVars[key]
	return elt, ok
}

func (s *funcScope) isStringVar(name string) bool {
	d, key := s.resolve(name)
	return d.stringVars[key]
}

func (s *funcScope) isReflectVal(name string) bool {
	d, key := s.resolve(name)
	return d.reflectValVars[key]
}

func (s *funcScope) lookupSliceHeader(name string) (*sliceHeaderInfo, bool) {
	d, key := s.resolve(name)
	info, ok := d.sliceHeaderVars[key]
	return info, ok
}

func (s *funcScope) isSliceHeaderPtr(name string) bool {
	d, key := s.resolve(name)
	return d.sliceHeaderPtrVars[key]
}

func (s *funcScope) lookupPinner(name string) (*pinnerState, bool) {
	d, key := s.resolve(name)
	p, ok := d.pinnerVars[key]
	return p, ok
}

func (s *funcScope) lookupHandle(name string) (*handleState, bool) {
	d, key := s.resolve(name)
	h, ok := d.cgoHandleVars[key]
	return h, ok
}

func (s *funcScope) isFuncVar(name string) bool {
	d, key := s.resolve(name)
	return d.funcVars[key]
}

func (s *funcScope) isPinnedTarget(name string) bool {
	if name == "" {
		return false
	}
	for cur := s; cur != nil; cur = cur.parent {
		for _, p := range cur.pinnerVars {
			if p.pinnedTargets[name] {
				return true
			}
		}
	}
	return false
}

func inspectFile(fset *token.FileSet, filename string, file *ast.File, lines []string, pkg *packageTypes) ([]Violation, []Violation) {
	fc := &fileContext{
		fset:                fset,
		filename:            filename,
		lines:               lines,
		unsafePkgs:          make(map[string]bool),
		reflectPkgs:         make(map[string]bool),
		runtimePkgs:         make(map[string]bool),
		cgoPkgs:             make(map[string]bool),
		structTypes:         make(map[string]*ast.StructType),
		typeAliases:         make(map[string]ast.Expr),
		suppressions:        make(map[int]map[RuleID]bool),
		emitted:             make(map[dedupKey]bool),
		handledReflectNodes: make(map[ast.Node]bool),
		pkg:                 pkg,
	}

	if fc.pkg == nil {
		fc.pkg = newPackageTypes()
		fc.pkg.add(file)
	}

	fc.parseImports(file)
	fc.parseComments(file)
	fc.collectFileTypes(file)

	pkgScope := newFuncScope(nil, "")
	// Package variables may be declared below the functions that use them.
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.GenDecl); ok && d.Tok == token.VAR {
			fc.inspectGenDecl(pkgScope, d, true)
		}
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				recvType := formatRecvType(d.Recv.List[0].Type)
				if recvType != "" {
					name = recvType + "." + name
				}
			}
			fc.inspectFunc(pkgScope, name, d.Recv, d.Type, d.Body)
		}
	}

	return fc.violations, fc.suppressed
}

// packageTypes holds the type declarations of all files of a package. It is
// read-only once the inspection starts.
type packageTypes struct {
	structs map[string]*ast.StructType
	others  map[string]ast.Expr
	// pointerFuncs holds the functions that return a typed pointer, so that a
	// uintptr argument does not make their result an address in a uintptr.
	pointerFuncs map[string]bool
	funcs        map[string]*ast.FuncType // "name" or "Type.method"
	vars         map[string]ast.Expr      // package variables declared with a type
	// variants holds the types declared more than once, in files for different
	// systems. Which one applies is not known.
	variants map[string]bool
}

func newPackageTypes() *packageTypes {
	return &packageTypes{structs: make(map[string]*ast.StructType), others: make(map[string]ast.Expr), pointerFuncs: make(map[string]bool), funcs: make(map[string]*ast.FuncType), vars: make(map[string]ast.Expr), variants: make(map[string]bool)}
}

func (pt *packageTypes) add(file *ast.File) {
	for _, decl := range file.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Type.Results != nil && len(fd.Type.Results.List) > 0 {
			if _, ok := fd.Type.Results.List[0].Type.(*ast.StarExpr); ok {
				pt.pointerFuncs[fd.Name.Name] = true
			}
		}
		if fd, ok := decl.(*ast.FuncDecl); ok {
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				name = formatRecvType(fd.Recv.List[0].Type) + "." + name
			}
			pt.funcs[name] = fd.Type
		}
		gd, ok := decl.(*ast.GenDecl)
		if ok && gd.Tok == token.VAR {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok && vs.Type != nil {
					for _, n := range vs.Names {
						pt.vars[n.Name] = vs.Type
					}
				}
			}
		}
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if pt.structs[ts.Name.Name] != nil || pt.others[ts.Name.Name] != nil {
				pt.variants[ts.Name.Name] = true
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				pt.structs[ts.Name.Name] = st
			} else {
				pt.others[ts.Name.Name] = ts.Type
			}
		}
	}
}

func formatRecvType(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return formatRecvType(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return formatRecvType(t.X)
	case *ast.IndexListExpr:
		return formatRecvType(t.X)
	default:
		return ""
	}
}

func (fc *fileContext) parseImports(file *ast.File) {
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if path == "C" {
			fc.hasCGo = true
			continue
		}
		var local string
		if imp.Name != nil {
			local = imp.Name.Name
			if local == "_" || local == "." {
				continue
			}
		} else {
			parts := strings.Split(path, "/")
			local = parts[len(parts)-1]
		}

		switch path {
		case "unsafe":
			fc.unsafePkgs[local] = true
		case "reflect":
			fc.reflectPkgs[local] = true
		case "runtime":
			fc.runtimePkgs[local] = true
		case "runtime/cgo":
			fc.cgoPkgs[local] = true
		}
	}
}

func (fc *fileContext) parseComments(file *ast.File) {
	for _, cg := range file.Comments {
		groupEnd := fc.fset.PositionFor(cg.End(), false).Line
		for _, c := range cg.List {
			text := c.Text
			if strings.HasPrefix(text, "//export ") {
				fc.hasExportDirective = true
			}
			fc.parseSuppressionComment(c, groupEnd)
		}
	}
}

func (fc *fileContext) parseSuppressionComment(c *ast.Comment, groupEnd int) {
	text := strings.TrimSpace(c.Text)
	if strings.HasPrefix(text, "//") {
		text = strings.TrimSpace(strings.TrimPrefix(text, "//"))
	} else if strings.HasPrefix(text, "/*") && strings.HasSuffix(text, "*/") {
		text = strings.TrimSpace(text[2 : len(text)-2])
	} else {
		return
	}

	// Only a comment that starts with the directive counts, not one about it.
	const directive = "clino:ignore"
	if len(text) < len(directive) || !strings.EqualFold(text[:len(directive)], directive) {
		return
	}
	rest := text[len(directive):]
	if rest != "" && !strings.ContainsRune(" \t\r\n-/,:", rune(rest[0])) {
		return
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, ":"))
	// Stop at explanation separator if user wrote "// clino:ignore CLINO-003 -- reason"
	if sep := strings.Index(rest, "--"); sep >= 0 {
		rest = strings.TrimSpace(rest[:sep])
	}
	if sep := strings.Index(rest, "//"); sep >= 0 {
		rest = strings.TrimSpace(rest[:sep])
	}

	pos := fc.fset.PositionFor(c.Pos(), false)
	targetLine := pos.Line
	if pos.Line > 0 && pos.Line <= len(fc.lines) {
		trimmedLine := strings.TrimSpace(fc.lines[pos.Line-1])
		if strings.HasPrefix(trimmedLine, "//") || strings.HasPrefix(trimmedLine, "/*") {
			targetLine = groupEnd + 1 // the comment may go on over several lines
		}
	}

	if fc.suppressions[targetLine] == nil {
		fc.suppressions[targetLine] = make(map[RuleID]bool)
	}

	if rest == "" {
		fc.suppressions[targetLine][""] = true
		return
	}

	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	matchedAny := false
	for _, f := range fields {
		if strings.HasPrefix(strings.ToUpper(f), "CLINO") {
			// A rule was named. If it is misspelt, nothing is suppressed, rather
			// than everything.
			matchedAny = true
		}
		if id, ok := ResolveRuleID(f); ok {
			fc.suppressions[targetLine][id] = true
		}
	}
	if !matchedAny {
		fc.suppressions[targetLine][""] = true
	}
}

func (fc *fileContext) isSuppressed(line int, rule RuleID) bool {
	rules, ok := fc.suppressions[line]
	if !ok {
		return false
	}
	return rules[""] || rules[rule]
}

func (fc *fileContext) collectFileTypes(file *ast.File) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				fc.structTypes[ts.Name.Name] = st
			} else {
				fc.typeAliases[ts.Name.Name] = ts.Type
			}
		}
	}
}

func (fc *fileContext) emit(pos token.Pos, rule RuleID, fnName, message string) {
	p := fc.fset.PositionFor(pos, false)
	key := dedupKey{line: p.Line, rule: rule}
	if fc.emitted[key] {
		return
	}
	fc.emitted[key] = true

	meta, _ := LookupRule(rule)
	sev := meta.Severity
	if sev == "" {
		sev = SeverityError
	}
	v := Violation{
		Rule:        rule,
		Severity:    sev,
		File:        fc.filename,
		Line:        p.Line,
		Column:      p.Column,
		Function:    fnName,
		Message:     message,
		Snippet:     getLineSnippet(fc.lines, p.Line),
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
	}
	if fc.isSuppressed(p.Line, rule) {
		fc.suppressed = append(fc.suppressed, v)
	} else {
		fc.violations = append(fc.violations, v)
	}
}

func (fc *fileContext) inspectFunc(parent *funcScope, name string, recv *ast.FieldList, ftype *ast.FuncType, body *ast.BlockStmt) {
	if body == nil {
		return
	}
	s := newFuncScope(parent, name)

	bindFieldList := func(fl *ast.FieldList, isParam bool) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			for _, ident := range field.Names {
				if ident.Name == "_" {
					continue
				}
				s.bind(ident.Name, s.newKey(ident.Name))
				fc.recordVarType(s, ident.Name, field.Type, isParam, ident.Pos())
			}
		}
	}

	bindFieldList(recv, true)
	if ftype != nil {
		bindFieldList(ftype.Params, true)
		bindFieldList(ftype.Results, true)
	}

	fc.inspectBlock(s, body)
	fc.finalizeScope(s)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (fc *fileContext) finalizeScope(s *funcScope) {
	for _, key := range sortedKeys(s.pinnerVars) {
		p := s.pinnerVars[key]
		if p.pinned && !p.unpinned && !p.escaped {
			fc.emit(
				p.pinPos,
				RuleCGoPinningHazard,
				s.funcName,
				fmt.Sprintf("runtime.Pinner %q calls Pin() without a matching Unpin() in this function; un-unpinned objects leak memory and trigger runtime panics", p.name),
			)
		}
	}

	for _, key := range sortedKeys(s.cgoHandleVars) {
		h := s.cgoHandleVars[key]
		if h.created && !h.deleted && !h.escaped && !fc.hasExportDirective {
			fc.emit(
				h.createPos,
				RuleCGoPinningHazard,
				s.funcName,
				fmt.Sprintf("cgo.Handle %q created via cgo.NewHandle without Delete() or ownership transfer; leaked handles pin Go objects indefinitely", h.name),
			)
		}
	}

	for _, key := range sortedKeys(s.sliceHeaderVars) {
		sh := s.sliceHeaderVars[key]
		if !sh.convertedToUnsafe && sh.fromLocalDecl {
			rule := RuleUnsafeSliceHeader
			kind := "SliceHeader"
			if sh.isString {
				rule = RuleUnsafeStringHeader
				kind = "StringHeader"
			}
			fc.emit(
				sh.pos,
				rule,
				s.funcName,
				fmt.Sprintf("deprecated use of reflect.%s for pointer arithmetic; migrate to unsafe.Slice or unsafe.String", kind),
			)
		}
	}
}

func (fc *fileContext) recordVarType(s *funcScope, name string, typ ast.Expr, isParam bool, pos token.Pos) {
	if typ == nil {
		return
	}
	typ = unwrapParen(typ)
	d, key := s.resolve(name)
	d.varTypes[key] = typ
	switch t := typ.(type) {
	case *ast.Ident:
		switch t.Name {
		case "uintptr":
			d.anyUintptr[key] = true
		case "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "byte", "rune":
			d.intVars[key] = true
		case "string":
			d.stringVars[key] = true
			d.containsGoPtrs[key] = true
		case "any", "error":
			d.containsGoPtrs[key] = true
		default:
			if fc.typeContainsGoPointer(t, nil) {
				d.containsGoPtrs[key] = true
			}
		}
	case *ast.SelectorExpr:
		if fc.isUnsafePointerType(t) {
			d.unsafePtrVars[key] = true
		} else if fc.isRuntimePinnerType(t) {
			d.pinnerVars[key] = &pinnerState{
				name:          name,
				escaped:       isParam,
				pinnedTargets: make(map[string]bool),
			}
		} else if fc.isCGoHandleType(t) {
			d.cgoHandleVars[key] = &handleState{
				name:      name,
				createPos: pos,
				escaped:   isParam,
			}
		} else if fc.isReflectValueType(t) {
			d.reflectValVars[key] = true
		} else if kind, ok := fc.reflectHeaderKind(t); ok {
			fc.handledReflectNodes[t] = true
			d.sliceHeaderVars[key] = &sliceHeaderInfo{
				pos:           pos,
				isString:      kind == "StringHeader",
				fromLocalDecl: !isParam,
			}
		}
	case *ast.StarExpr:
		if fc.isCTypeExpr(t.X) {
			d.cAllocVars[key] = true
		} else if fc.isRuntimePinnerType(t.X) {
			d.pinnerVars[key] = &pinnerState{
				name:          name,
				escaped:       isParam,
				pinnedTargets: make(map[string]bool),
			}
		} else if _, ok := fc.reflectHeaderKind(t.X); ok {
			d.sliceHeaderPtrVars[key] = true
		} else {
			d.goPtrVars[key] = true
			d.containsGoPtrs[key] = true
			if fc.typeContainsGoPointer(t.X, nil) {
				d.pointsToNestedGoPtr[key] = true
			}
		}
	case *ast.ArrayType:
		if t.Len == nil {
			d.sliceVars[key] = t.Elt
			d.containsGoPtrs[key] = true
		} else if fc.typeContainsGoPointer(t.Elt, nil) {
			d.containsGoPtrs[key] = true
		}
	case *ast.MapType, *ast.ChanType, *ast.InterfaceType:
		d.containsGoPtrs[key] = true
	case *ast.FuncType:
		d.containsGoPtrs[key] = true
		d.funcVars[key] = true
	case *ast.StructType:
		if fc.structContainsGoPointer(t, nil) {
			d.containsGoPtrs[key] = true
		}
	}
}

func (fc *fileContext) inspectBlock(s *funcScope, block *ast.BlockStmt) {
	if block == nil {
		return
	}
	s.pushBlock()
	defer s.popBlock()
	for _, stmt := range block.List {
		fc.inspectStmt(s, stmt)
	}
}

func (fc *fileContext) inspectStmt(s *funcScope, stmt ast.Stmt) {
	if stmt == nil {
		return
	}

	switch st := stmt.(type) {
	case *ast.BlockStmt:
		fc.inspectBlock(s, st)

	case *ast.DeclStmt:
		if gd, ok := st.Decl.(*ast.GenDecl); ok {
			fc.inspectGenDecl(s, gd, false)
		}

	case *ast.AssignStmt:
		fc.inspectAssignStmt(s, st)

	case *ast.ExprStmt:
		fc.inspectExpr(s, st.X)

	case *ast.GoStmt:
		fc.inspectExpr(s, st.Call)

	case *ast.DeferStmt:
		fc.inspectExpr(s, st.Call)

	case *ast.ReturnStmt:
		for _, res := range st.Results {
			fc.markReturnedEscapes(s, res)
			fc.inspectExpr(s, res)
		}

	case *ast.IfStmt:
		s.pushBlock()
		defer s.popBlock()
		if st.Init != nil {
			fc.inspectStmt(s, st.Init)
		}
		fc.inspectExpr(s, st.Cond)
		fc.inspectBlock(s, st.Body)
		if st.Else != nil {
			fc.inspectStmt(s, st.Else)
		}

	case *ast.ForStmt:
		s.pushBlock()
		defer s.popBlock()
		if st.Init != nil {
			fc.inspectStmt(s, st.Init)
		}
		fc.inspectExpr(s, st.Cond)
		fc.inspectStmt(s, st.Post)
		fc.inspectBlock(s, st.Body)

	case *ast.RangeStmt:
		s.pushBlock()
		defer s.popBlock()
		fc.inspectExpr(s, st.X)
		if st.Tok == token.DEFINE {
			for i, v := range []ast.Expr{st.Key, st.Value} {
				if ident, ok := v.(*ast.Ident); ok && ident.Name != "_" {
					key := s.newKey(ident.Name)
					s.bind(ident.Name, key)
					if i == 0 {
						s.intVars[key] = true // an index or count; map keys that hold addresses are not tracked
					} else if t := fc.typeOf(s, &ast.IndexExpr{X: st.X}); t != nil {
						s.varTypes[key] = t
					}
				}
			}
		}
		fc.inspectBlock(s, st.Body)

	case *ast.SwitchStmt:
		s.pushBlock()
		defer s.popBlock()
		if st.Init != nil {
			fc.inspectStmt(s, st.Init)
		}
		fc.inspectExpr(s, st.Tag)
		fc.inspectBlock(s, st.Body)

	case *ast.TypeSwitchStmt:
		s.pushBlock()
		defer s.popBlock()
		if st.Init != nil {
			fc.inspectStmt(s, st.Init)
		}
		fc.inspectStmt(s, st.Assign)
		fc.inspectBlock(s, st.Body)

	case *ast.CaseClause:
		s.pushBlock()
		defer s.popBlock()
		for _, expr := range st.List {
			fc.inspectExpr(s, expr)
		}
		for _, bodyStmt := range st.Body {
			fc.inspectStmt(s, bodyStmt)
		}

	case *ast.SelectStmt:
		fc.inspectBlock(s, st.Body)

	case *ast.CommClause:
		s.pushBlock()
		defer s.popBlock()
		fc.inspectStmt(s, st.Comm)
		for _, bodyStmt := range st.Body {
			fc.inspectStmt(s, bodyStmt)
		}

	case *ast.SendStmt:
		fc.inspectExpr(s, st.Chan)
		fc.inspectExpr(s, st.Value)
		fc.markReturnedEscapes(s, st.Value)

	case *ast.IncDecStmt:
		fc.inspectExpr(s, st.X)

	case *ast.LabeledStmt:
		fc.inspectStmt(s, st.Stmt)
	}
}

func (fc *fileContext) inspectGenDecl(s *funcScope, gd *ast.GenDecl, isPkgLevel bool) {
	switch gd.Tok {
	case token.TYPE:
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				fc.structTypes[ts.Name.Name] = st
			} else {
				fc.typeAliases[ts.Name.Name] = ts.Type
			}
		}
	case token.VAR:
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, rhs := range vs.Values {
				fc.inspectExpr(s, rhs)
			}
			// The names are not in scope in their own initial values.
			keys := make([]string, len(vs.Names))
			for i, ident := range vs.Names {
				var rhs ast.Expr
				if i < len(vs.Values) {
					rhs = vs.Values[i]
				} else if len(vs.Values) == 1 {
					rhs = vs.Values[0]
				}
				if ident.Name == "_" {
					if rhs != nil {
						fc.checkDiscardedRHS(s, rhs)
					}
					continue
				}
				keys[i] = s.newKey(ident.Name)
				if rhs != nil {
					fc.markStoredEscapes(s, rhs)
					fc.recordVarInit(s, s, keys[i], ident.Name, rhs, ident.Pos())
					fc.recordInferredType(s, s, keys[i], rhs, resultIndex(i, len(vs.Values)), true)
				}
			}
			for i, ident := range vs.Names {
				if ident.Name != "_" {
					s.bind(ident.Name, keys[i])
					if vs.Type != nil {
						fc.recordVarType(s, ident.Name, vs.Type, isPkgLevel, ident.Pos())
					}
				}
			}
		}
	}
}

func (fc *fileContext) inspectAssignStmt(s *funcScope, stmt *ast.AssignStmt) {
	// Inspect RHS expressions first so uses on the RHS are analyzed before LHS rebinding.
	for _, rhs := range stmt.Rhs {
		fc.inspectExpr(s, rhs)
	}

	// Inspect non-identifier LHS expressions (e.g. index or selector bases).
	for _, lhs := range stmt.Lhs {
		if _, isIdent := lhs.(*ast.Ident); !isIdent {
			fc.inspectExpr(s, lhs)
		}
	}

	type binding struct{ name, key string }
	var fresh []binding // visible only after the whole statement
	for i, lhs := range stmt.Lhs {
		var rhs ast.Expr
		if i < len(stmt.Rhs) {
			rhs = stmt.Rhs[i]
		} else if len(stmt.Rhs) == 1 {
			rhs = stmt.Rhs[0]
		}

		// Detect storing Go pointer into C-managed memory (CLINO-004).
		if fc.hasCGo && rhs != nil && fc.isCMemoryTarget(s, lhs) {
			if unpinned, desc := fc.isUnpinnedGoPointerExpr(s, rhs); unpinned {
				fc.emit(
					stmt.Pos(),
					RuleFFIStackEscape,
					s.funcName,
					fmt.Sprintf("storing unpinned Go pointer (%s) into C-managed memory violates CGo pointer retention rules", desc),
				)
			}
		}

		// Assigning a pinner or handle to a struct field, map, slice, or package variable transfers ownership.
		if rhs != nil {
			if _, isIdent := lhs.(*ast.Ident); !isIdent {
				fc.markReturnedEscapes(s, rhs)
			} else {
				fc.markStoredEscapes(s, rhs)
			}
		}

		ident, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		if ident.Name == "_" {
			if rhs != nil {
				fc.checkDiscardedRHS(s, rhs)
			}
			continue
		}

		d, key := s.resolve(ident.Name)
		if stmt.Tok == token.DEFINE && !s.inCurrentBlock(ident.Name) {
			d, key = s, s.newKey(ident.Name)
			fresh = append(fresh, binding{ident.Name, key})
		}

		// Handle compound assignment like `u += 8`
		if stmt.Tok == token.ADD_ASSIGN || stmt.Tok == token.SUB_ASSIGN || stmt.Tok == token.OR_ASSIGN || stmt.Tok == token.AND_ASSIGN {
			if _, tainted := s.lookupTaintedUintptr(ident.Name); tainted {
				d.taintedUintptr[key] = "mutated uintptr variable"
			}
			continue
		}

		if rhs != nil {
			fc.recordVarInit(s, d, key, ident.Name, rhs, ident.Pos())
			fc.recordInferredType(s, d, key, rhs, resultIndex(i, len(stmt.Rhs)), stmt.Tok == token.DEFINE)
		}
	}
	for _, b := range fresh {
		s.bind(b.name, b.key)
	}
}

// resultIndex returns which result of its right-hand side variable i gets.
func resultIndex(i, values int) int {
	if values == 1 {
		return i
	}
	return 0
}

// markStoredEscapes marks pinners and handles that rhs copies into another
// variable or into a composite literal: whoever holds that releases them.
func (fc *fileContext) markStoredEscapes(s *funcScope, rhs ast.Expr) {
	rhs = unwrapParen(rhs)
	if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
		rhs = unwrapParen(u.X)
	}
	switch rhs.(type) {
	case *ast.Ident, *ast.CompositeLit:
		fc.markReturnedEscapes(s, rhs)
	}
}

func (fc *fileContext) checkDiscardedRHS(s *funcScope, rhs ast.Expr) {
	call, ok := unwrapParen(rhs).(*ast.CallExpr)
	if !ok {
		return
	}
	if fc.isCGoNewHandleCall(call) {
		fc.emit(
			call.Pos(),
			RuleCGoPinningHazard,
			s.funcName,
			"discarding runtime/cgo.NewHandle return value leaks the pinned handle permanently",
		)
	}
}

// recordVarInit records what is known about variable name, stored under key in d,
// after rhs was assigned to it. Names inside rhs are looked up in s.
func (fc *fileContext) recordVarInit(s, d *funcScope, key, name string, rhs ast.Expr, pos token.Pos) {
	rhs = unwrapParen(rhs)

	// 1. Track pointer-derived uintptr variables (CLINO-001).
	if reason, ok := fc.exprTaintedUintptrReason(s, rhs); ok {
		d.taintedUintptr[key] = reason
		d.anyUintptr[key] = true
	} else if fc.isUintptrCall(rhs) || fc.isUintptrValue(s, rhs) {
		d.anyUintptr[key] = true
	}

	// An integer variable is an offset, unless an address was put into it.
	if fc.isIntegerExpr(s, rhs) {
		d.intVars[key] = true
	} else if fc.containsUintptrCall(rhs) || fc.findAnyUintptrIdentInExpr(s, rhs) != "" {
		delete(d.intVars, key)
	}

	// 2. Track unsafe.Pointer variables.
	if call, ok := rhs.(*ast.CallExpr); ok && fc.isUnsafePointerCall(call) {
		d.unsafePtrVars[key] = true
		if len(call.Args) == 1 {
			if unpinned, _ := fc.isUnpinnedGoPointerExpr(s, call.Args[0]); unpinned {
				d.goPtrVars[key] = true
			}
		}
	}
	if call, ok := rhs.(*ast.CallExpr); ok && fc.isUnsafeAddCall(call) {
		d.unsafePtrVars[key] = true
	}

	// 3. Track C-allocated variables and C pointer casts.
	if fc.isCAllocExpr(s, rhs) {
		d.cAllocVars[key] = true
	}

	// 4. Track runtime.Pinner creation.
	if fc.isPinnerInitExpr(rhs) {
		d.pinnerVars[key] = &pinnerState{
			name:          name,
			pinnedTargets: make(map[string]bool),
		}
	}

	// 5. Track cgo.NewHandle creation.
	if call, ok := rhs.(*ast.CallExpr); ok && fc.isCGoNewHandleCall(call) {
		d.cgoHandleVars[key] = &handleState{
			name:      name,
			created:   true,
			createPos: call.Pos(),
		}
	}

	// 6. Track reflect.Value variables.
	if call, ok := rhs.(*ast.CallExpr); ok && fc.isReflectValueOfCall(call) {
		d.reflectValVars[key] = true
	}

	// 7. Track *reflect.SliceHeader / *reflect.StringHeader casts.
	if call, ok := rhs.(*ast.CallExpr); ok {
		if target, ok := unwrapParen(call.Fun).(*ast.StarExpr); ok {
			if _, isHdr := fc.reflectHeaderKind(target.X); isHdr {
				d.sliceHeaderPtrVars[key] = true
			}
		}
	}

	// 8. Track value reflect.SliceHeader / reflect.StringHeader composite literals.
	if comp, ok := rhs.(*ast.CompositeLit); ok {
		if kind, isHdr := fc.reflectHeaderKind(comp.Type); isHdr {
			d.sliceHeaderVars[key] = &sliceHeaderInfo{
				pos:             pos,
				isString:        kind == "StringHeader",
				fromLocalDecl:   false,
				alreadyReported: true, // already reported as CLINO-006 on composite literal
			}
		}
	}

	// 9. Track slices, strings, Go pointers, composite literals with Go pointers, and closures.
	switch e := rhs.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			d.goPtrVars[key] = true
			d.containsGoPtrs[key] = true
			target := unwrapParen(e.X)
			switch tgt := target.(type) {
			case *ast.CompositeLit:
				if fc.compositeLitHasGoPointers(s, tgt) || fc.typeContainsGoPointer(tgt.Type, nil) {
					d.pointsToNestedGoPtr[key] = true
				}
			case *ast.Ident:
				if s.hasGoPtrs(tgt.Name) || s.isGoPtr(tgt.Name) {
					d.pointsToNestedGoPtr[key] = true
				}
			case *ast.IndexExpr:
				if baseIdent, ok := unwrapParen(tgt.X).(*ast.Ident); ok {
					if eltType, isSlice := s.sliceElemType(baseIdent.Name); isSlice {
						if fc.typeContainsGoPointer(eltType, nil) {
							d.pointsToNestedGoPtr[key] = true
						}
					}
				}
			}
		}
	case *ast.CompositeLit:
		if arr, ok := e.Type.(*ast.ArrayType); ok && arr.Len == nil {
			d.sliceVars[key] = arr.Elt
			d.containsGoPtrs[key] = true
		} else if _, ok := e.Type.(*ast.MapType); ok {
			d.containsGoPtrs[key] = true
		} else if fc.typeContainsGoPointer(e.Type, nil) || fc.compositeLitHasGoPointers(s, e) {
			d.containsGoPtrs[key] = true
		}
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			d.stringVars[key] = true
			d.containsGoPtrs[key] = true
		}
	case *ast.FuncLit:
		d.funcVars[key] = true
		d.containsGoPtrs[key] = true
	case *ast.CallExpr:
		if ident, ok := e.Fun.(*ast.Ident); ok {
			switch ident.Name {
			case "make":
				if len(e.Args) > 0 {
					if arr, ok := e.Args[0].(*ast.ArrayType); ok && arr.Len == nil {
						d.sliceVars[key] = arr.Elt
					}
					d.containsGoPtrs[key] = true
				}
			case "new":
				if len(e.Args) == 1 {
					if fc.isRuntimePinnerType(e.Args[0]) {
						d.pinnerVars[key] = &pinnerState{
							name:          name,
							pinnedTargets: make(map[string]bool),
						}
					} else {
						d.goPtrVars[key] = true
						d.containsGoPtrs[key] = true
						if fc.typeContainsGoPointer(e.Args[0], nil) {
							d.pointsToNestedGoPtr[key] = true
						}
					}
				}
			case "string":
				d.stringVars[key] = true
				d.containsGoPtrs[key] = true
			}
		}
		if fc.isUnsafeSliceCall(e) {
			d.containsGoPtrs[key] = true
		}
		if fc.isUnsafePointerCall(e) && len(e.Args) == 1 {
			if _, risky := fc.cgoInternalPointerRisk(s, e.Args[0]); risky {
				d.pointsToNestedGoPtr[key] = true
			}
		}
	case *ast.Ident:
		if s.isUnsafePtr(e.Name) {
			d.unsafePtrVars[key] = true
		}
		if s.isGoPtr(e.Name) {
			d.goPtrVars[key] = true
		}
		if s.hasGoPtrs(e.Name) {
			d.containsGoPtrs[key] = true
		}
		if s.pointsToGoPtrs(e.Name) {
			d.pointsToNestedGoPtr[key] = true
		}
		if s.isCAlloc(e.Name) {
			d.cAllocVars[key] = true
		}
		if elt, ok := s.sliceElemType(e.Name); ok {
			d.sliceVars[key] = elt
		}
		if s.isStringVar(e.Name) {
			d.stringVars[key] = true
		}
		if s.isFuncVar(e.Name) {
			d.funcVars[key] = true
		}
	}
}

func (fc *fileContext) markReturnedEscapes(s *funcScope, expr ast.Expr) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if p, ok := s.lookupPinner(ident.Name); ok {
			p.escaped = true
		}
		if h, ok := s.lookupHandle(ident.Name); ok {
			h.escaped = true
		}
		return true
	})
}

func (fc *fileContext) inspectExpr(s *funcScope, expr ast.Expr) {
	if expr == nil {
		return
	}

	switch e := expr.(type) {
	case *ast.FuncLit:
		fc.inspectFunc(s, s.funcName+"$func", nil, e.Type, e.Body)

	case *ast.CompositeLit:
		if kind, isHdr := fc.reflectHeaderKind(e.Type); isHdr {
			fc.handledReflectNodes[e.Type] = true
			fc.emit(
				e.Pos(),
				RuleUnsafeSliceConversion,
				s.funcName,
				fmt.Sprintf("constructing a standalone reflect.%s value violates unsafe.Pointer Rule 6; use unsafe.Slice or unsafe.String instead", kind),
			)
		}
		fc.inspectExpr(s, e.Type)
		for _, elt := range e.Elts {
			fc.inspectExpr(s, elt)
		}

	case *ast.CallExpr:
		fc.inspectCallExpr(s, e)

	case *ast.SelectorExpr:
		if !fc.handledReflectNodes[e] {
			if kind, ok := fc.reflectHeaderKind(e); ok {
				rule := RuleUnsafeSliceHeader
				if kind == "StringHeader" {
					rule = RuleUnsafeStringHeader
				}
				fc.emit(
					e.Pos(),
					rule,
					s.funcName,
					fmt.Sprintf("deprecated use of reflect.%s for pointer arithmetic; migrate to unsafe.Slice or unsafe.String", kind),
				)
			}
		}
		fc.inspectExpr(s, e.X)

	case *ast.BinaryExpr:
		fc.inspectExpr(s, e.X)
		fc.inspectExpr(s, e.Y)

	case *ast.UnaryExpr:
		fc.inspectExpr(s, e.X)

	case *ast.ParenExpr:
		fc.inspectExpr(s, e.X)

	case *ast.StarExpr:
		fc.inspectExpr(s, e.X)

	case *ast.IndexExpr:
		fc.inspectExpr(s, e.X)
		fc.inspectExpr(s, e.Index)

	case *ast.IndexListExpr:
		fc.inspectExpr(s, e.X)
		for _, idx := range e.Indices {
			fc.inspectExpr(s, idx)
		}

	case *ast.SliceExpr:
		fc.inspectExpr(s, e.X)
		fc.inspectExpr(s, e.Low)
		fc.inspectExpr(s, e.High)
		fc.inspectExpr(s, e.Max)

	case *ast.TypeAssertExpr:
		fc.inspectExpr(s, e.X)
		fc.inspectExpr(s, e.Type)

	case *ast.KeyValueExpr:
		fc.inspectExpr(s, e.Key)
		fc.inspectExpr(s, e.Value)
	}
}

func (fc *fileContext) inspectCallExpr(s *funcScope, call *ast.CallExpr) {
	// 1. Track runtime.Pinner.Pin / Unpin and cgo.Handle.Delete calls.
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if recvIdent, ok := unwrapParen(sel.X).(*ast.Ident); ok {
			if p, ok := s.lookupPinner(recvIdent.Name); ok {
				switch sel.Sel.Name {
				case "Pin":
					p.pinned = true
					if p.pinPos == token.NoPos {
						p.pinPos = call.Pos()
					}
					if len(call.Args) == 1 {
						if target := extractRootIdentName(call.Args[0]); target != "" {
							p.pinnedTargets[target] = true
						}
					}
				case "Unpin":
					p.unpinned = true
				}
			}
			if h, ok := s.lookupHandle(recvIdent.Name); ok {
				if sel.Sel.Name == "Delete" {
					h.deleted = true
				}
			}
		}
	}

	// If a non-CGo function receives a local pinner or cgo.Handle, treat ownership as potentially transferred.
	if !fc.isAnyCCall(call) {
		for _, arg := range call.Args {
			if ident, ok := unwrapParen(arg).(*ast.Ident); ok {
				if h, ok := s.lookupHandle(ident.Name); ok {
					h.escaped = true
				}
				if p, ok := s.lookupPinner(ident.Name); ok {
					p.escaped = true
				}
			} else if u, ok := unwrapParen(arg).(*ast.UnaryExpr); ok && u.Op == token.AND {
				if ident, ok := unwrapParen(u.X).(*ast.Ident); ok {
					if p, ok := s.lookupPinner(ident.Name); ok {
						p.escaped = true
					}
				}
			}
		}
	}

	// 2. Check unsafe.Pointer(...) conversions (CLINO-001, CLINO-006, CLINO-007).
	if fc.isUnsafePointerCall(call) && len(call.Args) == 1 {
		fc.checkUnsafePointerCall(s, call)
	}

	// 3. Check unsafe.Add(ptr, offset) (CLINO-007).
	if fc.isUnsafeAddCall(call) && len(call.Args) == 2 {
		if isNegativeExpr(call.Args[1]) {
			fc.emit(
				call.Pos(),
				RulePointerArithmeticBounds,
				s.funcName,
				"negative offset in unsafe.Add may step before the start of the allocated object, violating unsafe.Pointer Rule 3",
			)
		}
	}

	// 4. Check unsafe.Slice(ptr, n) / unsafe.String(ptr, n) (CLINO-007).
	if (fc.isUnsafeSliceCall(call) || fc.isUnsafeStringCall(call)) && len(call.Args) == 2 {
		if isNegativeExpr(call.Args[1]) {
			fc.emit(
				call.Pos(),
				RulePointerArithmeticBounds,
				s.funcName,
				"negative length passed to unsafe.Slice/unsafe.String causes runtime panic or memory bounds corruption",
			)
		}
	}

	// 5. Check pointer type conversions:
	//    - (*[]T)(unsafe.Pointer(&x)) / (*string)(unsafe.Pointer(&x)) (CLINO-006)
	//    - (*[1<<30]T)(ptr) oversized fake-array casts (CLINO-007)
	fc.checkUnsafeTypeConversions(s, call)

	// 6. Check CGo calls & C integer smuggling (CLINO-002, CLINO-004, CLINO-008).
	if fc.hasCGo {
		fc.checkCGoCall(s, call)
	}

	// Recurse into Fun and Args.
	fc.inspectExpr(s, call.Fun)
	for _, arg := range call.Args {
		fc.inspectExpr(s, arg)
	}
}

func (fc *fileContext) checkUnsafePointerCall(s *funcScope, call *ast.CallExpr) {
	arg := unwrapParen(call.Args[0])

	// Check unsafe.Pointer(&hdr) where hdr is a value reflect.SliceHeader / reflect.StringHeader (CLINO-006).
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
		if ident, ok := unwrapParen(u.X).(*ast.Ident); ok {
			if sh, ok := s.lookupSliceHeader(ident.Name); ok {
				sh.convertedToUnsafe = true
				if sh.alreadyReported {
					return
				}
				kind := "SliceHeader"
				if sh.isString {
					kind = "StringHeader"
				}
				fc.emit(
					call.Pos(),
					RuleUnsafeSliceConversion,
					s.funcName,
					fmt.Sprintf("converting address of standalone reflect.%s variable %q to unsafe.Pointer violates unsafe.Pointer Rule 6", kind, ident.Name),
				)
				return
			}
		}
	}

	// Check forged integer literal converted to unsafe.Pointer (CLINO-007):
	// e.g. unsafe.Pointer(uintptr(0x1000)), unsafe.Pointer(0xdeadbeef), unsafe.Pointer(uintptr(0)).
	if _, ok := evalConstInt(arg); ok {
		fc.emit(
			call.Pos(),
			RulePointerArithmeticBounds,
			s.funcName,
			"converting a constant integer directly to unsafe.Pointer synthesizes an unrooted address and violates Go unsafe.Pointer rules",
		)
		return
	}
	if fc.isUintptrCall(arg) {
		ucall := arg.(*ast.CallExpr)
		if len(ucall.Args) == 1 {
			if _, ok := evalConstInt(ucall.Args[0]); ok {
				fc.emit(
					call.Pos(),
					RulePointerArithmeticBounds,
					s.funcName,
					"forging unsafe.Pointer from constant uintptr literal violates Go unsafe.Pointer rules",
				)
				return
			}
		}
	}

	// Check CLINO-001: tainted intermediate uintptr variable used anywhere inside unsafe.Pointer(...).
	if badVar, reason := fc.findTaintedUintptrInExpr(s, arg); badVar != "" {
		fc.emit(
			call.Pos(),
			RuleIllegalUintptrCast,
			s.funcName,
			fmt.Sprintf("illegal unsafe.Pointer conversion from intermediate uintptr variable %q (%s); uintptr arithmetic must be atomic within a single expression", badVar, reason),
		)
		return
	}

	// Check CLINO-001: non-atomic uintptr variable/parameter used without an inline uintptr(ptr) base.
	hasInlinePtrConversion := fc.hasInlineUintptrPtrConversion(s, arg)
	if !hasInlinePtrConversion {
		if badVar := fc.findAnyUintptrIdentInExpr(s, arg); badVar != "" {
			fc.emit(
				call.Pos(),
				RuleIllegalUintptrCast,
				s.funcName,
				fmt.Sprintf("illegal unsafe.Pointer conversion from uintptr variable %q; pointer-to-uintptr conversions cannot span statements or function boundaries", badVar),
			)
			return
		}
	}

	// Check CLINO-001: a uintptr field, element or function result.
	if !hasInlinePtrConversion && fc.isUintptrType(fc.typeOf(s, arg)) {
		fc.emit(
			call.Pos(),
			RuleIllegalUintptrCast,
			s.funcName,
			"illegal unsafe.Pointer conversion from a stored or returned uintptr value; pointer-to-uintptr conversions cannot span statements or function boundaries",
		)
		return
	}

	// Check CLINO-007: pointer subtraction or combining two pointer addresses inside unsafe.Pointer(...).
	if bin, ok := arg.(*ast.BinaryExpr); ok {
		if fc.countPointerUintptrCalls(s, arg) >= 2 {
			fc.emit(
				call.Pos(),
				RulePointerArithmeticBounds,
				s.funcName,
				"combining two pointer addresses (uintptr(p1) +/- uintptr(p2)) and converting back to unsafe.Pointer violates unsafe.Pointer Rule 3",
			)
			return
		}
		if bin.Op == token.SUB && fc.containsUintptrCall(bin.X) {
			fc.emit(
				call.Pos(),
				RulePointerArithmeticBounds,
				s.funcName,
				"backward pointer subtraction inside unsafe.Pointer(uintptr(p) - offset) may point before the start of the allocation",
			)
			return
		}
		if bin.Op == token.ADD && fc.containsUintptrCall(bin.X) && isNegativeExpr(bin.Y) {
			fc.emit(
				call.Pos(),
				RulePointerArithmeticBounds,
				s.funcName,
				"adding a negative offset inside unsafe.Pointer(uintptr(p) + (-offset)) may point before the start of the allocation",
			)
			return
		}
	}
}

func (fc *fileContext) checkUnsafeTypeConversions(s *funcScope, call *ast.CallExpr) {
	if len(call.Args) != 1 {
		return
	}
	star, ok := unwrapParen(call.Fun).(*ast.StarExpr)
	if !ok {
		return
	}

	arg := unwrapParen(call.Args[0])

	// A. Direct unsafe slice/string header type-punning: (*[]T)(unsafe.Pointer(&x)) or (*string)(unsafe.Pointer(&x))
	isSliceTarget := false
	isStringTarget := false
	switch target := unwrapParen(star.X).(type) {
	case *ast.ArrayType:
		if target.Len == nil {
			isSliceTarget = true
		} else if len(fc.unsafePkgs) > 0 || fc.hasCGo {
			// B. Oversized fake-array pointer cast: (*[1<<30]byte)(ptr)
			if arrLen, ok := evalConstInt(target.Len); ok && arrLen >= oversizedFakeArrayThreshold {
				if fc.isUnsafeOrForeignPtrArg(s, arg) {
					fc.emit(
						call.Pos(),
						RulePointerArithmeticBounds,
						s.funcName,
						fmt.Sprintf("oversized fake-array pointer cast (*[%d]T) disables bounds checks and fails under -d=checkptr; use unsafe.Slice(ptr, length) instead", arrLen),
					)
				}
			}
		}
	case *ast.Ident:
		if target.Name == "string" {
			isStringTarget = true
		}
	}

	if !isSliceTarget && !isStringTarget {
		return
	}

	// Check if arg is unsafe.Pointer(&x)
	upCall, ok := arg.(*ast.CallExpr)
	if !ok || !fc.isUnsafePointerCall(upCall) || len(upCall.Args) != 1 {
		return
	}
	u, ok := unwrapParen(upCall.Args[0]).(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return
	}
	targetExpr := unwrapParen(u.X)
	if ident, ok := targetExpr.(*ast.Ident); ok {
		// If ident is a sliceHeaderVar, checkUnsafePointerCall already handles it as CLINO-006.
		if _, isHdr := s.lookupSliceHeader(ident.Name); isHdr {
			return
		}
		targetKind := "slice"
		if isStringTarget {
			targetKind = "string"
		}
		fc.emit(
			call.Pos(),
			RuleUnsafeSliceConversion,
			s.funcName,
			fmt.Sprintf("direct unsafe %s header reinterpretation from &%s bypasses length/capacity invariants and immutability; use unsafe.Slice or unsafe.String", targetKind, ident.Name),
		)
		return
	}
	if sel, ok := targetExpr.(*ast.SelectorExpr); ok {
		targetKind := "slice"
		if isStringTarget {
			targetKind = "string"
		}
		fc.emit(
			call.Pos(),
			RuleUnsafeSliceConversion,
			s.funcName,
			fmt.Sprintf("direct unsafe %s header reinterpretation from &...%s bypasses length/capacity invariants and immutability; use unsafe.Slice or unsafe.String", targetKind, "."+sel.Sel.Name),
		)
	}
}

func (fc *fileContext) checkCGoCall(s *funcScope, call *ast.CallExpr) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok || pkgIdent.Name != "C" {
		return
	}
	fnName := sel.Sel.Name

	// 1. Check C.uintptr_t / C.intptr_t / C.size_t smuggling a Go pointer past cgocheck (CLINO-008).
	if fnName == "uintptr_t" || fnName == "intptr_t" || fnName == "size_t" {
		if len(call.Args) == 1 && fc.exprSmugglesGoPointerAsUintptr(s, call.Args[0]) {
			fc.emit(
				call.Pos(),
				RuleCGoPinningHazard,
				s.funcName,
				fmt.Sprintf("converting a Go pointer through C.%s(uintptr(...)) smuggles it past cgocheck; use runtime/cgo.NewHandle instead", fnName),
			)
		}
		return
	}

	// Ignore CGo built-in helpers and C scalar type conversions.
	if isCGoHelperOrScalarType(fnName) {
		return
	}

	hasCallbackArg := false
	for _, arg := range call.Args {
		if fc.isCCallbackArg(fnName, arg) {
			hasCallbackArg = true
			break
		}
	}
	isRetention := isCGoRetentionFunction(fnName)

	for _, arg := range call.Args {
		// A. Go closure / function value passed directly to C (CLINO-008).
		if fc.isGoFuncValueExpr(s, arg) {
			fc.emit(
				arg.Pos(),
				RuleCGoPinningHazard,
				s.funcName,
				fmt.Sprintf("passing a Go function or closure directly to C.%s is invalid across the C-ABI boundary; use a //export trampoline", fnName),
			)
			continue
		}

		// B. Direct uintptr(unsafe.Pointer(&x)) smuggling into C function (CLINO-008).
		if fc.exprSmugglesGoPointerAsUintptr(s, arg) {
			fc.emit(
				arg.Pos(),
				RuleCGoPinningHazard,
				s.funcName,
				fmt.Sprintf("passing a Go pointer cast to uintptr directly to C.%s bypasses cgocheck; use runtime/cgo.NewHandle", fnName),
			)
			continue
		}

		// C. Nested Go pointer violation (CLINO-002).
		if reason, risky := fc.cgoInternalPointerRisk(s, arg); risky {
			fc.emit(
				arg.Pos(),
				RuleCGoInternalPointer,
				s.funcName,
				fmt.Sprintf("CGo boundary violation in C.%s: %s violates Go runtime pointer rules", fnName, reason),
			)
			continue
		}

		// D. Retention / async C API receiving unpinned Go pointer (CLINO-004).
		if isRetention {
			if unpinned, desc := fc.isUnpinnedGoPointerExpr(s, arg); unpinned {
				fc.emit(
					arg.Pos(),
					RuleFFIStackEscape,
					s.funcName,
					fmt.Sprintf("passing unpinned Go pointer (%s) to retaining C function C.%s risks dangling pointer access after call returns", desc, fnName),
				)
				continue
			}
		}

		// E. Callback context pointer passed alongside a C callback symbol without pinning (CLINO-008).
		if hasCallbackArg && !fc.isCCallbackArg(fnName, arg) {
			if unpinned, desc := fc.isUnpinnedGoPointerExpr(s, arg); unpinned {
				fc.emit(
					arg.Pos(),
					RuleCGoPinningHazard,
					s.funcName,
					fmt.Sprintf("passing unpinned Go pointer (%s) as callback context to C.%s without runtime.Pinner or cgo.NewHandle", desc, fnName),
				)
			}
		}
	}
}

func (fc *fileContext) cgoInternalPointerRisk(s *funcScope, arg ast.Expr) (string, bool) {
	inner := fc.unwrapPointerCasts(arg)

	// Case 1: &expr
	if u, ok := inner.(*ast.UnaryExpr); ok && u.Op == token.AND {
		target := unwrapParen(u.X)
		switch t := target.(type) {
		case *ast.CompositeLit:
			if fc.compositeLitHasGoPointers(s, t) || fc.typeContainsGoPointer(t.Type, nil) {
				return "passing pointer to composite literal containing nested Go pointers/slices", true
			}
		case *ast.Ident:
			if s.isCAlloc(t.Name) {
				return "", false
			}
			if _, isSlice := s.sliceElemType(t.Name); isSlice {
				return fmt.Sprintf("passing address of slice header &%s (contains Go backing-array pointer)", t.Name), true
			}
			if s.isStringVar(t.Name) {
				return fmt.Sprintf("passing address of string header &%s (contains Go backing pointer)", t.Name), true
			}
			if s.isGoPtr(t.Name) {
				return fmt.Sprintf("passing pointer-to-Go-pointer &%s", t.Name), true
			}
			if s.hasGoPtrs(t.Name) {
				return fmt.Sprintf("passing pointer &%s whose struct/type contains nested Go pointers", t.Name), true
			}
		case *ast.IndexExpr:
			// &slice[0] is safe ONLY if element type does not contain Go pointers!
			if baseIdent, ok := unwrapParen(t.X).(*ast.Ident); ok {
				if eltType, isSlice := s.sliceElemType(baseIdent.Name); isSlice {
					if fc.typeContainsGoPointer(eltType, nil) {
						return fmt.Sprintf("passing address of element &%s[...] whose element type contains Go pointers", baseIdent.Name), true
					}
				}
			}
		}
	}

	// Case 2: Passing a Go pointer variable that points to a Go pointer / nested struct.
	if ident, ok := inner.(*ast.Ident); ok {
		if s.pointsToGoPtrs(ident.Name) && !s.isCAlloc(ident.Name) {
			return fmt.Sprintf("passing Go pointer %q referencing memory containing nested Go pointers", ident.Name), true
		}
	}

	return fc.pointeeWithGoPointers(s, inner)
}

func (fc *fileContext) compositeLitHasGoPointers(s *funcScope, comp *ast.CompositeLit) bool {
	for _, elt := range comp.Elts {
		val := elt
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			val = kv.Value
		}
		val = unwrapParen(val)
		switch v := val.(type) {
		case *ast.CompositeLit:
			return true
		case *ast.UnaryExpr:
			if v.Op == token.AND {
				return true
			}
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				return true
			}
		case *ast.FuncLit:
			return true
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && (id.Name == "make" || id.Name == "new") {
				return true
			}
			if fc.isUnsafePointerCall(v) {
				if len(v.Args) == 1 {
					if unpinned, _ := fc.isUnpinnedGoPointerExpr(s, v.Args[0]); unpinned {
						return true
					}
				}
			}
		case *ast.Ident:
			if s.isGoPtr(v.Name) || s.hasGoPtrs(v.Name) || s.isStringVar(v.Name) {
				return true
			}
		}
	}
	return false
}

func (fc *fileContext) typeContainsGoPointer(expr ast.Expr, visiting map[string]bool) bool {
	if expr == nil {
		return false
	}
	expr = unwrapParen(expr)
	switch t := expr.(type) {
	case *ast.StarExpr:
		// A *C.T field typically holds a C pointer; non-C pointers hold Go pointers.
		return !fc.isCTypeExpr(t.X)
	case *ast.ArrayType:
		if t.Len == nil {
			return true // slice
		}
		return fc.typeContainsGoPointer(t.Elt, visiting)
	case *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		return true
	case *ast.StructType:
		return fc.structContainsGoPointer(t, visiting)
	case *ast.SelectorExpr:
		return fc.isUnsafePointerType(t)
	case *ast.Ident:
		if t.Name == "string" || t.Name == "any" || t.Name == "error" {
			return true
		}
		if visiting == nil {
			visiting = make(map[string]bool)
		}
		if visiting[t.Name] {
			return false
		}
		visiting[t.Name] = true
		if st, ok := fc.structTypes[t.Name]; ok {
			return fc.structContainsGoPointer(st, visiting)
		}
		if alias, ok := fc.typeAliases[t.Name]; ok {
			return fc.typeContainsGoPointer(alias, visiting)
		}
		if st, ok := fc.pkg.structs[t.Name]; ok {
			return fc.structContainsGoPointer(st, visiting)
		}
		if other, ok := fc.pkg.others[t.Name]; ok {
			return fc.typeContainsGoPointer(other, visiting)
		}
	}
	return false
}

func (fc *fileContext) structContainsGoPointer(st *ast.StructType, visiting map[string]bool) bool {
	if st == nil || st.Fields == nil {
		return false
	}
	for _, field := range st.Fields.List {
		if fc.typeContainsGoPointer(field.Type, visiting) {
			return true
		}
	}
	return false
}

func (fc *fileContext) isCMemoryTarget(s *funcScope, lhs ast.Expr) bool {
	lhs = unwrapParen(lhs)
	switch t := lhs.(type) {
	case *ast.SelectorExpr:
		if base, ok := unwrapParen(t.X).(*ast.Ident); ok {
			if base.Name == "C" || s.isCAlloc(base.Name) {
				return true
			}
		}
	case *ast.StarExpr:
		if base, ok := unwrapParen(t.X).(*ast.Ident); ok {
			if s.isCAlloc(base.Name) {
				return true
			}
		}
	case *ast.IndexExpr:
		if base, ok := unwrapParen(t.X).(*ast.Ident); ok {
			if s.isCAlloc(base.Name) {
				return true
			}
		}
	}
	return false
}

func (fc *fileContext) isUnpinnedGoPointerExpr(s *funcScope, expr ast.Expr) (bool, string) {
	inner := fc.unwrapPointerCasts(expr)
	switch e := inner.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			root := extractRootIdentName(e.X)
			if root != "" {
				if s.isCAlloc(root) || s.isPinnedTarget(root) {
					return false, ""
				}
				return true, "&" + root
			}
			if _, ok := unwrapParen(e.X).(*ast.CompositeLit); ok {
				return true, "&composite"
			}
		}
	case *ast.Ident:
		if s.isGoPtr(e.Name) && !s.isCAlloc(e.Name) && !s.isPinnedTarget(e.Name) {
			return true, e.Name
		}
	case *ast.CallExpr:
		if fc.isUnsafeSliceDataCall(e) || fc.isUnsafeStringDataCall(e) {
			if len(e.Args) == 1 {
				root := extractRootIdentName(e.Args[0])
				if root != "" && !s.isPinnedTarget(root) {
					return true, root
				}
			}
		}
	}
	return false, ""
}

func (fc *fileContext) unwrapPointerCasts(expr ast.Expr) ast.Expr {
	for {
		expr = unwrapParen(expr)
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return expr
		}
		if fc.isUnsafePointerCall(call) {
			expr = call.Args[0]
			continue
		}
		if star, ok := unwrapParen(call.Fun).(*ast.StarExpr); ok {
			if fc.isCTypeExpr(star.X) {
				expr = call.Args[0]
				continue
			}
		}
		return expr
	}
}

func (fc *fileContext) exprSmugglesGoPointerAsUintptr(s *funcScope, expr ast.Expr) bool {
	expr = unwrapParen(expr)
	if call, ok := expr.(*ast.CallExpr); ok {
		if fc.isUintptrCall(call) && len(call.Args) == 1 {
			if unpinned, _ := fc.isUnpinnedGoPointerExpr(s, call.Args[0]); unpinned {
				return true
			}
			if innerCall, ok := unwrapParen(call.Args[0]).(*ast.CallExpr); ok && fc.isUnsafePointerCall(innerCall) {
				if len(innerCall.Args) == 1 {
					if unpinned, _ := fc.isUnpinnedGoPointerExpr(s, innerCall.Args[0]); unpinned {
						return true
					}
				}
			}
		}
	}
	if ident, ok := expr.(*ast.Ident); ok {
		if _, tainted := s.lookupTaintedUintptr(ident.Name); tainted {
			return true
		}
	}
	return false
}

func (fc *fileContext) isCCallbackArg(fnName string, arg ast.Expr) bool {
	arg = unwrapParen(arg)
	// Explicit CGo function pointer cast: (*[0]byte)(C.fn) or unsafe.Pointer(C.fn)
	if call, ok := arg.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if fc.isUnsafePointerCall(call) {
			return fc.isCCallbackArg(fnName, call.Args[0])
		}
		if star, ok := unwrapParen(call.Fun).(*ast.StarExpr); ok {
			if arr, ok := star.X.(*ast.ArrayType); ok && arr.Len != nil {
				if v, ok := evalConstInt(arr.Len); ok && v == 0 {
					return isCSymbolExpr(call.Args[0])
				}
			}
		}
	}
	sel, ok := arg.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "C" {
		return false
	}
	name := sel.Sel.Name
	if isIgnoredCSymbol(name) {
		return false
	}
	return hasCallbackHint(name) || hasCallbackHint(fnName)
}

func isCSymbolExpr(expr ast.Expr) bool {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "C" {
		return false
	}
	return !isIgnoredCSymbol(sel.Sel.Name)
}

func isIgnoredCSymbol(name string) bool {
	if strings.HasPrefix(name, "sizeof_") || name == "NULL" || isCGoHelperOrScalarType(name) || isAllUpperIdent(name) {
		return true
	}
	switch name {
	case "stdin", "stdout", "stderr", "errno":
		return true
	}
	return false
}

var callbackHintTokens = []string{
	"cb",
	"callback",
	"handler",
	"hook",
	"trampoline",
	"notify",
	"on_",
	"dispatch",
	"visitor",
	"thread",
	"worker",
	"entry",
	"listener",
	"invoke",
}

func hasCallbackHint(name string) bool {
	lower := strings.ToLower(name)
	for _, tok := range callbackHintTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func (fc *fileContext) isGoFuncValueExpr(s *funcScope, arg ast.Expr) bool {
	arg = unwrapParen(arg)
	if _, ok := arg.(*ast.FuncLit); ok {
		return true
	}
	if ident, ok := arg.(*ast.Ident); ok && s.isFuncVar(ident.Name) {
		return true
	}
	return false
}

func (fc *fileContext) exprTaintedUintptrReason(s *funcScope, expr ast.Expr) (string, bool) {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.CallExpr:
		if fc.isUintptrCall(e) && len(e.Args) == 1 {
			// uintptr(i) of a plain integer is an offset, not a pointer address.
			if _, isConst := evalConstInt(e.Args[0]); !isConst && !fc.isIntegerExpr(s, e.Args[0]) {
				return "uintptr conversion", true
			}
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Pointer" || sel.Sel.Name == "UnsafeAddr" {
				if len(fc.reflectPkgs) > 0 && fc.isReflectValueExpr(s, sel.X) {
					return "reflect.Value." + sel.Sel.Name + "()", true
				}
			}
		}
	case *ast.SelectorExpr:
		if e.Sel.Name == "Data" {
			if ident, ok := unwrapParen(e.X).(*ast.Ident); ok {
				if s.isSliceHeaderPtr(ident.Name) {
					return "SliceHeader/StringHeader.Data", true
				}
				if _, isHdr := s.lookupSliceHeader(ident.Name); isHdr {
					return "SliceHeader/StringHeader.Data", true
				}
			}
		}
	case *ast.Ident:
		if reason, ok := s.lookupTaintedUintptr(e.Name); ok {
			return reason, true
		}
	case *ast.BinaryExpr:
		if _, ok := fc.exprTaintedUintptrReason(s, e.X); ok {
			return "derived uintptr arithmetic", true
		}
		if _, ok := fc.exprTaintedUintptrReason(s, e.Y); ok {
			return "derived uintptr arithmetic", true
		}
	case *ast.UnaryExpr:
		if reason, ok := fc.exprTaintedUintptrReason(s, e.X); ok {
			return reason, true
		}
	}
	return "", false
}

// isUintptrValue reports whether expr is a uintptr variable or arithmetic with one.
func (fc *fileContext) isUintptrValue(s *funcScope, expr ast.Expr) bool {
	switch e := unwrapParen(expr).(type) {
	case *ast.Ident:
		return s.isAnyUintptr(e.Name)
	case *ast.BinaryExpr:
		switch e.Op {
		case token.SHL, token.SHR:
			return fc.isUintptrValue(s, e.X)
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.AND, token.OR, token.XOR, token.AND_NOT:
			return fc.isUintptrValue(s, e.X) || fc.isUintptrValue(s, e.Y)
		}
	case *ast.UnaryExpr:
		return e.Op == token.XOR && fc.isUintptrValue(s, e.X)
	}
	return false
}

// isIntegerExpr reports whether expr is syntactically known to be a non-pointer integer:
// integer literals, len/cap, unsafe.Sizeof/Offsetof/Alignof, non-uintptr integer conversions of
// integer operands, variables declared with such a type, and arithmetic over those.
func (fc *fileContext) isIntegerExpr(s *funcScope, expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Kind == token.INT
	case *ast.Ident:
		return s.isIntVar(e.Name)
	case *ast.BinaryExpr:
		return fc.isIntegerExpr(s, e.X) && fc.isIntegerExpr(s, e.Y)
	case *ast.UnaryExpr:
		return e.Op != token.AND && fc.isIntegerExpr(s, e.X)
	case *ast.CallExpr:
		switch fn := unwrapParen(e.Fun).(type) {
		case *ast.Ident:
			switch fn.Name {
			case "len", "cap":
				return true
			case "int", "int8", "int16", "int32", "int64",
				"uint", "uint8", "uint16", "uint32", "uint64", "byte", "rune":
				// int(uintptr(p)) still carries an address; only trust integer operands.
				return len(e.Args) == 1 && fc.isIntegerExpr(s, e.Args[0])
			}
		case *ast.SelectorExpr:
			if fc.isUnsafeFunc(e, "Sizeof") || fc.isUnsafeFunc(e, "Offsetof") || fc.isUnsafeFunc(e, "Alignof") {
				return true
			}
		}
	}
	return false
}

// isAddressOf reports whether n is an &x expression. The address of a uintptr variable is a
// real pointer (*uintptr), so identifiers under & must not count as uintptr values.
func isAddressOf(n ast.Node) bool {
	u, ok := n.(*ast.UnaryExpr)
	return ok && u.Op == token.AND
}

// isPointerFuncCall reports whether n calls a function of this package that
// returns a typed pointer.
func (fc *fileContext) isPointerFuncCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	ident, ok := call.Fun.(*ast.Ident)
	return ok && fc.pkg.pointerFuncs[ident.Name]
}

// indirectOperand returns x for x.f and x[i]. The field name is not a variable,
// and an index selects a value without becoming part of it.
func indirectOperand(n ast.Node) ast.Expr {
	switch e := n.(type) {
	case *ast.SelectorExpr:
		return e.X
	case *ast.IndexExpr:
		return e.X
	}
	return nil
}

func (fc *fileContext) findTaintedUintptrInExpr(s *funcScope, expr ast.Expr) (string, string) {
	var foundName, foundReason string
	ast.Inspect(expr, func(n ast.Node) bool {
		if foundName != "" || isAddressOf(n) || fc.isPointerFuncCall(n) {
			return false
		}
		if x := indirectOperand(n); x != nil {
			foundName, foundReason = fc.findTaintedUintptrInExpr(s, x)
			return false
		}
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if reason, tainted := s.lookupTaintedUintptr(ident.Name); tainted {
			foundName = ident.Name
			foundReason = reason
			return false
		}
		return true
	})
	return foundName, foundReason
}

func (fc *fileContext) findAnyUintptrIdentInExpr(s *funcScope, expr ast.Expr) string {
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" || isAddressOf(n) || fc.isPointerFuncCall(n) {
			return false
		}
		if x := indirectOperand(n); x != nil {
			found = fc.findAnyUintptrIdentInExpr(s, x)
			return false
		}
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if s.isAnyUintptr(ident.Name) {
			found = ident.Name
			return false
		}
		return true
	})
	return found
}

func (fc *fileContext) hasInlineUintptrPtrConversion(s *funcScope, expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if fc.isUintptrCall(call) && len(call.Args) == 1 {
			if _, isConst := evalConstInt(call.Args[0]); !isConst {
				found = true
				return false
			}
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Pointer" || sel.Sel.Name == "UnsafeAddr" {
				if len(fc.reflectPkgs) > 0 && fc.isReflectValueExpr(s, sel.X) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func (fc *fileContext) containsUintptrCall(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && fc.isUintptrCall(call) {
			found = true
			return false
		}
		return true
	})
	return found
}

func (fc *fileContext) countPointerUintptrCalls(s *funcScope, expr ast.Expr) int {
	count := 0
	ast.Inspect(expr, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !fc.isUintptrCall(call) || len(call.Args) != 1 {
			return true
		}
		if fc.isPointerExpr(s, call.Args[0]) {
			count++
		}
		return true
	})
	return count
}

func (fc *fileContext) isPointerExpr(s *funcScope, expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.CallExpr:
		return fc.isUnsafePointerCall(e) || fc.isUnsafeAddCall(e)
	case *ast.UnaryExpr:
		return e.Op == token.AND
	case *ast.Ident:
		return s.isUnsafePtr(e.Name) || s.isGoPtr(e.Name) || s.isCAlloc(e.Name)
	}
	return false
}

func (fc *fileContext) isUnsafeOrForeignPtrArg(s *funcScope, expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.CallExpr:
		return fc.isUnsafePointerCall(e) || fc.isUnsafeAddCall(e) || fc.isCAllocExpr(s, e)
	case *ast.Ident:
		return s.isUnsafePtr(e.Name) || s.isCAlloc(e.Name) || s.isGoPtr(e.Name)
	}
	return false
}

func (fc *fileContext) isUintptrCall(expr ast.Expr) bool {
	call, ok := unwrapParen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	ident, ok := call.Fun.(*ast.Ident)
	return ok && ident.Name == "uintptr"
}

func (fc *fileContext) isUnsafeFunc(call *ast.CallExpr, name string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.unsafePkgs[pkg.Name]
}

func (fc *fileContext) isUnsafePointerCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "Pointer")
}

func (fc *fileContext) isUnsafeAddCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "Add")
}

func (fc *fileContext) isUnsafeSliceCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "Slice")
}

func (fc *fileContext) isUnsafeStringCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "String")
}

func (fc *fileContext) isUnsafeSliceDataCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "SliceData")
}

func (fc *fileContext) isUnsafeStringDataCall(call *ast.CallExpr) bool {
	return fc.isUnsafeFunc(call, "StringData")
}

func (fc *fileContext) isUnsafePointerType(expr ast.Expr) bool {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Pointer" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.unsafePkgs[pkg.Name]
}

func (fc *fileContext) reflectHeaderKind(expr ast.Expr) (string, bool) {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || !fc.reflectPkgs[pkg.Name] {
		return "", false
	}
	if sel.Sel.Name == "SliceHeader" || sel.Sel.Name == "StringHeader" {
		return sel.Sel.Name, true
	}
	return "", false
}

func (fc *fileContext) isReflectValueType(expr ast.Expr) bool {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Value" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.reflectPkgs[pkg.Name]
}

func (fc *fileContext) isReflectValueOfCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || !fc.reflectPkgs[pkg.Name] {
		return false
	}
	return sel.Sel.Name == "ValueOf" || sel.Sel.Name == "New" || sel.Sel.Name == "Zero"
}

func (fc *fileContext) isReflectValueExpr(s *funcScope, expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.Ident:
		return s.isReflectVal(e.Name)
	case *ast.CallExpr:
		if fc.isReflectValueOfCall(e) {
			return true
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			return fc.isReflectValueExpr(s, sel.X)
		}
	}
	return false
}

func (fc *fileContext) isRuntimePinnerType(expr ast.Expr) bool {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Pinner" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.runtimePkgs[pkg.Name]
}

func (fc *fileContext) isPinnerInitExpr(expr ast.Expr) bool {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return fc.isRuntimePinnerType(e.Type)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if comp, ok := unwrapParen(e.X).(*ast.CompositeLit); ok {
				return fc.isRuntimePinnerType(comp.Type)
			}
		}
	}
	return false
}

func (fc *fileContext) isCGoHandleType(expr ast.Expr) bool {
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Handle" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.cgoPkgs[pkg.Name]
}

func (fc *fileContext) isCGoNewHandleCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "NewHandle" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && fc.cgoPkgs[pkg.Name]
}

func (fc *fileContext) isCTypeExpr(expr ast.Expr) bool {
	if !fc.hasCGo {
		return false
	}
	sel, ok := unwrapParen(expr).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "C"
}

func (fc *fileContext) isAnyCCall(call *ast.CallExpr) bool {
	if !fc.hasCGo {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "C"
}

func (fc *fileContext) isCAllocExpr(s *funcScope, expr ast.Expr) bool {
	if !fc.hasCGo {
		return false
	}
	expr = unwrapParen(expr)
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	// Direct C.malloc / C.calloc / C.realloc / C.CString / C.CBytes
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "C" {
			switch sel.Sel.Name {
			case "malloc", "calloc", "realloc", "aligned_alloc", "strdup", "strndup", "CString", "CBytes":
				return true
			}
		}
	}
	// Type cast (*C.struct_foo)(C.malloc(...))
	if star, ok := unwrapParen(call.Fun).(*ast.StarExpr); ok && fc.isCTypeExpr(star.X) {
		if len(call.Args) == 1 {
			if fc.isCAllocExpr(s, call.Args[0]) {
				return true
			}
			if id, ok := unwrapParen(call.Args[0]).(*ast.Ident); ok && s.isCAlloc(id.Name) {
				return true
			}
		}
	}
	return false
}

func unwrapParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func extractRootIdentName(expr ast.Expr) string {
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return extractRootIdentName(e.X)
		}
	case *ast.IndexExpr:
		return extractRootIdentName(e.X)
	case *ast.SelectorExpr:
		return extractRootIdentName(e.X)
	case *ast.CallExpr:
		if len(e.Args) == 1 {
			return extractRootIdentName(e.Args[0])
		}
	}
	return ""
}

func isNegativeExpr(expr ast.Expr) bool {
	expr = unwrapParen(expr)
	if v, ok := evalConstInt(expr); ok && v < 0 {
		return true
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		return true
	}
	return false
}

func evalConstInt(expr ast.Expr) (int64, bool) {
	if expr == nil {
		return 0, false
	}
	expr = unwrapParen(expr)
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return 0, false
		}
		v, err := strconv.ParseInt(e.Value, 0, 64)
		if err != nil {
			// Handle large unsigned literals like 0x7fffffff
			uv, uerr := strconv.ParseUint(e.Value, 0, 64)
			if uerr != nil || uv > (1<<63-1) {
				return 0, false
			}
			return int64(uv), true
		}
		return v, true
	case *ast.UnaryExpr:
		v, ok := evalConstInt(e.X)
		if !ok {
			return 0, false
		}
		switch e.Op {
		case token.SUB:
			return -v, true
		case token.ADD:
			return v, true
		}
	case *ast.BinaryExpr:
		lx, lok := evalConstInt(e.X)
		ry, rok := evalConstInt(e.Y)
		if !lok || !rok {
			return 0, false
		}
		switch e.Op {
		case token.ADD:
			return lx + ry, true
		case token.SUB:
			return lx - ry, true
		case token.MUL:
			return lx * ry, true
		case token.QUO:
			if ry == 0 {
				return 0, false
			}
			return lx / ry, true
		case token.SHL:
			if ry < 0 || ry >= 63 {
				return 0, false
			}
			return lx << uint(ry), true
		case token.SHR:
			if ry < 0 || ry >= 63 {
				return 0, false
			}
			return lx >> uint(ry), true
		}
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok && pkg.Name == "math" {
			switch e.Sel.Name {
			case "MaxInt32":
				return (1 << 31) - 1, true
			case "MaxUint32":
				return (1 << 32) - 1, true
			case "MaxInt16":
				return (1 << 15) - 1, true
			}
		}
	}
	return 0, false
}

var cgoHelpersAndScalars = map[string]bool{
	"CString":       true,
	"CBytes":        true,
	"GoString":      true,
	"GoStringN":     true,
	"GoBytes":       true,
	"char":          true,
	"schar":         true,
	"uchar":         true,
	"short":         true,
	"ushort":        true,
	"int":           true,
	"uint":          true,
	"long":          true,
	"ulong":         true,
	"longlong":      true,
	"ulonglong":     true,
	"float":         true,
	"double":        true,
	"complexfloat":  true,
	"complexdouble": true,
	"bool":          true,
	"_Bool":         true,
	"size_t":        true,
	"ssize_t":       true,
	"ptrdiff_t":     true,
	"intptr_t":      true,
	"uintptr_t":     true,
	"int8_t":        true,
	"uint8_t":       true,
	"int16_t":       true,
	"uint16_t":      true,
	"int32_t":       true,
	"uint32_t":      true,
	"int64_t":       true,
	"uint64_t":      true,
}

func isCGoHelperOrScalarType(name string) bool {
	return cgoHelpersAndScalars[name]
}

var cgoRetentionTokens = []string{
	"register",
	"set_callback",
	"setcallback",
	"set_handler",
	"sethandler",
	"set_context",
	"setcontext",
	"set_userdata",
	"setuserdata",
	"store_",
	"retain",
	"async_",
	"submit_",
	"enqueue",
	"schedule",
	"attach_",
	"spawn_",
	"add_callback",
	"add_listener",
	"subscribe",
	"watch_",
}

func isCGoRetentionFunction(name string) bool {
	lower := strings.ToLower(name)
	for _, tok := range cgoRetentionTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isAllUpperIdent(name string) bool {
	hasLetter := false
	for _, r := range name {
		if r >= 'a' && r <= 'z' {
			return false
		}
		if r >= 'A' && r <= 'Z' {
			hasLetter = true
		}
	}
	return hasLetter
}

func getLineSnippet(lines []string, line int) string {
	if line > 0 && line <= len(lines) {
		return strings.TrimSpace(lines[line-1])
	}
	return ""
}
