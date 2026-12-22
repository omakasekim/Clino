# Clino: AST-Level unsafe.Pointer & CGo Boundary Escape Auditor

Clino is a zero-external-dependency static analysis tool built atop Go's compiler toolchain (`go/ast`, `go/parser`, `go/token`) that traces memory lifecycle invariants across native C-ABI, FFI, and WebAssembly boundaries.

It specifically flags subtle undefined behavior patterns where standard linters remain silent:
1. Converting intermediate `uintptr` variables back into `unsafe.Pointer`.
2. Passing Go-managed structs containing nested internal pointers across `C.func()` boundaries.
3. Mutating slices or strings using deprecated `reflect.SliceHeader` or `reflect.StringHeader`.

## Why AST-Level Boundary Auditing

Go's garbage collector operates concurrently and can move or collect memory when no typed pointer points to it. The official `unsafe.Pointer` documentation defines strict conversion patterns (Rules 1 through 6).

A common, dangerous pattern occurs when developers store `uintptr` in an intermediate variable:
```go
// UNDEFINED BEHAVIOR: Violates Go Rule 3
u := uintptr(ptr)
// If the GC runs here, it does not trace 'u' as a live pointer.
// The referenced object may be reclaimed or moved before the next line!
p := unsafe.Pointer(u + offset)
```

Clino analyzes AST assignment nodes and variable bindings, ensuring that any `uintptr` arithmetic is evaluated atomically within a single call expression (`unsafe.Pointer(uintptr(p) + offset)`), guaranteeing that the pointer remains rooted throughout the transformation.

## Dual Operational Procedures

Clino supports two operational modes for local development and CI pipelines:

### 1. Fast Mode (`--mode fast`)
- Rapid syntactic AST inspection across whole repositories.
- Completes in microseconds (< 500 microseconds on 50+ files).
- Ideal for pre-commit Git hooks and IDE save actions.
- Emits diagnostic warnings without halting build execution.

### 2. Strict Mode (`--mode strict`)
- Production and CI release gatekeeper.
- Treats any memory hazard (`CLINO-001`, `CLINO-002`) as a fatal error.
- Returns non-zero exit code (`exit 1`) to block pull requests containing undefined memory behavior.

## Violation Rules Matrix

| Rule ID | Hazard Name | Severity | Description |
| :--- | :--- | :---: | :--- |
| `CLINO-001-ILLEGAL-UINTPTR-CAST` | Illegal Intermediate Uintptr Cast | ERROR | Converting a stored `uintptr` variable to `unsafe.Pointer`. Arithmetic must be atomic. |
| `CLINO-002-CGO-INTERNAL-POINTER` | CGo Nested Pointer Violation | ERROR | Passing a pointer containing Go pointer fields to CGo violates Go runtime pointer rules. |
| `CLINO-003-UNSAFE-SLICE-HEADER` | Deprecated SliceHeader Cast | WARNING | Deprecated `reflect.SliceHeader`. Use `unsafe.Slice` in Go 1.17+. |
| `CLINO-004-FFI-STACK-ESCAPE` | Stack Pointer FFI Escape | ERROR | Passing address of stack variable to C function that retains reference. |
| `CLINO-005-UNSAFE-STRING-HEADER` | Deprecated StringHeader Cast | WARNING | Deprecated `reflect.StringHeader`. Use `unsafe.String` in Go 1.20+. |

## Quickstart

### Build Binary
Compile using Go 1.23+:
```bash
go build -o bin/clino ./cmd/clino
```

### Audit Current Repository
Run Clino across all Go packages:
```bash
# Fast mode for local development
./bin/clino --dir . --mode fast

# Strict mode for CI enforcement
./bin/clino --dir . --mode strict
```

## Reports, Filtering and Suppression (0.2.0)

```bash
# List the rule matrix with severities and CWE mappings
clino -list-rules

# SARIF for GitHub code scanning
clino -dir . -mode strict -format sarif -output clino.sarif

# Only errors from two rules, skipping generated code
clino -dir . -rules CLINO-001,CLINO-007 -min-severity error -exclude gen,testdata

# Fail CI on warnings as well as errors
clino -dir . -fail-on warning
```

Suppress a reviewed finding on the same line or the line below the comment:

```go
// clino:ignore CLINO-007 -- the header sits 8 bytes before the payload
hdr := unsafe.Add(p, -8)
```

Suppressed findings are counted in the report summary so they stay visible in review.

## Performance & Speed

Measured on the Go 1.27 standard library source (`$GOROOT/src`: 5,885 files, 2.4 million lines) on an Apple silicon Mac:

- **Scan Speed**: about 4.5 million lines per second with the default worker count (0.53 s wall time), about 1.4 million lines per second with `--workers 1` (1.7 s).
- **Memory Footprint**: peak RSS about 12 MB on a small repository such as this one, about 70 MB with `--workers 1` and about 200 MB with the default worker count on the full standard library.
- **Zero Dependencies**: Pure Go standard library compiler toolchain (`go/parser`, `go/ast`).

## 0.2.1

- `CLINO-001` no longer flags valid code that only looks like a uintptr round trip: taking the address of a `uintptr` variable (`unsafe.Pointer(&u)`, common in syscall wrappers) and adding an integer offset derived from an integer value (`offset := uintptr(i) * size; unsafe.Pointer(uintptr(p) + offset)`). On the Go standard library this removes 97 of 189 `CLINO-001` findings and adds none; real round trips such as `u := uintptr(unsafe.Pointer(p)); unsafe.Pointer(u)` are still reported.
- CI tests on the two supported Go releases and runs `govulncheck`.

## License

MIT License - Copyright (c) 2026 Jeong Hoon Kim
