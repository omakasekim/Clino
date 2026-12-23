# Clino: AST-Level unsafe.Pointer & CGo Boundary Escape Auditor

Clino is a zero-external-dependency static analysis tool built atop Go's compiler toolchain (`go/ast`, `go/parser`, `go/token`) that traces memory lifecycle invariants across native C-ABI, FFI, and WebAssembly boundaries.

It flags undefined behavior patterns, some of which `go vet` also knows in part, such as:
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

Clino analyzes AST assignment nodes and variable bindings, and reports `uintptr` arithmetic that is not done within a single call expression (`unsafe.Pointer(uintptr(p) + offset)`), the form in which the pointer stays rooted throughout.

It works on syntax, without type checking. Types and functions are looked up in the package that is being audited (with `--file`, in that file only), not in imported packages. A clean report is therefore not a proof, and a finding can be a false alarm that you suppress after review. For running code, also test with `-d=checkptr` and `GODEBUG=cgocheck=1`.

## Dual Operational Procedures

Clino supports two operational modes for local development and CI pipelines:

### 1. Fast Mode (`--mode fast`)
- Rapid syntactic AST inspection across whole repositories.
- Takes about 60 ms on `net/http` (157 files, 99,000 lines) on a busy Apple M4.
- Ideal for pre-commit Git hooks and IDE save actions.
- Emits diagnostic warnings without halting build execution.

### 2. Strict Mode (`--mode strict`)
- Production and CI release gatekeeper.
- Runs the same rules as fast mode, but any finding of severity ERROR fails the run.
- Returns non-zero exit code (`exit 1`) to block pull requests containing undefined memory behavior.

## Violation Rules Matrix

| Rule ID | Hazard Name | Severity | Description |
| :--- | :--- | :---: | :--- |
| `CLINO-001-ILLEGAL-UINTPTR-CAST` | Illegal Intermediate Uintptr Cast | ERROR | Converting a stored `uintptr` variable to `unsafe.Pointer`. Arithmetic must be atomic. |
| `CLINO-002-CGO-INTERNAL-POINTER` | CGo Nested Pointer Violation | ERROR | Passing a pointer containing Go pointer fields to CGo violates Go runtime pointer rules. |
| `CLINO-003-UNSAFE-SLICE-HEADER` | Deprecated SliceHeader Cast | WARNING | Deprecated `reflect.SliceHeader`. Use `unsafe.Slice` in Go 1.17+. |
| `CLINO-004-FFI-STACK-ESCAPE` | Stack Pointer FFI Escape | ERROR | Passing address of stack variable to C function that retains reference. |
| `CLINO-005-UNSAFE-STRING-HEADER` | Deprecated StringHeader Cast | WARNING | Deprecated `reflect.StringHeader`. Use `unsafe.String` in Go 1.20+. |
| `CLINO-006-UNSAFE-SLICE-CONVERSION` | Slice/String Header Conversion | ERROR | Standalone header values, and reinterpreting a slice or string header through `unsafe.Pointer`. |
| `CLINO-007-POINTER-ARITHMETIC-BOUNDS` | Pointer Arithmetic Bounds | ERROR | Negative offsets and lengths, pointers forged from integers, oversized fake arrays. |
| `CLINO-008-CGO-PINNING-HAZARD` | CGo Pinning Hazard | ERROR | Missing `Unpin`, leaked `cgo.Handle`, Go closures or pointers in a `uintptr` passed to C. |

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

Exit codes: 0 the audit ran and is below the threshold, 1 the threshold was reached, 2 bad command line, or files that could not be read or parsed. In the last case the report on the other files is still written, with the result `INCOMPLETE`.

SARIF paths are relative to the folder in which Clino is started, so start it in the root of the repository.

Suppress a reviewed finding on the same line or the line below the comment. The comment must start with `clino:ignore`; its reason may go on over several lines. Without a rule it covers all rules; with a misspelt `CLINO-` rule it covers none:

```go
// clino:ignore CLINO-007 -- the header sits 8 bytes before the payload
hdr := unsafe.Add(p, -8)
```

Suppressed findings are counted in the report summary so they stay visible in review.

## Performance & Speed

Measured on the Go 1.27 standard library source (`$GOROOT/src`: 5,885 files, 2.4 million lines) on an Apple silicon Mac (0.2.1 on a quiet machine):

- **Scan Speed**: about 4.5 million lines per second with the default worker count (0.53 s wall time), about 1.4 million lines per second with `--workers 1` (1.7 s).
- **Memory Footprint**: peak RSS about 12 MB on a small repository such as this one, about 70 MB with `--workers 1` and about 200 MB with the default worker count on the full standard library.
- **Current version**: measured in turn with 0.2.1 on a heavily loaded machine the time is about the same (0.9 s for both; 3.3 s against 2.9 s with `--workers 1`). Since the files of a package are now kept in memory together, peak RSS is higher: about 240 MB with `--workers 1` and about 330 MB with the default worker count.
- **Zero Dependencies**: Pure Go standard library compiler toolchain (`go/parser`, `go/ast`).

## 0.2.1

- `CLINO-001` no longer flags valid code that only looks like a uintptr round trip: taking the address of a `uintptr` variable (`unsafe.Pointer(&u)`, common in syscall wrappers) and adding an integer offset derived from an integer value (`offset := uintptr(i) * size; unsafe.Pointer(uintptr(p) + offset)`). On the Go standard library this removes 97 of 189 `CLINO-001` findings and adds none; real round trips such as `u := uintptr(unsafe.Pointer(p)); unsafe.Pointer(u)` are still reported.
- CI tests on the two supported Go releases and runs `govulncheck`.

## Development

```bash
go vet ./...
go test -race ./...
go test -run '^$' -fuzz FuzzAuditSource -fuzztime 60s ./pkg/analyzer
```

## License

MIT License - Copyright (c) 2026 Jeong Hoon Kim
