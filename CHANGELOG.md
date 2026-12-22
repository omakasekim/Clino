# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-22

### Fixed
- `CLINO-001` false positives: identifiers under `&` were treated as uintptr values, so `unsafe.Pointer(&u)` and `uintptr(unsafe.Pointer(&u))` for a `uintptr` variable `u` were reported, and `uintptr(i)` of a plain integer tainted offsets such as `offset := uintptr(i) * size` used in the valid `unsafe.Pointer(uintptr(p) + offset)` pattern. Integer-typed variables, literals, `len`/`cap`, `unsafe.Sizeof`/`Offsetof`/`Alignof` and integer conversions of integer operands are now recognised as non-pointer integers. On the Go 1.27 standard library `CLINO-001` findings drop from 189 to 92 with no new findings; laundering a pointer through `int(uintptr(...))` is still reported.
- README performance section replaced the unmeasured "< 8 MB RSS" claim with measured numbers, and the build prerequisite now matches `go.mod` (Go 1.23+).

### Changed
- CI runs the test suite on Go `oldstable` and `stable` (was the end-of-life Go 1.23 only) and adds a `govulncheck` step.

### Tests
- Added `uintptr_precision_test.go`: four false-positive guards taken from standard library patterns and four checks that real round trips stay flagged.

## [0.2.0] - 2026-11-20

### Added
- Rule registry with eight rules (`CLINO-001` to `CLINO-008`), each with severity, category, CWE mapping, description and remediation. List them with `--list-rules`.
- New rules: FFI stack escape into retaining C APIs (`CLINO-004`), `reflect.StringHeader` use (`CLINO-005`), direct slice and string header reinterpretation (`CLINO-006`), pointer arithmetic bounds such as negative `unsafe.Add`, negative `unsafe.Slice` lengths, integer-forged pointers and oversized fake arrays (`CLINO-007`), and CGo pinning hazards such as unbalanced `runtime.Pinner`, leaked `cgo.Handle`, Go closures passed to C and pointers smuggled through `C.uintptr_t` (`CLINO-008`).
- Scope-aware inspection that tracks uintptr taint, Go pointer provenance, C allocations and pinner state per function.
- Inline suppression with `// clino:ignore [RULE...] -- reason`, counted in the summary.
- Output formats `text`, `json` and SARIF 2.1.0 (`--format sarif`) for GitHub code scanning.
- Filtering with `--rules`, `--exclude-rules`, `--min-severity` and `--exclude`, an explicit `--fail-on` threshold, `--output`, and a parallel directory walker (`--workers`) with deterministic result ordering.
- Tests for every rule, false-positive guards, suppression, filtering, deterministic parallel audits, and JSON and SARIF schema checks.

### Changed
- Version numbering realigned with the published tag: the previous `1.0.0` heading is the `v0.1.0` release.

## [0.1.0] - 2026-11-08

### Added
- Initial release of Clino AST-level unsafe.Pointer and CGo boundary escape auditor in Go.
- AST parsing and control-flow pattern recognition for subtle Go memory safety hazards.
- Detection of illegal intermediate uintptr variables converted to unsafe.Pointer violating GC liveness.
- Detection of CGo rule violations when passing Go pointers containing nested internal pointers to C routines.
- Detection and warning of deprecated reflect.SliceHeader and reflect.StringHeader mutations.
- Dual procedure execution: `--mode fast` (syntactic AST checks in < 5ms) vs `--mode strict` (blocking CI gate with non-zero exit).
