# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2027-01-02

### Changed, please check before you upgrade
- `CLINO-001` and `CLINO-002` find more, so code that was clean with 0.3.0 can have new findings, and a CI job in strict
  mode can fail on them. Each one names its line; a use you have checked can be marked `// clino:ignore RULE -- reason`.

### Fixed
- A package with a subdirectory was audited in pieces, because the subdirectory's files sort between its own. Types
  declared in the other piece were unknown, so `CLINO-002` findings went missing.
- `CLINO-001` knew only `uintptr` variables. It now also reports stored addresses in struct fields, array, slice and map
  elements, results of functions and methods, and named `uintptr` types, when the package declares them. On the Go 1.27
  standard library it finds 256 of the 304 lines that `go vet -unsafeptr` reports on Linux, up from 75; most of the rest
  come from functions of imported packages.
- `CLINO-002` missed Go pointers in the memory behind a function result, a field (`&t.inner`), an array or slice element
  reached through a field, a named slice type, `unsafe.SliceData(s)`, a range variable or a type assertion. Of 23 calls
  on which `cgocheck` panics it now reports 22, up from 5.
- The reports, SARIF included, said version 0.2.1 in the 0.3.0 release.

## [0.3.0] - 2026-12-24

### Fixed
- Variables are now told apart by scope. A name that was a `uintptr` once was treated as one everywhere in the
  function, also after `:=` in another block, as a range variable, a closure parameter or a field of that name.
  A handle or pinner leaked in an inner block could be hidden by a later one of the same name.
- `CLINO-001` missed copies of `uintptr` parameters (`end := base + n`) and package variables declared below their use,
  and reported offsets from `n := len(x)` or a loop index, index expressions, and functions that return a pointer.
  On the Go 1.27 standard library 7 findings go and 12 come.
- `CLINO-002` did not know types declared in other files of the package.
- `CLINO-008` reported `cgo.Handle` variables that never held a handle, and handles stored in a struct literal or a
  package variable or sent on a channel. Its message varied between runs when a line had several.
- `// clino:ignore` with a misspelt rule suppressed every rule, and so did any comment that mentioned the directive.
  A reason that goes on over more comment lines now works.
- `//line` directives moved findings to lines that do not exist and broke suppression.
- `--dir` on a symbolic link audited nothing and reported CLEAN.
- One file that could not be read or parsed discarded the whole report. The other files are now reported, the result is
  `INCOMPLETE`, and the exit code is still 2. Dot files such as editor lock links are skipped.
- SARIF paths were relative to `--dir` instead of the repository, and spaces and `%` were not encoded.
- Control characters in audited source reached the terminal through the text report.
- `--output` replaces the file only after the whole report was written.
- `--dir`, `--file` and a positional path together, and broken `--exclude` patterns, were ignored in silence.

### Added
- A warning when there are no Go files to audit, tests for the command line, and `FuzzAuditSource`.

### Changed
- README: the matrix lists all eight rules, the claim of "< 500 microseconds on 50+ files" is replaced by a
  measurement, and the limits of an audit without type checking are stated.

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
