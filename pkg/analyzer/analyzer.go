package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Violation represents a single static analysis finding.
type Violation struct {
	Rule        RuleID `json:"rule"`
	Severity    string `json:"severity"` // ERROR, WARNING
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	Function    string `json:"function,omitempty"`
	Message     string `json:"message"`
	Snippet     string `json:"snippet"`
	Remediation string `json:"remediation,omitempty"`
	CWE         string `json:"cwe,omitempty"`
}

func (v Violation) String() string {
	loc := fmt.Sprintf("%s:%d:%d", v.File, v.Line, v.Column)
	if v.Function != "" {
		return fmt.Sprintf("[%s] (%s) %s (%s): %s\n    Code: %s",
			v.Rule, v.Severity, loc, v.Function, v.Message, v.Snippet)
	}
	return fmt.Sprintf("[%s] (%s) %s: %s\n    Code: %s",
		v.Rule, v.Severity, loc, v.Message, v.Snippet)
}

// Mode controls the default audit behavior.
type Mode string

const (
	ModeFast   Mode = "fast"   // Syntactic AST inspection (non-blocking by default)
	ModeStrict Mode = "strict" // Deep boundary checking with non-zero exit codes
)

// Options configures rule filtering, path exclusions, severity thresholds, and concurrency.
type Options struct {
	Mode         Mode
	IncludeRules []RuleID
	ExcludeRules []RuleID
	MinSeverity  string
	ExcludePaths []string
	Workers      int
}

// AuditSummary captures aggregate telemetry for an audit run.
type AuditSummary struct {
	FilesScanned    int            `json:"files_scanned"`
	LinesScanned    int            `json:"lines_scanned"`
	TotalViolations int            `json:"total_violations"`
	Errors          int            `json:"errors"`
	Warnings        int            `json:"warnings"`
	Suppressed      int            `json:"suppressed"`
	ByRule          map[RuleID]int `json:"by_rule"`
	DurationMS      float64        `json:"duration_ms"`
}

// AuditReport is the structured result of auditing a source buffer, file, or directory.
type AuditReport struct {
	Target     string       `json:"target"`
	Mode       Mode         `json:"mode"`
	Violations []Violation  `json:"violations"`
	Summary    AuditSummary `json:"summary"`
	// Failures lists files that could not be read or parsed. The report covers the others.
	Failures []string `json:"failures,omitempty"`
}

// Auditor performs concurrency-safe AST analysis for Go unsafe.Pointer and CGo hazards.
type Auditor struct {
	mode         Mode
	includeRules map[RuleID]bool
	excludeRules map[RuleID]bool
	minSevRank   int
	excludePaths []string
	workers      int
}

// New creates an Auditor with default options for the specified mode.
func New(mode Mode) *Auditor {
	return NewWithOptions(Options{Mode: mode})
}

// NewWithOptions creates a configured Auditor. The returned Auditor is safe for concurrent use.
func NewWithOptions(opts Options) *Auditor {
	mode := opts.Mode
	if mode == "" {
		mode = ModeFast
	}

	var inc map[RuleID]bool
	if len(opts.IncludeRules) > 0 {
		inc = make(map[RuleID]bool, len(opts.IncludeRules))
		for _, r := range opts.IncludeRules {
			inc[r] = true
		}
	}

	var exc map[RuleID]bool
	if len(opts.ExcludeRules) > 0 {
		exc = make(map[RuleID]bool, len(opts.ExcludeRules))
		for _, r := range opts.ExcludeRules {
			exc[r] = true
		}
	}

	minRank := SeverityRank(opts.MinSeverity)
	if minRank == 0 {
		minRank = SeverityRank(SeverityWarning)
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}

	excludePaths := make([]string, 0, len(opts.ExcludePaths))
	for _, p := range opts.ExcludePaths {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			excludePaths = append(excludePaths, trimmed)
		}
	}

	return &Auditor{
		mode:         mode,
		includeRules: inc,
		excludeRules: exc,
		minSevRank:   minRank,
		excludePaths: excludePaths,
		workers:      workers,
	}
}

// Mode returns the configured audit mode.
func (a *Auditor) Mode() Mode {
	return a.mode
}

func (a *Auditor) allowsViolation(v Violation) bool {
	if len(a.includeRules) > 0 && !a.includeRules[v.Rule] {
		return false
	}
	if len(a.excludeRules) > 0 && a.excludeRules[v.Rule] {
		return false
	}
	if SeverityRank(v.Severity) < a.minSevRank {
		return false
	}
	return true
}

// AuditSource parses and inspects Go source code in memory.
func (a *Auditor) AuditSource(filename string, src []byte) ([]Violation, error) {
	rep, err := a.AuditSourceReport(filename, src)
	if err != nil {
		return nil, err
	}
	return rep.Violations, nil
}

// AuditSourceReport parses and inspects Go source code in memory and returns a full report.
func (a *Auditor) AuditSourceReport(filename string, src []byte) (*AuditReport, error) {
	start := time.Now()
	violations, suppressed, lineCount, err := a.auditSourceInternal(filename, src)
	if err != nil {
		return nil, err
	}
	sortViolations(violations)
	return buildReport(filename, a.mode, violations, 1, lineCount, suppressed, time.Since(start)), nil
}

// AuditFile reads and inspects a single Go source file.
func (a *Auditor) AuditFile(path string) ([]Violation, error) {
	rep, err := a.AuditFileReport(path)
	if err != nil {
		return nil, err
	}
	return rep.Violations, nil
}

// AuditFileReport reads and inspects a single Go source file and returns a full report.
func (a *Auditor) AuditFileReport(path string) (*AuditReport, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return a.AuditSourceReport(path, src)
}

// AuditDirectory recursively walks a directory and audits all .go files.
func (a *Auditor) AuditDirectory(root string) ([]Violation, error) {
	rep, err := a.AuditDirectoryReport(root)
	if err != nil {
		return nil, err
	}
	return rep.Violations, nil
}

// AuditDirectoryReport recursively walks a directory, audits all .go files concurrently,
// and returns a deterministic AuditReport. If some files cannot be read or parsed it
// returns both an error and the report on the remaining files.
func (a *Auditor) AuditDirectoryReport(root string) (*AuditReport, error) {
	start := time.Now()

	// Walk does not follow a root that is a symbolic link, which would look like
	// a directory without Go files.
	walkRoot := root
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		if li, err := os.Lstat(root); err == nil && li.Mode()&os.ModeSymlink != 0 {
			walkRoot = root + string(filepath.Separator)
		}
	}

	var files []string
	err = filepath.Walk(walkRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			if path != walkRoot {
				name := info.Name()
				if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" {
					return filepath.SkipDir
				}
				if a.isExcludedPath(root, path, name) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		// Like the go command, skip dot files; editors keep dangling lock links there.
		if !strings.HasSuffix(path, ".go") || strings.HasPrefix(info.Name(), ".") {
			return nil
		}
		if !info.Mode().IsRegular() {
			if target, err := os.Stat(path); err == nil && !target.Mode().IsRegular() {
				return nil // a pipe or device would block
			}
		}
		if a.isExcludedPath(root, path, info.Name()) {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Strings(files)

	// The files of a directory are audited together, so that types declared in
	// one file are known in the others. In sorted order the files of a
	// subdirectory can stand between those of its parent.
	var groups [][]int
	groupOf := make(map[string]int)
	for i := range files {
		dir := filepath.Dir(files[i])
		g, ok := groupOf[dir]
		if !ok {
			g = len(groups)
			groupOf[dir] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], i)
	}

	results := make([]fileResult, len(files))
	jobs := make(chan []int, len(groups))
	for _, g := range groups {
		jobs <- g
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < min(a.workers, len(groups)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for group := range jobs {
				a.auditPackageFiles(files, group, results)
			}
		}()
	}
	wg.Wait()

	allViolations := make([]Violation, 0)
	totalSuppressed := 0
	totalLines := 0
	var failures []string
	for _, res := range results {
		if res.err != nil {
			failures = append(failures, res.err.Error())
			continue
		}
		allViolations = append(allViolations, res.violations...)
		totalSuppressed += res.suppressed
		totalLines += res.lines
	}

	sortViolations(allViolations)
	rep := buildReport(root, a.mode, allViolations, len(files)-len(failures), totalLines, totalSuppressed, time.Since(start))
	if len(failures) > 0 {
		rep.Failures = failures
		return rep, fmt.Errorf("%d of %d files could not be audited: %s", len(failures), len(files), strings.Join(failures, "; "))
	}
	return rep, nil
}

type fileResult struct {
	violations []Violation
	suppressed int
	lines      int
	err        error
}

// auditPackageFiles audits the files with the given indices, all of one directory.
func (a *Auditor) auditPackageFiles(files []string, group []int, results []fileResult) {
	type parsed struct {
		fset *token.FileSet
		node *ast.File
		src  []byte
	}
	parsedFiles := make([]parsed, len(group))
	types := make(map[string]*packageTypes) // by package name: a directory may hold p and p_test
	for i, idx := range group {
		src, err := os.ReadFile(files[idx])
		if err != nil {
			results[idx].err = fmt.Errorf("read %s: %w", files[idx], err)
			continue
		}
		fset := token.NewFileSet()
		node, err := parseSource(fset, files[idx], src)
		if err != nil {
			results[idx].err = err
			continue
		}
		parsedFiles[i] = parsed{fset, node, src}
		pt := types[node.Name.Name]
		if pt == nil {
			pt = newPackageTypes()
			types[node.Name.Name] = pt
		}
		pt.add(node)
	}
	for i, idx := range group {
		if f := parsedFiles[i]; f.node != nil {
			r := &results[idx]
			r.violations, r.suppressed, r.lines = a.inspectParsed(f.fset, files[idx], f.node, f.src, types[f.node.Name.Name])
			parsedFiles[i] = parsed{} // the syntax tree can be freed
		}
	}
}

func parseSource(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	node, err := parser.ParseFile(fset, filename, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse error in %s: %w", filename, err)
	}
	return node, nil
}

func (a *Auditor) isExcludedPath(root, path, base string) bool {
	if len(a.excludePaths) == 0 {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	relSlash := filepath.ToSlash(rel)
	pathSlash := filepath.ToSlash(path)

	for _, pat := range a.excludePaths {
		patSlash := filepath.ToSlash(pat)
		if base == patSlash || relSlash == patSlash || strings.HasPrefix(relSlash, strings.TrimSuffix(patSlash, "/")+"/") {
			return true
		}
		if matched, _ := filepath.Match(patSlash, base); matched {
			return true
		}
		if matched, _ := filepath.Match(patSlash, relSlash); matched {
			return true
		}
		if matched, _ := filepath.Match(patSlash, pathSlash); matched {
			return true
		}
	}
	return false
}

func (a *Auditor) auditSourceInternal(filename string, src []byte) ([]Violation, int, int, error) {
	fset := token.NewFileSet()
	node, err := parseSource(fset, filename, src)
	if err != nil {
		return nil, 0, 0, err
	}
	violations, suppressed, lines := a.inspectParsed(fset, filename, node, src, nil)
	return violations, suppressed, lines, nil
}

func (a *Auditor) inspectParsed(fset *token.FileSet, filename string, node *ast.File, src []byte, pkg *packageTypes) ([]Violation, int, int) {
	lines := strings.Split(string(src), "\n")
	found, suppressed := inspectFile(fset, filename, node, lines, pkg)

	filtered := make([]Violation, 0, len(found))
	for _, v := range found {
		if a.allowsViolation(v) {
			filtered = append(filtered, v)
		}
	}
	hidden := 0
	for _, v := range suppressed {
		if a.allowsViolation(v) {
			hidden++
		}
	}
	return filtered, hidden, len(lines)
}

func sortViolations(violations []Violation) {
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].File != violations[j].File {
			return violations[i].File < violations[j].File
		}
		if violations[i].Line != violations[j].Line {
			return violations[i].Line < violations[j].Line
		}
		if violations[i].Column != violations[j].Column {
			return violations[i].Column < violations[j].Column
		}
		return violations[i].Rule < violations[j].Rule
	})
}

func buildReport(target string, mode Mode, violations []Violation, filesScanned, linesScanned, suppressed int, elapsed time.Duration) *AuditReport {
	if violations == nil {
		violations = []Violation{}
	}
	byRule := make(map[RuleID]int)
	errorsCount := 0
	warningsCount := 0
	for _, v := range violations {
		if v.Severity == SeverityError {
			errorsCount++
		} else {
			warningsCount++
		}
		byRule[v.Rule]++
	}

	return &AuditReport{
		Target:     target,
		Mode:       mode,
		Violations: violations,
		Summary: AuditSummary{
			FilesScanned:    filesScanned,
			LinesScanned:    linesScanned,
			TotalViolations: len(violations),
			Errors:          errorsCount,
			Warnings:        warningsCount,
			Suppressed:      suppressed,
			ByRule:          byRule,
			DurationMS:      float64(elapsed.Microseconds()) / 1000.0,
		},
	}
}
