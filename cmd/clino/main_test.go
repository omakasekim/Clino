package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left") }

const hazard = "package p\nimport \"unsafe\"\nfunc f(u uintptr) { _ = unsafe.Pointer(u) } // \x1b[2J\n"

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestExitCodes(t *testing.T) {
	bad := tree(t, map[string]string{"a b.go": hazard})
	clean := tree(t, map[string]string{"a.go": "package p\n"})
	broken := tree(t, map[string]string{"a.go": "package p\n", "b.go": "package"})
	empty := t.TempDir()
	file := filepath.Join(bad, "a b.go")
	for _, tt := range []struct {
		name   string
		args   []string
		want   int
		stderr string
	}{
		{"help", []string{"-h"}, 0, "Usage"},
		{"fast reports only", []string{"--dir", bad}, 0, ""},
		{"strict fails", []string{"--dir", bad, "--mode", "strict"}, 1, ""},
		{"strict clean", []string{"--dir", clean, "--mode", "strict"}, 0, ""},
		{"file", []string{"--file", file, "--mode", "strict"}, 1, ""},
		{"positional", []string{"--mode", "strict", bad}, 1, ""},
		{"rule excluded", []string{"--dir", bad, "--mode", "strict", "--exclude-rules", "CLINO-001"}, 0, ""},
		{"unparsable file", []string{"--dir", broken}, 2, "parse error"},
		{"no Go files", []string{"--dir", empty}, 0, "no Go files"},
		{"missing folder", []string{"--dir", filepath.Join(empty, "x")}, 2, "no such file"},
		{"two targets", []string{"--file", file, clean}, 2, "only one of"},
		{"bad glob", []string{"--dir", bad, "--exclude", "[a"}, 2, "--exclude"},
		{"unknown rule", []string{"--rules", "CLINO-999"}, 2, "unknown rule"},
	} {
		var out, errOut bytes.Buffer
		if got := run(tt.args, &out, &errOut); got != tt.want || !strings.Contains(errOut.String(), tt.stderr) {
			t.Errorf("%s: exit %d, want %d; stderr %q", tt.name, got, tt.want, errOut.String())
		}
		if strings.ContainsRune(out.String(), 0x1b) {
			t.Errorf("%s: escape sequence in the report", tt.name)
		}
	}
	if got := run([]string{"--dir", clean}, fullDisk{}, &bytes.Buffer{}); got != 2 {
		t.Errorf("full disk: exit %d, want 2", got)
	}
}

func TestIncompleteAuditIsNotClean(t *testing.T) {
	dir := tree(t, map[string]string{"a.go": "package p\n", "b.go": "package"})
	for format, want := range map[string]string{"text": "INCOMPLETE", "json": `"status": "INCOMPLETE"`, "sarif": `"executionSuccessful": false`} {
		var out, errOut bytes.Buffer
		run([]string{"--dir", dir, "--format", format}, &out, &errOut)
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: no %s in\n%s", format, want, out.String())
		}
	}
}

func TestSarifPathsStartAtTheWorkingFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "a b%.go"), []byte(hazard), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{".", "pkg", filepath.Join(wd, "pkg")} {
		path := filepath.Join(dir, "out.sarif")
		if code := run([]string{"--dir", target, "--format", "sarif", "--output", path}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
			t.Fatalf("exit %d", code)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(data) || !bytes.Contains(data, []byte(`"uri": "pkg/a%20b%25.go"`)) {
			t.Errorf("--dir %s: wrong uri in\n%s", target, data[max(0, len(data)-900):])
		}
	}
}

// The 0.3.0 release still called itself 0.2.1.
func TestVersionMatchesChangelog(t *testing.T) {
	data, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d[^\]]*)\]`).FindSubmatch(data)
	if m == nil || string(m[1]) != Version {
		t.Fatalf("version is %s, the newest CHANGELOG release is %q", Version, m)
	}
}
