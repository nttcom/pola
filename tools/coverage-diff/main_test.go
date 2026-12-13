// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/nttcom/pola"

func keepAll(string) bool { return true }

func TestInstrumentable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"pkg/table/table.go", true},
		{"pkg/table/table_test.go", false},
		{"README.md", false},
		{"test/conftest.py", false},
		{"pkg/gone.go", true},
	}
	for _, tt := range tests {
		if got := instrumentable(tt.path); got != tt.want {
			t.Errorf("instrumentable(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestParseHunks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		diff string
		want changedLines
	}{
		{
			name: "added lines with explicit count",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -10,0 +11,3 @@\n+x\n+y\n+z\n",
			want: changedLines{"a.go": {11: true, 12: true, 13: true}},
		},
		{
			name: "single changed line omits the count",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -21 +21 @@\n-old\n+new\n",
			want: changedLines{"a.go": {21: true}},
		},
		{
			name: "deletion-only hunk adds nothing",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -30,2 +32,0 @@\n-gone\n-gone\n",
			want: changedLines{},
		},
		{
			name: "new file",
			diff: "diff --git a/n.go b/n.go\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/n.go\n@@ -0,0 +1,2 @@\n+a\n+b\n",
			want: changedLines{"n.go": {1: true, 2: true}},
		},
		{
			name: "deleted file is skipped",
			diff: "diff --git a/d.go b/d.go\ndeleted file mode 100644\n--- a/d.go\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n",
			want: changedLines{},
		},
		{
			name: "multiple files and hunks",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,0 +2,1 @@\n+a\n@@ -9,0 +11,2 @@\n+b\n+c\n" +
				"diff --git a/b.go b/b.go\n--- a/b.go\n+++ b/b.go\n@@ -5,0 +6,1 @@\n+d\n",
			want: changedLines{"a.go": {2: true, 11: true, 12: true}, "b.go": {6: true}},
		},
		{
			name: "content line starting with +++",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,0 +2,2 @@\n+++ b/evil.go\n+@@ -1 +99 @@\n",
			want: changedLines{"a.go": {2: true, 3: true}},
		},
		{
			name: "combined diff hunk header",
			diff: "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@@ -1,2 -3,4 +5,2 @@@\n+a\n+b\n",
			want: changedLines{"a.go": {5: true, 6: true}},
		},
		{
			name: "empty diff",
			diff: "",
			want: changedLines{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseHunks(strings.NewReader(tt.diff), keepAll)
			if err != nil {
				t.Fatalf("parseHunks() error = %v", err)
			}

			assertChangedLines(t, got, tt.want)
		})
	}
}

func TestParseHunksAppliesKeep(t *testing.T) {
	t.Parallel()

	diff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,0 +2,1 @@\n+a\n" +
		"diff --git a/a_test.go b/a_test.go\n--- a/a_test.go\n+++ b/a_test.go\n@@ -1,0 +2,1 @@\n+a\n"

	got, err := parseHunks(strings.NewReader(diff), instrumentable)
	if err != nil {
		t.Fatalf("parseHunks() error = %v", err)
	}

	assertChangedLines(t, got, changedLines{"a.go": {2: true}})
}

func assertChangedLines(t *testing.T, got, want changedLines) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("files = %v, want %v", keys(got), keys(want))
	}

	for file, wantLines := range want {
		gotLines := got[file]
		if len(gotLines) != len(wantLines) {
			t.Errorf("%s: lines = %v, want %v", file, gotLines, wantLines)
			continue
		}

		for ln := range wantLines {
			if !gotLines[ln] {
				t.Errorf("%s: line %d missing", file, ln)
			}
		}
	}
}

func keys(c changedLines) []string {
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}

	return out
}

func TestParseProfileLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		line string
		want block
		ok   bool
	}{
		{
			name: "valid",
			line: "github.com/nttcom/pola/pkg/table/table.go:12.34,56.7 8 9",
			want: block{file: "github.com/nttcom/pola/pkg/table/table.go", start: 12, startCol: 34, end: 56, endCol: 7, count: 9},
			ok:   true,
		},
		{
			name: "zero count",
			line: "m/a.go:1.1,2.2 1 0",
			want: block{file: "m/a.go", start: 1, startCol: 1, end: 2, endCol: 2, count: 0},
			ok:   true,
		},
		{
			name: "zero stmts",
			line: "m/a.go:1.1,2.2 0 1",
			want: block{file: "m/a.go", start: 1, startCol: 1, end: 2, endCol: 2, count: 1},
			ok:   true,
		},
		{name: "mode preamble", line: "mode: set"},
		{name: "empty", line: ""},
		{name: "missing count field", line: "m/a.go:1.1,2.2 1"},
		{name: "no colon", line: "a.go 1 2"},
		{name: "no comma", line: "m/a.go:1.1 1 2"},
		{name: "no column", line: "m/a.go:1,2 1 2"},
		{name: "non-numeric line", line: "m/a.go:x.1,2.2 1 2"},
		{name: "non-numeric count", line: "m/a.go:1.1,2.2 1 x"},
		{name: "non-numeric stmts", line: "m/a.go:1.1,2.2 x 2"},
		{name: "negative count", line: "m/a.go:1.1,2.2 1 -2"},
		{name: "negative stmts", line: "m/a.go:1.1,2.2 -1 2"},
		{name: "end before start", line: "m/a.go:9.1,2.2 1 2"},
		{name: "zero line", line: "m/a.go:0.1,2.2 1 2"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := parseProfileLine(tt.line)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}

			if ok && got != tt.want {
				t.Errorf("block = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseProfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		profile       string
		changed       changedLines
		wantTotal     int
		wantCovered   int
		wantUncovered map[string][]int
	}{
		{
			name: "covered and uncovered blocks",
			profile: "mode: set\n" +
				module + "/a.go:1.1,3.2 2 1\n" +
				module + "/a.go:5.1,6.2 1 0\n",
			changed:       changedLines{"a.go": {1: true, 2: true, 5: true, 6: true}},
			wantTotal:     4,
			wantCovered:   2,
			wantUncovered: map[string][]int{"a.go": {5, 6}},
		},
		{
			name:          "block partially overlapping the hunk",
			profile:       "mode: set\n" + module + "/a.go:10.20,14.3 1 0\n",
			changed:       changedLines{"a.go": {12: true, 13: true}},
			wantTotal:     2,
			wantCovered:   0,
			wantUncovered: map[string][]int{"a.go": {12, 13}},
		},
		{
			name: "overlapping blocks union their counts",
			profile: "mode: set\n" +
				module + "/i.go:120.2,121.9 2 1\n" +
				module + "/i.go:121.9,123.3 1 0\n",
			changed:       changedLines{"i.go": {120: true, 121: true, 122: true, 123: true}},
			wantTotal:     4,
			wantCovered:   2,
			wantUncovered: map[string][]int{"i.go": {122, 123}},
		},
		{
			name: "duplicate blocks are idempotent",
			profile: "mode: set\n" +
				module + "/a.go:1.1,2.2 1 1\n" +
				module + "/a.go:1.1,2.2 1 1\n" +
				module + "/a.go:1.1,2.2 1 1\n",
			changed:     changedLines{"a.go": {1: true, 2: true}},
			wantTotal:   2,
			wantCovered: 2,
		},
		{
			name:        "changed lines holding no statements are not counted",
			profile:     "mode: set\n" + module + "/a.go:10.1,12.2 1 1\n",
			changed:     changedLines{"a.go": {1: true, 2: true, 99: true}},
			wantTotal:   0,
			wantCovered: 0,
		},
		{
			name:        "unchanged files are ignored",
			profile:     "mode: set\n" + module + "/other.go:1.1,9.2 1 0\n",
			changed:     changedLines{"a.go": {1: true}},
			wantTotal:   0,
			wantCovered: 0,
		},
		{
			name:        "paths outside the module are ignored",
			profile:     "mode: set\nexample.com/dep/a.go:1.1,2.2 1 0\n",
			changed:     changedLines{"a.go": {1: true, 2: true}},
			wantTotal:   0,
			wantCovered: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			res, err := parseProfile(strings.NewReader(tt.profile), module, tt.changed)
			if err != nil {
				t.Fatalf("parseProfile() error = %v", err)
			}

			assertProfileResult(t, res, tt.wantTotal, tt.wantCovered, tt.wantUncovered)
		})
	}
}

// assertProfileResult checks the expected coverage totals and uncovered lines.
func assertProfileResult(t *testing.T, res *result, wantTotal, wantCovered int, wantUncovered map[string][]int) {
	t.Helper()

	if res.total != wantTotal || res.covered != wantCovered {
		t.Errorf("total/covered = %d/%d, want %d/%d", res.total, res.covered, wantTotal, wantCovered)
	}

	for _, fr := range res.files {
		want, ok := wantUncovered[fr.file]
		if !ok {
			if len(fr.uncovered) > 0 {
				t.Errorf("%s: unexpected uncovered %v", fr.file, fr.uncovered)
			}

			continue
		}

		if !equalInts(fr.uncovered, want) {
			t.Errorf("%s: uncovered = %v, want %v", fr.file, fr.uncovered, want)
		}
	}
}

// withSourceFile creates a temporary source file and changes the working directory.
func withSourceFile(t *testing.T, src string) {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Chdir(dir)
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestParseProfileSkipsDeclarationAndClosingBraceLines(t *testing.T) {
	src := "package p\n\nfunc Foo(x int) int {\n\tif x < 0 {\n\t\treturn 0\n\t}\n\treturn x\n}\n"
	withSourceFile(t, src)

	profile := "mode: set\n" +
		module + "/a.go:3.21,4.11 1 1\n" +
		module + "/a.go:4.11,6.3 1 1\n" +
		module + "/a.go:7.2,7.10 1 1\n"
	changed := changedLines{"a.go": {3: true, 4: true, 5: true, 6: true, 7: true, 8: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 3 || res.covered != 3 {
		t.Errorf("total/covered = %d/%d, want 3/3 (lines 4, 5, 7 only)", res.total, res.covered)
	}

	for _, fr := range res.files {
		if len(fr.uncovered) > 0 {
			t.Errorf("unexpected uncovered lines %v", fr.uncovered)
		}
	}
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestParseProfileSkipsCommentOnlyInteriorLines(t *testing.T) {
	src := "package p\n\nfunc Foo(x int) int {\n\t// entry comment\n\tif x < 0 {\n\t\treturn 0\n\t}\n\treturn x\n}\n"
	withSourceFile(t, src)

	profile := "mode: set\n" +
		module + "/a.go:3.21,5.11 1 0\n" +
		module + "/a.go:5.11,7.3 1 0\n" +
		module + "/a.go:8.2,8.10 1 0\n"
	changed := changedLines{"a.go": {3: true, 4: true, 5: true, 6: true, 7: true, 8: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 3 || res.covered != 0 {
		t.Errorf("total/covered = %d/%d, want 3/0", res.total, res.covered)
	}

	for _, fr := range res.files {
		if !equalInts(fr.uncovered, []int{5, 6, 8}) {
			t.Errorf("uncovered = %v, want [5 6 8]", fr.uncovered)
		}
	}
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestParseProfileHandlesMultilineRawString(t *testing.T) {
	src := "package p\n\nfunc Foo() string {\n\ts := `\na\n`\n\treturn s\n}\n"
	withSourceFile(t, src)

	profile := "mode: set\n" + module + "/a.go:4.2,6.2 1 1\n"
	changed := changedLines{"a.go": {4: true, 5: true, 6: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 3 || res.covered != 3 {
		t.Errorf("total/covered = %d/%d, want 3/3 (raw string spans lines 4-6, including the closing backtick's own line)", res.total, res.covered)
	}
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestParseProfileHandlesMultilineRawStringCRLF(t *testing.T) {
	src := "package p\r\n\r\nfunc Foo() string {\r\n\ts := `\r\na\r\n`\r\n\treturn s\r\n}\r\n"
	withSourceFile(t, src)

	profile := "mode: set\n" + module + "/a.go:4.2,6.2 1 1\n"
	changed := changedLines{"a.go": {4: true, 5: true, 6: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 3 || res.covered != 3 {
		t.Errorf("total/covered = %d/%d, want 3/3 (scanner strips '\\r' from the raw string, so byte-length arithmetic must not be used to find the closing line)", res.total, res.covered)
	}
}

func TestParseProfileFallsBackWhenSourceIsUnavailable(t *testing.T) {
	t.Parallel()

	profile := "mode: set\n" + module + "/missing.go:1.1,3.2 1 1\n"
	changed := changedLines{"missing.go": {1: true, 2: true, 3: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 3 || res.covered != 3 {
		t.Errorf("total/covered = %d/%d, want 3/3", res.total, res.covered)
	}
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestParseProfileFallsBackOnLineDirective(t *testing.T) {
	src := "package p\n\n//line a.go:3\nfunc Foo(x int) int {\n\t// comment only\n\treturn x\n}\n"
	withSourceFile(t, src)

	profile := "mode: set\n" + module + "/a.go:3.21,5.10 1 1\n"
	changed := changedLines{"a.go": {4: true, 5: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 2 || res.covered != 2 {
		t.Errorf("total/covered = %d/%d, want 2/2 (comment-only line counted conservatively)", res.total, res.covered)
	}
}

func TestParseProfileRejectsEmptyProfile(t *testing.T) {
	t.Parallel()

	if _, err := parseProfile(strings.NewReader(""), module, changedLines{}); err == nil {
		t.Fatal("parseProfile() error = nil, want error for profile without mode header")
	}
}

func TestParseProfileHandlesHugeBlockRange(t *testing.T) {
	t.Parallel()

	profile := "mode: set\n" + module + "/missing.go:1.1,9223372036854775807.1 1 1\n"
	changed := changedLines{"missing.go": {2: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 1 || res.covered != 1 {
		t.Errorf("total/covered = %d/%d, want 1/1", res.total, res.covered)
	}
}

func TestParseProfileSortsFiles(t *testing.T) {
	t.Parallel()

	profile := "mode: set\n" +
		module + "/z.go:1.1,1.2 1 0\n" +
		module + "/a.go:1.1,1.2 1 0\n" +
		module + "/m.go:1.1,1.2 1 0\n"
	changed := changedLines{"z.go": {1: true}, "a.go": {1: true}, "m.go": {1: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	got := make([]string, 0, len(res.files))
	for _, fr := range res.files {
		got = append(got, fr.file)
	}

	if !equalStrings(got, []string{"a.go", "m.go", "z.go"}) {
		t.Errorf("files = %v, want sorted", got)
	}
}

func TestStripModule(t *testing.T) {
	t.Parallel()

	if got := stripModule(module+"/pkg/a.go", module); got != "pkg/a.go" {
		t.Errorf("stripModule() = %q, want %q", got, "pkg/a.go")
	}

	if got := stripModule("example.com/x/a.go", module); got != "example.com/x/a.go" {
		t.Errorf("stripModule() = %q, want unchanged", got)
	}

	if got := stripModule(module+"-extra/a.go", module); got != module+"-extra/a.go" {
		t.Errorf("stripModule() = %q, want unchanged", got)
	}
}

func TestFormatRanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		lines []int
		want  string
	}{
		{nil, ""},
		{[]int{5}, "5"},
		{[]int{1, 2, 3}, "1-3"},
		{[]int{122, 123, 185, 230, 231, 232, 264}, "122-123,185,230-232,264"},
		{[]int{1, 3, 5}, "1,3,5"},
		{[]int{1, 2, 4, 5}, "1-2,4-5"},
	}
	for _, tt := range tests {
		if got := formatRanges(tt.lines); got != tt.want {
			t.Errorf("formatRanges(%v) = %q, want %q", tt.lines, got, tt.want)
		}
	}
}

func TestResultPercent(t *testing.T) {
	t.Parallel()

	if got := (&result{}).percent(); got != 100 {
		t.Errorf("percent() on empty = %v, want 100", got)
	}

	if got := (&result{total: 4, covered: 3}).percent(); got != 75 {
		t.Errorf("percent() = %v, want 75", got)
	}
}

func TestReport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		res         *result
		min         float64
		wantErr     bool
		wantContain []string
	}{
		{
			name:        "no instrumented lines changed",
			res:         &result{},
			min:         90,
			wantContain: []string{"no instrumented lines changed"},
		},
		{
			name: "below threshold fails",
			res: &result{
				files:   []fileResult{{file: "a.go", total: 4, covered: 2, uncovered: []int{5, 6}}},
				total:   4,
				covered: 2,
			},
			min:         90,
			wantErr:     true,
			wantContain: []string{"a.go: uncovered added lines 5-6", "diff coverage: 50.0%", "(2/4"},
		},
		{
			name:        "above threshold passes",
			res:         &result{total: 10, covered: 10},
			min:         90,
			wantContain: []string{"diff coverage: 100.0%"},
		},
		{
			name:        "negative min disables the gate",
			res:         &result{files: []fileResult{{file: "a.go", total: 1, uncovered: []int{3}}}, total: 1},
			min:         -1,
			wantContain: []string{"diff coverage: 0.0%"},
		},
		{
			name:        "threshold compares against the printed value",
			res:         &result{total: 10000, covered: 8996},
			min:         90,
			wantContain: []string{"diff coverage: 90.0%"},
		},
		{
			name:        "exact tie rounds like %.1f",
			res:         &result{total: 400, covered: 349},
			min:         87.3,
			wantErr:     true,
			wantContain: []string{"diff coverage: 87.2%"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer

			err := report(tt.res, tt.min, "0123456789abcdef", &buf)
			if tt.wantErr && !errors.Is(err, errBelowThreshold) {
				t.Fatalf("error = %v, want errBelowThreshold", err)
			}

			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error = %v", err)
			}

			for _, want := range tt.wantContain {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("output %q missing %q", buf.String(), want)
				}
			}
		})
	}
}

func TestShort(t *testing.T) {
	t.Parallel()

	if got := short("0123456789abcdef"); got != "0123456789ab" {
		t.Errorf("short() = %q", got)
	}

	if got := short("abc"); got != "abc" {
		t.Errorf("short() = %q, want unchanged", got)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

func TestNewPathStripsTrailingTab(t *testing.T) {
	t.Parallel()

	if got := newPath("+++ b/dir/a.go\t2024-01-01", keepAll); got != "dir/a.go" {
		t.Errorf("newPath() = %q, want %q", got, "dir/a.go")
	}
}

func TestAddHunkIgnoresUnparsableHeaders(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"no match":         "@@ -1 +x @@",
		"start overflow":   "@@ -1 +99999999999999999999 @@",
		"count overflow":   "@@ -1 +1,99999999999999999999 @@",
		"not a hunk start": "@@@ nonsense",
	}

	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out := changedLines{}
			addHunk(out, "a.go", header)

			if len(out) != 0 {
				t.Errorf("addHunk(%q) marked %v, want nothing", header, out)
			}
		})
	}
}

func TestParseHunksRejectsOversizedLine(t *testing.T) {
	t.Parallel()

	diff := "diff --git a/a.go b/a.go\n+" + strings.Repeat("x", maxLine+1) + "\n"
	if _, err := parseHunks(strings.NewReader(diff), keepAll); err == nil {
		t.Fatal("parseHunks() error = nil, want error for a line exceeding the scanner limit")
	}
}

func TestParseProfileErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"duplicate mode header": "mode: set\nmode: set\n",
		"unsupported mode":      "mode: bogus\n",
		"block before mode":     module + "/a.go:1.1,2.2 1 1\n",
		"malformed block":       "mode: set\nnot a block\n",
		"oversized line":        "mode: set\n" + strings.Repeat("x", maxLine+1) + "\n",
	}

	for name, profile := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseProfile(strings.NewReader(profile), module, changedLines{}); err == nil {
				t.Fatalf("parseProfile() error = nil, want error for %s", name)
			}
		})
	}
}

func TestPosOfRejectsMalformedPositions(t *testing.T) {
	t.Parallel()

	for _, pos := range []string{"12", "x.1", "0.1", "1.x", "1.0"} {
		if _, _, ok := posOf(pos); ok {
			t.Errorf("posOf(%q) ok = true, want false", pos)
		}
	}

	if line, col, ok := posOf("3.7"); !ok || line != 3 || col != 7 {
		t.Errorf("posOf(\"3.7\") = %d, %d, %v", line, col, ok)
	}
}

// Lines beyond the current file are counted as code when a profile block
// outlives its source file.
//
//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestHasStatementCountsLinesBeyondEndOfFile(t *testing.T) {
	withSourceFile(t, "package p\n")

	profile := "mode: set\n" + module + "/a.go:1.1,50.2 1 1\n"
	changed := changedLines{"a.go": {40: true}}

	res, err := parseProfile(strings.NewReader(profile), module, changed)
	if err != nil {
		t.Fatalf("parseProfile() error = %v", err)
	}

	if res.total != 1 || res.covered != 1 {
		t.Errorf("total/covered = %d/%d, want 1/1", res.total, res.covered)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReportWriteError(t *testing.T) {
	t.Parallel()

	if err := report(&result{}, -1, "abc", failingWriter{}); err == nil {
		t.Fatal("report() error = nil, want the write error")
	}
}

// gitRepo creates a repository with a feature branch one commit ahead of main
// and changes the working directory to it.
func gitRepo(t *testing.T) {
	t.Helper()

	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "gitconfig"))
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(dir, "gitconfig"))

	runGit := func(args ...string) { t.Helper(); mustGit(t, args...) }
	writeFile := func(name, content string) {
		t.Helper()

		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runGit("init", "-q", "-b", "main")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	runGit("config", "commit.gpgsign", "false")
	writeFile("go.mod", "module example.com/m\n\ngo 1.21\n")
	writeFile("a.go", "package m\n\nfunc A() int {\n\treturn 1\n}\n")
	runGit("add", ".")
	runGit("commit", "-q", "-m", "base")
	runGit("checkout", "-q", "-b", "feature")
	writeFile("a.go", "package m\n\nfunc A() int {\n\treturn 1\n}\n\nfunc B() int {\n\treturn 2\n}\n")
	runGit("commit", "-q", "-am", "add B")
}

func writeProfile(t *testing.T, count int) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "coverage.out")
	profile := fmt.Sprintf("mode: set\nexample.com/m/a.go:7.17,9.2 1 %d\n", count)

	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func mustGit(t *testing.T, args ...string) {
	t.Helper()

	if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestRun(t *testing.T) {
	gitRepo(t)

	t.Run("covered change", func(t *testing.T) {
		var out bytes.Buffer

		cfg := config{base: "main", profile: writeProfile(t, 1), min: 90, paths: []string{"."}}
		if err := run(t.Context(), cfg, &out); err != nil {
			t.Fatalf("run() error = %v", err)
		}

		if !strings.Contains(out.String(), "diff coverage: 100.0%") {
			t.Errorf("unexpected report:\n%s", out.String())
		}
	})

	t.Run("uncovered change below threshold", func(t *testing.T) {
		cfg := config{base: "main", profile: writeProfile(t, 0), min: 90, paths: []string{"."}}
		if err := run(t.Context(), cfg, io.Discard); !errors.Is(err, errBelowThreshold) {
			t.Fatalf("run() error = %v, want errBelowThreshold", err)
		}
	})

	badProfile := filepath.Join(t.TempDir(), "bad.out")
	if err := os.WriteFile(badProfile, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	failures := []struct {
		name    string
		cfg     func() config
		path    string
		wantErr string
	}{
		{"unknown base", func() config {
			return config{base: "no-such-ref", profile: writeProfile(t, 1), paths: []string{"."}}
		}, "", "no merge base"},
		{"git diff failure", func() config {
			return config{base: "main", profile: writeProfile(t, 1), paths: []string{":(bogus-magic)a.go"}}
		}, "", "git diff"},
		{"go toolchain unavailable", func() config {
			return config{base: "main", profile: writeProfile(t, 1), paths: []string{"."}}
		}, t.TempDir(), "resolving module path"},
		{"missing profile", func() config {
			return config{base: "main", profile: filepath.Join(t.TempDir(), "absent.out"), paths: []string{"."}}
		}, "", "open coverage profile"},
		{"malformed profile", func() config {
			return config{base: "main", profile: badProfile, paths: []string{"."}}
		}, "", "parsing"},
	}

	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			if tt.path != "" {
				t.Setenv("PATH", tt.path)
			}

			if err := run(t.Context(), tt.cfg(), io.Discard); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("run() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}

	// Keep last because it leaves an unreadable commit in the repository.
	t.Run("unparsable diff", func(t *testing.T) {
		// Exceeding the scanner limit makes the diff unparsable.
		if err := os.WriteFile("big.go", []byte("package m\n\n//"+strings.Repeat("x", maxLine+1)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		mustGit(t, "add", "big.go")
		mustGit(t, "commit", "-q", "-m", "big")

		cfg := config{base: "main", profile: writeProfile(t, 1), paths: []string{"."}}
		if err := run(t.Context(), cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "parsing diff") {
			t.Fatalf("run() error = %v, want a diff parse error", err)
		}
	})
}

//nolint:paralleltest // t.Chdir cannot be used with parallel tests.
func TestRealMainExitCodes(t *testing.T) {
	gitRepo(t)

	// Suppress realMain's output during the test.
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}

	origStdout := os.Stdout
	os.Stdout = devNull

	t.Cleanup(func() {
		os.Stdout = origStdout

		if err := devNull.Close(); err != nil {
			t.Error(err)
		}
	})

	tests := map[string]struct {
		cfg  config
		want int
	}{
		"success":         {config{base: "main", profile: writeProfile(t, 1), min: 90, paths: []string{"."}}, 0},
		"below threshold": {config{base: "main", profile: writeProfile(t, 0), min: 90, paths: []string{"."}}, 1},
		"operational":     {config{base: "no-such-ref", profile: writeProfile(t, 1), paths: []string{"."}}, 2},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := realMain(tt.cfg); got != tt.want {
				t.Errorf("realMain() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestGoModuleWithoutGoToolchain(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	if _, err := goModule(t.Context()); err == nil {
		t.Fatal("goModule() error = nil, want an error when go cannot be run")
	}
}
