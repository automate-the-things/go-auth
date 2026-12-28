package ci_test

// The credential-residue gate.
//
// Every credential in this module lives in a go-enclave enclave.ByteAccess,
// and plaintext leaves locked memory only where a call opens it. This test
// enumerates those calls in the module's non-test code under pkg/ and compares
// them, as a multiset of path:function sites, with the reviewed list in
// testdata/credential-residues.allow. A new site — or a removed one — fails
// with a diff, so the set of places plaintext can escape stays finite and
// cannot grow without a reviewer editing the list, and the list cannot
// silently keep a site that no longer exists.
//
// What counts as a site:
//
//   - Any selector x.WithBytes: a call, or a method value or method expression
//     that is called later. That is go-enclave's one plaintext-exposing method
//     (Open and OpenString are gone since v0.8.0-alpha). Matching on the name
//     rather than on the receiver's type keeps this test free of a type-checker
//     (pkg/pam and pkg/pkcs11 have cgo files that cannot be type-checked without
//     libpam and the pkcs11 tag).
//   - credential.WithTransientString and credential.WithBytes, the internal
//     helpers that lend a credential, called or used as a value, under whatever
//     name the file imports the package, including a dot import. The helpers'
//     own WithBytes calls are sites too; the uses of the helpers are counted
//     separately because each is a distinct residue.
//
// A site in a function or method is named after it; a site in a package-level
// variable's initializer, such as a function literal, is named after the
// variable.
//
// Every file is parsed regardless of build constraints, so the cgo-only sites
// are gated on a host that cannot compile them.
//
// Each allowlist line is "path:function ID", where ID is a residue ID from
// docs/security/credential-residues.md (R1, R2, ...) or "internal" for a
// borrow whose plaintext stays inside locked memory or the process's own
// crypto (an HMAC key, a constant-time compare). Every site with a residue ID
// must be named, as `path:function`, by exactly one register row with that ID.

import (
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	residueAllowlist = "testdata/credential-residues.allow"
	residueRegister  = "docs/security/credential-residues.md"
)

// plaintextMethod is go-enclave's plaintext-exposing method.
const plaintextMethod = "WithBytes"

// helperPackage is the repository path of the package whose helpers lend
// plaintext, and plaintextHelpers are those helpers.
const helperPackage = "pkg/internal/credential"

var plaintextHelpers = map[string]bool{
	"WithTransientString": true,
	"WithBytes":           true,
}

var residueIDPattern = regexp.MustCompile(`^(R[0-9]+|internal)$`)

func TestCredentialResidueAllowlist(t *testing.T) {
	got, err := collectPlaintextSites(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("scan pkg/: %v", err)
	}
	want, residues := readResidueAllowlist(t, filepath.Join(repoRoot, "test", "ci", residueAllowlist))

	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("plaintext call sites in pkg/ differ from %s.\n"+
			"Each added site needs review and a residue ID (docs/security/credential-residues.md);\n"+
			"each removed site must be removed from the list.\n%s", residueAllowlist, diff)
	}

	register, err := os.ReadFile(filepath.Join(repoRoot, residueRegister))
	if err != nil {
		t.Fatalf("read the residue register: %v", err)
	}
	for _, problem := range checkRegisterReviewed(string(register), registeredSites(residues, realRegisterReview()), realRegisterReview()) {
		t.Error(problem)
	}
}

// TestCredentialResidueRegisterRowDeletion deletes each row of the register in
// turn and requires the check to notice.
func TestCredentialResidueRegisterRowDeletion(t *testing.T) {
	_, residues := readResidueAllowlist(t, filepath.Join(repoRoot, "test", "ci", residueAllowlist))
	want := registeredSites(residues, realRegisterReview())
	data, err := os.ReadFile(filepath.Join(repoRoot, residueRegister))
	if err != nil {
		t.Fatalf("read the residue register: %v", err)
	}
	register := string(data)

	rows, problems := parseRegister(register)
	if len(problems) > 0 {
		t.Fatalf("cannot read %s:\n%s", residueRegister, strings.Join(problems, "\n"))
	}
	deleted := 0
	for _, row := range rows {
		deleted++
		if problems := checkRegisterReviewed(strings.Replace(register, row.text+"\n", "", 1), want, realRegisterReview()); len(problems) == 0 {
			t.Errorf("deleting this row of %s goes unnoticed:\n%s", residueRegister, row.text)
		}
	}
	if deleted == 0 {
		t.Fatalf("no rows found in %s", residueRegister)
	}
}

// TestCredentialResidueRegisterCheck covers each way the register and the
// sites can disagree.
func TestCredentialResidueRegisterCheck(t *testing.T) {
	const (
		rowA = "| R1 | `pkg/a/a.go:A.Do` (bind) | cause | bound | fix |\n"
		rowB = "| R1 | `pkg/b/b.go:B` | cause | bound | fix |\n"
	)
	const closedRow = "| R4 | `pkg/c` (closed) | cause | - | gone |\n"
	const registerHeader = "Prose.\n\n| ID | file:function | Dependency / cause | Bound | Fix |\n|---|---|---|---|---|\n"
	want := map[string]bool{"R1 pkg/a/a.go:A.Do": true, "R1 pkg/b/b.go:B": true, "R4 pkg/c": true}

	for _, tc := range []struct {
		name, register, problem string
	}{
		{"complete", rowA + rowB + closedRow, ""},
		{"complete, then prose", rowA + rowB + closedRow + "\n## Next\n\nText.\n", ""},
		{"reviewed closed row", rowA + rowB + closedRow, ""},
		{"reviewed closed row deleted", rowA + rowB, "no R4 row names `pkg/c`"},
		{"invented closed row", rowA + rowB + closedRow + "| R9 | `pkg/d` (closed) | cause | - | gone |\n", "not a reviewed closed row"},
		{"closed row twice", rowA + rowB + closedRow + closedRow, "more than one"},
		{"closed row naming nothing", rowA + rowB + closedRow + "| R9 | gone (closed) | cause | - | gone |\n", "not a reviewed closed row"},
		{"row missing while its ID remains", rowA, "no R1 row"},
		{"row under another ID", rowA + strings.Replace(rowB, "R1", "R2", 1), "no R1 row"},
		{"site named outside its column", rowA + "| R1 | elsewhere | `pkg/b/b.go:B` | bound | fix |\n", "no R1 row"},
		{"site named twice", rowA + rowB + rowB, "more than one"},
		{"stale row", rowA + rowB + "| R1 | `pkg/c/c.go:C` | cause | bound | fix |\n", "not a listed site"},
		{"row without a site", rowA + rowB + "| R1 | somewhere | cause | bound | fix |\n", "names no"},
		{"duplicate with padded cells", rowA + rowB + closedRow + "|  R1  |  `pkg/b/b.go:B`  | cause | bound | fix |\n", "more than one"},
		{"duplicate without the leading pipe", rowA + rowB + closedRow + "R1 | `pkg/b/b.go:B` | cause | bound | fix |\n", "more than one"},
		{"duplicate without the outer pipes", rowA + rowB + closedRow + "R1 | `pkg/b/b.go:B` | cause | bound | fix\n", "more than one"},
		{"malformed ID", rowA + rowB + closedRow + "| R1a | `pkg/b/b.go:B` | cause | bound | fix |\n", "is not a residue ID"},
		{"lower-case ID", rowA + rowB + closedRow + "| r1 | `pkg/b/b.go:B` | cause | bound | fix |\n", "is not a residue ID"},
		{"empty ID", rowA + rowB + closedRow + "| | `pkg/b/b.go:B` | cause | bound | fix |\n", "is not a residue ID"},
		{"missing cell", rowA + rowB + closedRow + "| R1 | `pkg/b/b.go:B` | cause | bound |\n", "cells"},
		{"unquoted stale name beside a valid one", "| R1 | `pkg/a/a.go:A.Do`, pkg/c/c.go:C | cause | bound | fix |\n" + rowB + closedRow, "outside backticks"},
		{"stale Unicode name beside a valid one", "| R1 | `pkg/a/a.go:A.Do` and `pkg/c/c.go:Ĉ` | cause | bound | fix |\n" + rowB + closedRow, "not a listed site"},
		{"malformed name beside a valid one", "| R1 | `pkg/a/a.go:A.Do`, `pkg/c/c.go:C-D` | cause | bound | fix |\n" + rowB + closedRow, "malformed"},
		{"unbalanced backtick", "| R1 | `pkg/a/a.go:A.Do`, `pkg/c/c.go:C | cause | bound | fix |\n" + rowB + closedRow, "backtick"},
		{"closed row with a stale name", rowA + rowB + "| R4 | `pkg/c` (closed), `pkg/c/c.go:Old` | cause | - | gone |\n", "closed row names"},
		{"closed row with an unquoted stale name", rowA + rowB + "| R4 | `pkg/c` (closed), pkg/c/c.go:Old | cause | - | gone |\n", "outside backticks"},
		{"row of a second table", rowA + rowB + closedRow + "\nText.\n\n| R1 | `pkg/b/b.go:B` | cause | bound | fix |\n", "outside the register table"},
		{"two rows of one ID merged", "| R1 | `pkg/a/a.go:A.Do` and `pkg/b/b.go:B` | cause | bound | fix |\n" + closedRow, "more than one site"},
		{"empty descriptive cell", rowA + "| R1 | `pkg/b/b.go:B` |  | bound | fix |\n" + closedRow, "empty cell"},
		{"empty last cell", rowA + "| R1 | `pkg/b/b.go:B` | cause | bound | |\n" + closedRow, "empty cell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(checkRegister(registerHeader+tc.register, want, nil), "\n")
			if tc.problem == "" && got != "" {
				t.Errorf("unexpected problems:\n%s", got)
			}
			if !strings.Contains(got, tc.problem) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.problem, got)
			}
		})
	}
	if got := strings.Join(checkRegister(rowA+rowB+closedRow, want, nil), "\n"); !strings.Contains(got, "no register table") {
		t.Errorf("a register without its table header passes: %q", got)
	}
}

// TestCredentialResidueRegisterRendering holds that the register table is one
// GitHub renders as a table: every line of it starts with a pipe in the first
// column, and it stands in no fenced code block and no HTML block or comment.
func TestCredentialResidueRegisterRendering(t *testing.T) {
	const (
		header = "| ID | file:function | Dependency / cause | Bound | Fix |\n|---|---|---|---|---|\n"
		rows   = "| R1 | `pkg/a/a.go:A.Do` (bind) | cause | bound | fix |\n| R1 | `pkg/b/b.go:B` | cause | bound | fix |\n"
	)
	want := map[string]bool{"R1 pkg/a/a.go:A.Do": true, "R1 pkg/b/b.go:B": true}
	indent := func(prefix, text string) string {
		lines := strings.SplitAfter(text, "\n")
		for i, line := range lines {
			if line != "" {
				lines[i] = prefix + line
			}
		}
		return strings.Join(lines, "")
	}
	for _, tc := range []struct{ name, register, problem string }{
		{"rendered", "Prose.\n\n" + header + rows, ""},
		{"after a closed backtick fence", "Prose.\n\n```go\nx := 1\n```\n\n" + header + rows, ""},
		{"after a closed tilde fence", "Prose.\n\n~~~~\nx\n~~~~\n\n" + header + rows, ""},
		{"indented by four spaces", "Prose.\n\n" + indent("    ", header+rows), "first column"},
		{"indented by a tab", "Prose.\n\n" + indent("\t", header+rows), "first column"},
		{"one row indented", "Prose.\n\n" + header + "| R1 | `pkg/a/a.go:A.Do` (bind) | cause | bound | fix |\n    | R1 | `pkg/b/b.go:B` | cause | bound | fix |\n", "first column"},
		{"in a backtick fence", "Prose.\n\n```text\n" + header + rows + "```\n", "fenced code block"},
		{"in an unclosed tilde fence", "Prose.\n\n~~~\n" + header + rows, "fenced code block"},
		{"in a fence closed by a shorter one", "Prose.\n\n````\n```\n\n" + header + rows + "````\n", "fenced code block"},
		{"in an HTML comment", "Prose.\n\n<!--\n" + header + rows + "-->\n", "HTML"},
		{"in an HTML block", "Prose.\n\n<details>\n" + header + rows + "</details>\n", "HTML"},
		{"in an inline comment", "Prose <!-- hidden\n\n" + header + rows + "-->\n", "HTML"},
		{"at the start of the file", header + rows, ""},
		{"delimiter one cell short", "Prose.\n\n" + strings.Replace(header, "|---|---|---|---|---|", "|---|---|---|---|", 1) + rows, "delimiter"},
		{"delimiter one cell long", "Prose.\n\n" + strings.Replace(header, "|---|---|---|---|---|", "|---|---|---|---|---|---|", 1) + rows, "delimiter"},
		{"after a paragraph", "Prose.\n" + header + rows, "blank line"},
		{"after a list item", "Prose.\n\n- item\n" + header + rows, "blank line"},
		{"pipe in a code span splits", "Prose.\n\n" + header + "| R1 | `pkg/a/a.go:A.Do` (bind) | cause | bound | fix |\n| R1 | `pkg/b/b.go:B` | `a|b` | bound | fix |\n", "6 cells"},
		{"escaped pipe in a code span", "Prose.\n\n" + header + "| R1 | `pkg/a/a.go:A.Do` (bind) | cause | bound | fix |\n| R1 | `pkg/b/b.go:B` | `a\\|b` | bound | fix |\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(checkRegister(tc.register, want, nil), "\n")
			if tc.problem == "" && got != "" {
				t.Errorf("unexpected problems:\n%s", got)
			}
			if !strings.Contains(got, tc.problem) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.problem, got)
			}
		})
	}
}

// TestCredentialResidueRegisterGroups holds that a row naming more than one
// site is a reviewed group, one row with exactly its sites.
func TestCredentialResidueRegisterGroups(t *testing.T) {
	const registerHeader = "| ID | file:function | Dependency / cause | Bound | Fix |\n|---|---|---|---|---|\n"
	const (
		rowA     = "| R1 | `pkg/a/a.go:A` | cause | bound | fix |\n"
		rowGroup = "| R5 | `pkg/e/e.go:E` and `pkg/f/f.go:F` | cause | bound | fix |\n"
	)
	want := map[string]bool{"R1 pkg/a/a.go:A": true, "R5 pkg/e/e.go:E": true, "R5 pkg/f/f.go:F": true}
	groups := [][]string{{"R5", "pkg/e/e.go:E", "pkg/f/f.go:F"}}
	for _, tc := range []struct {
		name, register, problem string
		want                    map[string]bool // the listed sites, when not the default
		groups                  [][]string      // the reviewed groups, when not the default
	}{
		{name: "group with one member gone from the sites and the row", register: rowA + "| R5 | `pkg/e/e.go:E` | cause | bound | fix |\n", want: map[string]bool{"R1 pkg/a/a.go:A": true, "R5 pkg/e/e.go:E": true}, problem: "pkg/f/f.go:F of the reviewed R5 group pkg/e/e.go:E, pkg/f/f.go:F is not a listed site"},
		{name: "group with all members gone", register: rowA, want: map[string]bool{"R1 pkg/a/a.go:A": true}, problem: "pkg/e/e.go:E of the reviewed R5 group pkg/e/e.go:E, pkg/f/f.go:F is not a listed site"},
		{name: "group named by two rows", register: rowA + rowGroup + rowGroup, problem: "the reviewed R5 group pkg/e/e.go:E, pkg/f/f.go:F is named by 2 rows"},
		{name: "group of one site", register: rowA + rowGroup, groups: [][]string{{"R5", "pkg/e/e.go:E"}}, problem: "the R5 group pkg/e/e.go:E has fewer than two sites"},
		{name: "group listed twice", register: rowA + rowGroup, groups: [][]string{groups[0], {"R5", "pkg/f/f.go:F", "pkg/e/e.go:E"}}, problem: "is listed twice"},
		{"group in one row", rowA + rowGroup, "", nil, nil},
		{"group in the other order", rowA + "| R5 | `pkg/f/f.go:F`, `pkg/e/e.go:E` | cause | bound | fix |\n", "", nil, nil},
		{"group split in two rows", rowA + "| R5 | `pkg/e/e.go:E` | cause | bound | fix |\n| R5 | `pkg/f/f.go:F` | cause | bound | fix |\n", "not one row", nil, nil},
		{"group with a site more", "| R5 | `pkg/e/e.go:E`, `pkg/f/f.go:F` and `pkg/a/a.go:A` | cause | bound | fix |\n", "more than one site", nil, nil},
		{"group under another ID", rowA + strings.Replace(rowGroup, "R5", "R6", 1), "more than one site", nil, nil},
		{"single row merged into the group", "| R5 | `pkg/e/e.go:E`, `pkg/f/f.go:F` | cause | bound | fix |\n| R1 | `pkg/a/a.go:A` and `pkg/e/e.go:E` | cause | bound | fix |\n", "more than one site", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, groups := want, groups
			if tc.want != nil {
				want = tc.want
			}
			if tc.groups != nil {
				groups = tc.groups
			}
			got := strings.Join(checkRegister(registerHeader+tc.register, want, groups), "\n")
			if tc.problem == "" && got != "" {
				t.Errorf("unexpected problems:\n%s", got)
			}
			if !strings.Contains(got, tc.problem) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.problem, got)
			}
		})
	}
}

// TestCredentialResidueRegisterNames holds that every quoted name in the
// file:function column is a site, a package, a reviewed supporting function
// declared in the file it names, or a reviewed other name; and that nothing on
// the reviewed lists goes missing.
func TestCredentialResidueRegisterNames(t *testing.T) {
	const registerHeader = "| ID | file:function | Dependency / cause | Bound | Fix |\n|---|---|---|---|---|\n"
	const source = "package a\n\ntype A struct{}\n\nfunc helper() {}\n\nfunc (*A) mac() {}\n\nfunc (a A) Do(code string) { helper(); a.mac() }\n\nfunc (A) Undo(code string) {}\n"
	row := func(column string) string { return "| R1 | " + column + " | cause | bound | fix |\n" }
	body := func(do string) string { return strings.Replace(source, "{ helper(); a.mac() }", "{ "+do+"}", 1) }
	const site, sibling = "`pkg/a/a.go:A.Do`", "`pkg/a/a.go:A.Undo`"
	const owner = "R1 pkg/a/a.go:A.Do"
	const helpers = " (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`, argument `code`)"
	want := map[string]bool{"R1 pkg/a/a.go:A.Do": true}
	support := [][]string{{owner, "pkg/a/a.go:helper", "pkg/a/a.go:A.mac"}}
	credential := stringCredential{"pkg/a/a.go:A.Do", "param1=code", "string", "R1", "reason"}
	undo := stringCredential{"pkg/a/a.go:A.Undo", "param1=code", "string", "R1", "reason"}
	authCode := strings.Replace(source, "Do(code string)", "Do(authCode string)", 1)
	const group = "`pkg/a/a.go:A.Do` and `pkg/a/a.go:A.Undo` (argument `code`)"
	for _, tc := range []struct {
		name, register, source string
		support, names         [][]string
		packages, groups       [][]string
		credentials            []stringCredential // when not the default
		siblings               bool               // the register has a second R1 row
		problem, absent        string
	}{
		{name: "argument of a site without that reviewed parameter", register: row(site + helpers), credentials: []stringCredential{}, problem: "names the argument \"code\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Do in stringCredentials"},
		{name: "argument renamed in the row only", register: row(site + " (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`, argument `authCode`)"), problem: "names the argument \"authCode\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Do"},
		{name: "argument renamed in the code and its entry only", register: row(site + helpers), source: authCode, credentials: []stringCredential{{"pkg/a/a.go:A.Do", "param1=authCode", "string", "R1", "reason"}}, problem: "names the argument \"code\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Do"},
		{name: "argument renamed in the code, its entry and the row", register: row(site + " (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`, argument `authCode`)"), source: authCode, credentials: []stringCredential{{"pkg/a/a.go:A.Do", "param1=authCode", "string", "R1", "reason"}}},
		{name: "argument whose entry is under another ID", register: row(site + helpers), credentials: []stringCredential{{"pkg/a/a.go:A.Do", "param1=code", "string", "R2", "reason"}}, problem: "names the argument \"code\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Do"},
		{name: "argument that is a result", register: row(site + helpers), credentials: []stringCredential{{"pkg/a/a.go:A.Do", "result1=code", "string", "R1", "reason"}}, problem: "names the argument \"code\", which is not a reviewed parameter"},
		{name: "argument moved to a sibling row", register: row(site+" (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`)") + row(sibling+" (argument `code`)"), siblings: true, problem: "names the argument \"code\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Undo"},
		{name: "argument of a group whose sites agree", register: row(group), siblings: true, support: [][]string{}, groups: [][]string{{"R1", "pkg/a/a.go:A.Do", "pkg/a/a.go:A.Undo"}}, credentials: []stringCredential{credential, undo}},
		{name: "argument of a group whose sites disagree", register: row(group), siblings: true, support: [][]string{}, groups: [][]string{{"R1", "pkg/a/a.go:A.Do", "pkg/a/a.go:A.Undo"}}, problem: "names the argument \"code\", which is not a reviewed parameter of R1 pkg/a/a.go:A.Undo", absent: "parameter of R1 pkg/a/a.go:A.Do"},
		{name: "a parameter as a reviewed name", register: row(site + " (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`, parameter `code`)"), names: [][]string{{owner, "code"}}, problem: "\"code\" of \"R1 pkg/a/a.go:A.Do\" is a Go identifier"},
		{name: "owner of a reviewed name that is no listed site", register: row(site + helpers + ", no `pkg/` site"), names: [][]string{{"R1 pkg/a/a.go:Gone", "pkg/"}}, problem: "registerNames: the owner \"R1 pkg/a/a.go:Gone\" of [pkg/] names pkg/a/a.go:Gone, which is not a listed R1 site"},
		{name: "owner of a supporting function under another ID", register: row(site + helpers), support: [][]string{{"R2 pkg/a/a.go:A.Do", "pkg/a/a.go:helper", "pkg/a/a.go:A.mac"}}, problem: "supportingRegisterFunctions: the owner \"R2 pkg/a/a.go:A.Do\" of [pkg/a/a.go:helper pkg/a/a.go:A.mac] names pkg/a/a.go:A.Do, which is not a listed R2 site"},
		{name: "owner of several sites that is no reviewed group", register: row(site+helpers+", no `pkg/` site") + row(sibling), siblings: true, names: [][]string{{"R1 pkg/a/a.go:A.Do pkg/a/a.go:A.Undo", "pkg/"}}, problem: "registerNames: the owner \"R1 pkg/a/a.go:A.Do pkg/a/a.go:A.Undo\" of [pkg/] is not a reviewed group of multiSiteRegisterRows"},
		{name: "owner with no site", register: row(site + helpers), packages: [][]string{{"R1", "pkg/a"}}, problem: "registerPackages: the owner \"R1\" of [pkg/a] is not an ID and its sites"},
		{name: "entry that names nothing", register: row(site + helpers), packages: [][]string{{owner}}, problem: "registerPackages: the entry of \"R1 pkg/a/a.go:A.Do\" names nothing"},
		{name: "site with its supporting functions", register: row(site + helpers)},
		{name: "renamed helper", register: row(site + helpers), source: strings.Replace(source, "helper()", "helper2()", 1), problem: "pkg/a/a.go:helper is not declared"},
		{name: "renamed method", register: row(site + helpers), source: strings.Replace(source, "mac()", "sum()", 1), problem: "pkg/a/a.go:A.mac is not declared"},
		{name: "stale helper beside a valid site", register: row(site + " (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac` / `pkg/a/a.go:gone`, argument `code`)"), problem: "the R1 row for pkg/a/a.go:gone is not a listed site"},
		{name: "unqualified name", register: row(site + helpers + " and `mac`"), problem: "names \"mac\", which is not"},
		{name: "unqualified file", register: row(site + helpers + " in `a.go`"), problem: "names \"a.go\", which is not"},
		{name: "supporting function on no reviewed list", register: row(site + helpers), support: [][]string{}, problem: "the R1 row for pkg/a/a.go:helper is not a listed site"},
		{name: "reviewed supporting functions on no row", register: row(site + " (argument `code`)"), problem: "no row R1 pkg/a/a.go:A.Do names the supporting functions"},
		{name: "reviewed name on no row", register: row(site + helpers), names: [][]string{{owner, "pkg/"}}, problem: "no row R1 pkg/a/a.go:A.Do names `pkg/`"},
		{name: "site moved to the supporting list", register: row(site + helpers), support: [][]string{{owner, "pkg/a/a.go:A.Do", "pkg/a/a.go:helper", "pkg/a/a.go:A.mac"}}, problem: "is a listed site, not a supporting function"},
		{name: "supporting functions split in two rows", register: row(site+" (with `pkg/a/a.go:helper`, argument `code`)") + row("`pkg/a/a.go:A.mac`"), problem: "not a reviewed group of supportingRegisterFunctions"},
		{name: "unknown package beside a valid site", register: row(site + helpers + " and `pkg/removed`"), problem: "names the package \"pkg/removed\", which is not on registerPackages"},
		{name: "known but unreviewed package", register: row(site + helpers + " in `pkg/a`"), problem: "names the package \"pkg/a\", which is not on registerPackages"},
		{name: "reviewed package", register: row(site + helpers + " in `pkg/a`"), packages: [][]string{{owner, "pkg/a"}}},
		{name: "reviewed package on no row", register: row(site + helpers), packages: [][]string{{owner, "pkg/a"}}, problem: "no row R1 pkg/a/a.go:A.Do names the package `pkg/a`"},
		{name: "reviewed package that is gone", register: row(site + helpers + " and `pkg/removed`"), packages: [][]string{{owner, "pkg/removed"}}, problem: "pkg/removed is not a directory"},
		{name: "the pkg/ tree as a reviewed name", register: row(site + helpers + ", no `pkg/` site"), names: [][]string{{owner, "pkg/"}}},
		{name: "the pkg/ tree unreviewed", register: row(site + helpers + ", no `pkg/` site"), problem: "names \"pkg/\", which is not"},
		{name: "sibling rows, each with its own", register: row(site+helpers) + row(sibling), siblings: true},
		{name: "supporting functions moved to a sibling row", register: row(site+" (argument `code`)") + row(sibling+" (with `pkg/a/a.go:helper` / `pkg/a/a.go:A.mac`)"), siblings: true, problem: "not a reviewed group of supportingRegisterFunctions"},
		{name: "reviewed name moved to a sibling row", register: row(site+helpers) + row(sibling+", no `pkg/` site"), names: [][]string{{owner, "pkg/"}}, siblings: true, problem: "names \"pkg/\", which is not"},
		{name: "reviewed package moved to a sibling row", register: row(site+helpers) + row(sibling+" in `pkg/a`"), packages: [][]string{{owner, "pkg/a"}}, siblings: true, problem: "names the package \"pkg/a\", which is not on registerPackages"},
		{name: "supporting functions reached through a helper of the package", register: row(site + helpers), source: body("via(a) }\n\nfunc via(a A) { helper(); a.mac() ")},
		{name: "supporting function used as a value", register: row(site + helpers), source: body("f := helper; f(); g := a.mac; g() ")},
		{name: "calls removed, declarations kept", register: row(site + helpers), source: body(""), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:helper"},
		{name: "only another function calls them", register: row(site + helpers), source: body("}\n\nfunc other(a A) { helper(); a.mac() "), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:A.mac"},
		{name: "names only in a comment and a string", register: row(site + helpers), source: body("/* helper(); a.mac() */ _ = \"helper\" "), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:helper"},
		{name: "a local variable and another type's method of the same name", register: row(site + helpers), source: body("helper := func() {}; helper(); B{}.mac() }\n\ntype B struct{}\n\nfunc (B) mac() {"), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:A.mac"},
		{name: "one of two supporting functions still called", register: row(site + helpers), source: body("helper() "), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:A.mac", absent: "reach the supporting function pkg/a/a.go:helper"},
		{name: "a function of the same name in another package", register: row(site + helpers), source: strings.Replace(body("b.helper(); a.mac() "), "package a\n", "package a\n\nimport b \"example.com/b\"\n", 1), problem: "pkg/a/a.go:A.Do does not reach the supporting function pkg/a/a.go:helper"},
		{name: "file of a supporting function missing", register: row(site + " (with `pkg/z/z.go:helper`, argument `code`)"), support: [][]string{{owner, "pkg/z/z.go:helper"}}, problem: "cannot read pkg/z/z.go"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			src := tc.source
			if src == "" {
				src = source
			}
			if err := os.MkdirAll(filepath.Join(root, "pkg", "a"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "pkg", "a", "a.go"), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			review := registerReview{support: support, names: tc.names, packages: tc.packages, groups: tc.groups, credentials: []stringCredential{credential}, root: root}
			if tc.support != nil {
				review.support = tc.support
			}
			if tc.credentials != nil {
				review.credentials = tc.credentials
			}
			want := want
			if tc.siblings {
				want = map[string]bool{"R1 pkg/a/a.go:A.Do": true, "R1 pkg/a/a.go:A.Undo": true}
			}
			got := strings.Join(checkRegisterReviewed(registerHeader+tc.register, want, review), "\n")
			if tc.problem == "" && got != "" {
				t.Errorf("unexpected problems:\n%s", got)
			}
			if !strings.Contains(got, tc.problem) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.problem, got)
			}
			if tc.absent != "" && strings.Contains(got, tc.absent) {
				t.Errorf("want no problem containing %q, got:\n%s", tc.absent, got)
			}
		})
	}
}

// TestCredentialResidueRegisterMovedSupport moves the reviewed supporting
// functions of row R2 intact to the sibling R2 row and requires the check to
// notice: a reviewed entry belongs to the row that owns it, not to its ID.
func TestCredentialResidueRegisterMovedSupport(t *testing.T) {
	_, residues := readResidueAllowlist(t, filepath.Join(repoRoot, "test", "ci", residueAllowlist))
	data, err := os.ReadFile(filepath.Join(repoRoot, residueRegister))
	if err != nil {
		t.Fatalf("read the residue register: %v", err)
	}
	const helpers = " (with `pkg/radius/eap.go:setMessageAuthenticator` / `pkg/radius/eap.go:verifyMessageAuthenticator`)"
	const from = "`pkg/radius/eaptls.go:Authenticator.authenticateEAPTLS`"
	const to = "`pkg/radius/authenticator.go:Authenticator.Authenticate`"
	register := string(data)
	if !strings.Contains(register, from+helpers) || !strings.Contains(register, "| "+to) {
		t.Fatalf("%s no longer has the R2 rows this test moves between", residueRegister)
	}
	register = strings.Replace(register, from+helpers, from, 1)
	register = strings.Replace(register, "| "+to, "| "+to+helpers, 1)
	got := strings.Join(checkRegisterReviewed(register, registeredSites(residues, realRegisterReview()), realRegisterReview()), "\n")
	if !strings.Contains(got, "not a reviewed group of supportingRegisterFunctions") {
		t.Errorf("moving the R2 supporting functions to the sibling row goes unnoticed:\n%s", got)
	}
}

// TestCredentialResidueRegisterArgumentRename renames the argument `code` of
// the R7 exchange methods in memory, as a rename in the code and in its
// stringCredentials entry would, in one method and in both, and requires the
// register check to fail until the R7 row names the new argument.
func TestCredentialResidueRegisterArgumentRename(t *testing.T) {
	_, residues := readResidueAllowlist(t, filepath.Join(repoRoot, "test", "ci", residueAllowlist))
	data, err := os.ReadFile(filepath.Join(repoRoot, residueRegister))
	if err != nil {
		t.Fatalf("read the residue register: %v", err)
	}
	const argument = "(argument `code`)"
	if !strings.Contains(string(data), argument) {
		t.Fatalf("%s no longer names %s", residueRegister, argument)
	}
	exchange := []string{"pkg/oauth/authenticator.go:Authenticator.ExchangeAuthorizationCode", "pkg/oauth/pkce.go:Authenticator.ExchangeAuthorizationCodePKCE"}
	for _, tc := range []struct {
		name      string
		functions []string // whose code and entry rename the argument
		row       string   // the argument the R7 row names
		problem   string
	}{
		{"unchanged", nil, "code", ""},
		{"renamed in the plain method", exchange[:1], "code", "argument \"code\", which is not a reviewed parameter of R7 " + exchange[0]},
		{"renamed in the PKCE method", exchange[1:], "code", "argument \"code\", which is not a reviewed parameter of R7 " + exchange[1]},
		{"renamed in both methods", exchange, "code", "argument \"code\", which is not a reviewed parameter of R7 " + exchange[0]},
		{"renamed in both methods and the row", exchange, "authCode", ""},
		{"renamed in the row only", nil, "authCode", "argument \"authCode\", which is not a reviewed parameter of R7 " + exchange[0]},
		{"renamed in one method and the row", exchange[:1], "authCode", "argument \"authCode\", which is not a reviewed parameter of R7 " + exchange[1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			review := realRegisterReview()
			review.credentials = slices.Clone(review.credentials)
			found := 0
			for i, c := range review.credentials {
				if slices.Contains(tc.functions, c.function) && c.value == "param2=code" {
					review.credentials[i].value = "param2=authCode"
					found++
				}
			}
			if found != len(tc.functions) {
				t.Fatalf("stringCredentials no longer has param2=code for %v", tc.functions)
			}
			register := strings.Replace(string(data), argument, "(argument `"+tc.row+"`)", 1)
			got := strings.Join(checkRegisterReviewed(register, registeredSites(residues, review), review), "\n")
			if tc.problem == "" && got != "" {
				t.Errorf("unexpected problems:\n%s", got)
			}
			if !strings.Contains(got, tc.problem) {
				t.Errorf("want a problem containing %q, got:\n%s", tc.problem, got)
			}
		})
	}
}

// reviewedLists are the inputs of every reviewed list, so that a test can
// change one part of one entry in memory and run every check on it.
type reviewedLists struct {
	allowlist  string         // the call-site allowlist's text
	signatures map[string]int // the reviewed exported strings that are not credentials
	review     registerReview // the register's lists and stringCredentials
}

// reviewedListProblems runs every check of the reviewed lists: the call-site
// allowlist against the call sites the scan found, stringCredentials against
// the exported strings, and the register against both.
func reviewedListProblems(l reviewedLists, register string, sites, strs map[string]int) []string {
	want, residues, problems := parseResidueAllowlist(l.allowlist)
	if diff := diffSiteCounts(want, sites); diff != "" {
		problems = append(problems, fmt.Sprintf("%s: the plaintext call sites in pkg/ differ:\n%s", residueAllowlist, diff))
	}
	problems = append(problems, credentialListProblems(l.review.credentials, l.signatures, strs)...)
	return append(problems, checkRegisterReviewed(register, registeredSites(residues, l.review), l.review)...)
}

// listCase is one part of one entry of a reviewed list, dropped or renamed.
type listCase struct {
	name    string
	mutate  func(*reviewedLists)
	needles []string // a problem must contain one: the part or its entry
}

// reviewedListCases drops and renames each part of each entry of the lists
// alone: an allowlist line's site and ID (to R99, to internal and to every
// other ID of the same site), each field of a credential, the ID and name of a
// closed row, and the ID, each site and each name of the other register lists.
// Left out by rule: a credential's reason renamed, as it is free text (its
// reason dropped is a case); and an allowlist line's ID changed where the
// "ID site" pairs the register must name stay the same, as when one of the two
// R1 calls of a site becomes internal, or the R8 call of a site whose string
// credential is also R8 does: the scan counts a site's calls but cannot tell
// which call is the residue, and the register names the site, not its calls,
// so which of a site's calls carries an ID is the reviewer's judgment.
func reviewedListCases(real reviewedLists) []listCase {
	var cases []listCase
	add := func(name string, mutate func(*reviewedLists), needles ...string) {
		cases = append(cases, listCase{name, mutate, needles})
	}

	lines := strings.Split(real.allowlist, "\n")
	fieldsOf := func(line string) []string {
		body, _, _ := strings.Cut(line, "#")
		return strings.Fields(body)
	}
	ids := map[string][]string{}
	for _, line := range lines {
		if f := fieldsOf(line); len(f) == 2 {
			ids[f[0]] = append(ids[f[0]], f[1])
		}
	}
	// pairs are the residue IDs the register must name for a site with these
	// allowlist IDs, its string credentials' IDs included.
	pairs := func(site string, lineIDs []string) []string {
		var out []string
		for _, id := range lineIDs {
			if id != "internal" {
				out = append(out, id)
			}
		}
		for _, c := range real.review.credentials {
			if c.function == site {
				out = append(out, c.residue)
			}
		}
		return slices.Compact(slices.Sorted(slices.Values(out)))
	}
	for i, line := range lines {
		f := fieldsOf(line)
		if len(f) != 2 {
			continue
		}
		site, id := f[0], f[1]
		set := func(text string) func(*reviewedLists) {
			return func(l *reviewedLists) {
				c := slices.Clone(lines)
				c[i] = text
				l.allowlist = strings.Join(c, "\n")
			}
		}
		name := fmt.Sprintf("%s:%d %s %s", residueAllowlist, i+1, site, id)
		add(name+": line dropped", set(""), site)
		add(name+": site renamed", set(site+"Renamed "+id), site)
		for _, other := range slices.Compact(slices.Sorted(slices.Values(slices.Concat([]string{"R99", "internal"}, ids[site])))) {
			after := slices.Clone(ids[site])
			after[slices.Index(after, id)] = other
			if !slices.Equal(pairs(site, after), pairs(site, ids[site])) {
				add(name+": ID changed to "+other, set(site+" "+other), site)
			}
		}
	}

	for i, c := range real.review.credentials {
		set := func(change func(*stringCredential)) func(*reviewedLists) {
			return func(l *reviewedLists) {
				cs := slices.Clone(l.review.credentials)
				if change == nil {
					cs = slices.Delete(cs, i, i+1)
				} else {
					change(&cs[i])
				}
				l.review.credentials = cs
			}
		}
		name := "stringCredentials " + c.function + " " + c.value
		add(name+": dropped", set(nil), c.function)
		add(name+": function renamed", set(func(e *stringCredential) { e.function += "Renamed" }), c.function)
		add(name+": value renamed", set(func(e *stringCredential) { e.value += "Renamed" }), c.function)
		add(name+": type changed", set(func(e *stringCredential) { e.typ += "Renamed" }), c.function)
		add(name+": residue changed", set(func(e *stringCredential) { e.residue = "R99" }), c.function)
		add(name+": reason dropped", set(func(e *stringCredential) { e.reason = "" }), c.function)
	}

	for i, closed := range real.review.closed {
		id, pkg, _ := strings.Cut(closed, " ")
		set := func(entry string) func(*reviewedLists) {
			return func(l *reviewedLists) {
				cs := slices.Clone(l.review.closed)
				if entry == "" {
					cs = slices.Delete(cs, i, i+1)
				} else {
					cs[i] = entry
				}
				l.review.closed = cs
			}
		}
		name := "closedResidueRows " + closed
		add(name+": dropped", set(""), pkg)
		add(name+": ID changed", set("R99 "+pkg), pkg)
		add(name+": package renamed", set(id+" "+pkg+"Renamed"), pkg)
	}

	for _, list := range []struct {
		name  string
		get   func(*registerReview) *[][]string
		group bool // an entry is an ID and sites, not an owner and names
	}{
		{"multiSiteRegisterRows", func(r *registerReview) *[][]string { return &r.groups }, true},
		{"supportingRegisterFunctions", func(r *registerReview) *[][]string { return &r.support }, false},
		{"registerNames", func(r *registerReview) *[][]string { return &r.names }, false},
		{"registerPackages", func(r *registerReview) *[][]string { return &r.packages }, false},
	} {
		for i, entry := range *list.get(&real.review) {
			set := func(e []string) func(*reviewedLists) {
				return func(l *reviewedLists) {
					es := slices.Clone(*list.get(&l.review))
					if e == nil {
						es = slices.Delete(es, i, i+1)
					} else {
						es[i] = e
					}
					*list.get(&l.review) = es
				}
			}
			id, sites, names := entry[0], entry[1:], []string(nil)
			if !list.group {
				owner, rest, _ := strings.Cut(entry[0], " ")
				id, sites, names = owner, strings.Fields(rest), entry[1:]
			}
			build := func(id string, sites, names []string) []string {
				if list.group {
					return slices.Concat([]string{id}, sites)
				}
				return slices.Concat([]string{strings.Join(slices.Concat([]string{id}, sites), " ")}, names)
			}
			name := fmt.Sprintf("%s %v", list.name, entry)
			all := slices.Concat(sites, names)
			add(name+": dropped", set(nil), all...)
			add(name+": ID changed", set(build("R99", sites, names)), all...)
			for j, site := range sites {
				renamed := slices.Clone(sites)
				renamed[j] += "Renamed"
				add(name+": site "+site+" dropped", set(build(id, slices.Delete(slices.Clone(sites), j, j+1), names)), all...)
				add(name+": site "+site+" renamed", set(build(id, renamed, names)), site)
			}
			for j, n := range names {
				renamed := slices.Clone(names)
				renamed[j] += "Renamed"
				add(name+": name "+n+" dropped", set(build(id, sites, slices.Delete(slices.Clone(names), j, j+1))), all...)
				add(name+": name "+n+" renamed", set(build(id, sites, renamed)), n)
			}
		}
	}
	return cases
}

// TestReviewedListsEveryPart drops or renames each part of each entry of the
// real reviewed lists alone, in memory, runs every check of the lists, and
// requires a problem that names the entry. The cases are built from the lists,
// so a new entry is covered without a new case.
func TestReviewedListsEveryPart(t *testing.T) {
	sites, err := collectPlaintextSites(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("scan pkg/: %v", err)
	}
	strs, err := collectStringSignatures(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("scan pkg/: %v", err)
	}
	allow, err := os.ReadFile(filepath.Join(repoRoot, "test", "ci", residueAllowlist))
	if err != nil {
		t.Fatalf("read allowlist: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, residueRegister))
	if err != nil {
		t.Fatalf("read the residue register: %v", err)
	}
	register := string(data)
	real := reviewedLists{
		allowlist:  string(allow),
		signatures: readStringSignatures(t, filepath.Join(repoRoot, "test", "ci", stringSignatures)),
		review:     realRegisterReview(),
	}
	real.review.calls = map[string]*packageCalls{}
	if problems := reviewedListProblems(real, register, sites, strs); len(problems) > 0 {
		t.Fatalf("the real lists have problems:\n%s", strings.Join(problems, "\n"))
	}
	cases := reviewedListCases(real)
	if len(cases) == 0 {
		t.Fatal("no reviewed list entries")
	}
	for _, c := range cases {
		l := real
		c.mutate(&l)
		got := strings.Join(reviewedListProblems(l, register, sites, strs), "\n")
		if got == "" {
			t.Errorf("%s: goes unnoticed", c.name)
			continue
		}
		if !slices.ContainsFunc(c.needles, func(n string) bool { return strings.Contains(got, n) }) {
			t.Errorf("%s: no problem names %q:\n%s", c.name, c.needles, got)
		}
	}
}

// TestCredentialResidueScannerFindsSites guards the gate against going blind:
// a scanner that matched nothing would compare an empty set with an empty
// list and pass forever. It runs the scanner over a fixture with known sites.
func TestCredentialResidueScannerFindsSites(t *testing.T) {
	dir := t.TempDir()
	src := `package fixture

import "github.com/jeremyhahn/go-auth/pkg/internal/credential"

type T struct{ e interface{} }

func (t *T) Use(e enclaveLike) {
	_ = e.WithBytes(func([]byte) error { return nil })
	_ = credential.WithTransientString(e, nil)
	_ = credential.WithBytes(e, func([]byte) error { return nil })
	_, _ = provider.Open(ctx, cfg) // not a site: not a plaintext method
	_, _ = e.EqualTo(nil)          // not a site: does not expose plaintext
}

func Free(e enclaveLike) {
	func() { _ = e.WithBytes(nil) }()
}
`
	if err := os.WriteFile(filepath.Join(dir, "fixture.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture_test.go"), []byte("package fixture\n\nfunc x(e enclaveLike) { _ = e.WithBytes(nil) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := collectPlaintextSites(dir)
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	want := map[string]int{
		filepath.ToSlash(filepath.Join(filepath.Base(dir), "fixture.go")) + ":T.Use": 3,
		filepath.ToSlash(filepath.Join(filepath.Base(dir), "fixture.go")) + ":Free":  1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Fatalf("scanner found the wrong sites:\n%s", diff)
	}
}

// TestCredentialResidueScannerCallForms gives the scanner each form a use of a
// plaintext method or helper can take, one fixture file per form.
func TestCredentialResidueScannerCallForms(t *testing.T) {
	const helperImport = `"github.com/jeremyhahn/go-auth/pkg/internal/credential"`

	for _, tc := range []struct {
		name, src string
		want      map[string]int
	}{
		{
			name: "aliased import",
			src: `import cred ` + helperImport + `
func F(e enclaveLike) {
	_ = cred.WithTransientString(e, nil)
	_ = cred.WithBytes(e, nil)
	_ = cred.Require(e, nil) // not a site
}`,
			want: map[string]int{"F": 2},
		},
		{
			name: "dot import",
			src: `import . ` + helperImport + `
func F(e enclaveLike) {
	_ = WithTransientString(e, nil)
	_ = WithBytes(e, nil)
	_ = Require(e, nil) // not a site
}`,
			want: map[string]int{"F": 2},
		},
		{
			name: "same names without a dot import",
			src: `func F(e enclaveLike) {
	_ = WithTransientString(e, nil)
	_ = other.WithTransientString(e, nil)
}`,
			want: map[string]int{},
		},
		{
			name: "method value",
			src: `func F(e enclaveLike) {
	borrow := e.WithBytes
	_ = borrow(nil)
}`,
			want: map[string]int{"F": 1},
		},
		{
			name: "method expression",
			src: `func F(e enclaveLike) {
	_ = enclave.ByteAccess.WithBytes(e, nil)
}`,
			want: map[string]int{"F": 1},
		},
		{
			name: "helper as a value",
			src: `import ` + helperImport + `
func F(e enclaveLike) {
	lend := credential.WithTransientString
	_ = lend(e, nil)
}`,
			want: map[string]int{"F": 1},
		},
		{
			name: "dot-imported helper as a value",
			src: `import . ` + helperImport + `
func F(e enclaveLike) {
	lend := WithTransientString
	_ = lend(e, nil)
}`,
			want: map[string]int{"F": 1},
		},
		{
			name: "package-level function literal",
			src:  `var borrow = func(e enclaveLike) error { return e.WithBytes(nil) }`,
			want: map[string]int{"borrow": 1},
		},
		{
			name: "package-level function literals in one spec and in a composite",
			src: `var (
	one, two = func(e enclaveLike) error { return nil }, func(e enclaveLike) error { return e.WithBytes(nil) }
	table = map[string]func(enclaveLike) error{
		"a": func(e enclaveLike) error { return e.WithBytes(nil) },
		"b": func(e enclaveLike) error { return e.WithBytes(nil) },
	}
)`,
			want: map[string]int{"two": 1, "table": 2},
		},
		{
			name: "aliased import spelled with escapes",
			src: `import cred "github.com/jeremyhahn/go-auth/pkg/internal/cred\x65ntial"
func F(e enclaveLike) {
	_ = cred.WithTransientString(e, nil)
	_ = cred.WithBytes(e, nil)
}`,
			want: map[string]int{"F": 2},
		},
		{
			name: "dot import spelled with escapes",
			src: `import . "github.com/jeremyhahn/go-auth/pkg/internal/cred\u0065ntial"
func F(e enclaveLike) {
	lend := WithTransientString
	_ = lend(e, nil)
}`,
			want: map[string]int{"F": 1},
		},
		{
			name: "array length in a type declaration",
			src: `import ` + helperImport + `
type Buf [unsafe.Sizeof(credential.WithBytes)]byte
type Pair[T [unsafe.Sizeof(credential.WithTransientString)]int] struct{ a [len([1]int{0}) + int(unsafe.Sizeof(credential.WithBytes))]byte }`,
			want: map[string]int{"Buf": 1, "Pair": 2},
		},
		{
			name: "function signature, method signature and type parameters",
			src: `import ` + helperImport + `
func F(a [unsafe.Sizeof(credential.WithBytes)]byte) (b [unsafe.Sizeof(credential.WithTransientString)]byte) { return }
func (r *R) M(a [unsafe.Sizeof(credential.WithBytes)]byte) {}
func G[T [unsafe.Sizeof(credential.WithBytes)]int]() {}`,
			want: map[string]int{"F": 2, "R.M": 1, "G": 1},
		},
		{
			name: "variable type and constant",
			src: `import ` + helperImport + `
var v [unsafe.Sizeof(credential.WithBytes)]byte
const c = unsafe.Sizeof(credential.WithTransientString)`,
			want: map[string]int{"v": 1, "c": 1},
		},
		{
			name: "declaring the helpers and fields named like them is not a site",
			src: `import . ` + helperImport + `
type T struct{ WithBytes int }
type I interface{ WithTransientString() }
func g(WithBytes int) {}`,
			want: map[string]int{},
		},
		{
			name: "declaring the method is not a site",
			src: `type borrower interface{ WithBytes(func([]byte) error) error }
func (t T) WithBytes(fn func([]byte) error) error { return nil }`,
			want: map[string]int{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "fixture.go"), []byte("package fixture\n\n"+tc.src+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := collectPlaintextSites(dir)
			if err != nil {
				t.Fatalf("scan fixture: %v", err)
			}
			want := map[string]int{}
			for name, n := range tc.want {
				want[filepath.Base(dir)+"/fixture.go:"+name] = n
			}
			if diff := diffSiteCounts(want, got); diff != "" {
				t.Errorf("scanner found the wrong sites:\n%s", diff)
			}
		})
	}
}

// TestCredentialResidueScannerHiddenNames holds that a name is counted by what
// it refers to, not by its spelling: a local declaration that hides a
// dot-imported helper or the import name of the helper package is no use, and
// neither is a use of that local name. Selecting the plaintext method by name
// stays a use on any value.
func TestCredentialResidueScannerHiddenNames(t *testing.T) {
	const dot = "import . `github.com/jeremyhahn/go-auth/pkg/internal/credential`\n"
	const plain = "import `github.com/jeremyhahn/go-auth/pkg/internal/credential`\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  map[string]int
	}{
		{name: "dot-imported helper hidden by a local and called through it", files: map[string]string{"a.go": dot + `func F(fallback func(enclaveLike, func(string) error) error) {
	WithTransientString := fallback
	_ = WithTransientString
	_ = WithTransientString(nil, nil)
}`}, want: map[string]int{}},
		{name: "dot-imported helper, not hidden", files: map[string]string{"a.go": dot + `func F() {
	_ = WithTransientString
	_ = WithTransientString(nil, nil)
}`}, want: map[string]int{"F": 2}},
		{name: "helper used before a local declaration of its name", files: map[string]string{"a.go": dot + `func F() {
	_ = WithBytes(nil, nil)
	WithBytes := 1
	_ = WithBytes
}`}, want: map[string]int{"F": 1}},
		{name: "hidden in an inner block, used after it", files: map[string]string{"a.go": dot + `func F() {
	{
		WithBytes := 1
		_ = WithBytes
	}
	_ = WithBytes(nil, nil)
}`}, want: map[string]int{"F": 1}},
		{name: "parameter, named result, range variable and local function of the helper's name", files: map[string]string{"a.go": dot + `func P(WithBytes int) int { return WithBytes }
func N() (WithTransientString int) { WithTransientString = 1; return WithTransientString }
func R(xs []int) {
	for _, WithBytes := range xs {
		_ = WithBytes
	}
}
func L() {
	var WithBytes = func() {}
	WithBytes()
	type WithTransientString int
	var _ WithTransientString
}`}, want: map[string]int{}},
		{name: "the same without hiding", files: map[string]string{"a.go": dot + `func P(x int) int { _ = WithBytes; return x }
func N() (y int) { _ = WithTransientString; return y }
func R(xs []int) {
	for range xs {
		_ = WithBytes
	}
}
func L() { WithBytes(nil, nil) }`}, want: map[string]int{"P": 1, "N": 1, "R": 1, "L": 1}},
		{name: "composite literal with a field key of the helper's name", files: map[string]string{"a.go": dot + `type T struct{ WithBytes int }
func F() T { return T{WithBytes: 1} }`}, want: map[string]int{}},
		{name: "map literal with the helper as a key", files: map[string]string{"a.go": dot + `func F() map[any]int { return map[any]int{WithBytes: 1} }`}, want: map[string]int{"F": 1}},
		{name: "package-level function of the helper's name in another file, no dot import", files: map[string]string{
			"a.go": `func F() { WithBytes() }`,
			"b.go": `func WithBytes() {}`,
		}, want: map[string]int{}},
		{name: "import name hidden by a local", files: map[string]string{"a.go": plain + `func F(other struct{ WithTransientString func() }) {
	credential := other
	credential.WithTransientString()
	_ = credential.WithTransientString
}
var _ = credential.Require`}, want: map[string]int{}},
		{name: "import name, not hidden", files: map[string]string{"a.go": plain + `func F() {
	_ = credential.WithTransientString(nil, nil)
	_ = credential.WithTransientString
}`}, want: map[string]int{"F": 2}},
		{name: "hidden import name with a WithBytes method counts once, as the method", files: map[string]string{"a.go": plain + `func F(e enclaveLike) {
	credential := e
	_ = credential.WithBytes(nil)
}
var _ = credential.Require`}, want: map[string]int{"F": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("package fixture\n\n"+src+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := collectPlaintextSites(dir)
			if err != nil {
				t.Fatalf("scan fixture: %v", err)
			}
			want := map[string]int{}
			for name, n := range tc.want {
				want[filepath.Base(dir)+"/a.go:"+name] = n
			}
			if diff := diffSiteCounts(want, got); diff != "" {
				t.Errorf("scanner found the wrong sites:\n%s", diff)
			}
		})
	}
}

// TestCredentialResidueScannerBuilds holds that files of different builds,
// which the scanner type-checks together, do not hide or add sites for each
// other. Each file is "pkg/<path>"; want is keyed the same way.
func TestCredentialResidueScannerBuilds(t *testing.T) {
	const cgo = "//go:build cgo\n\npackage fixture\n\n"
	const nocgo = "//go:build !cgo\n\npackage fixture\n\n"
	const common = "package fixture\n\n"
	const helperPkg = "package credential\n\n"
	const dot = "import . `github.com/jeremyhahn/go-auth/pkg/internal/credential`\n"
	const plain = "import `github.com/jeremyhahn/go-auth/pkg/internal/credential`\n"
	const use = `func F() {
	_ = WithTransientString(nil, nil)
	_ = WithTransientString
}`
	const decl = `func WithTransientString(any, any) error { return nil }`
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  map[string]int
	}{
		{name: "dot-imported helper, declared at package level by another build", files: map[string]string{
			"fx/a.go": cgo + dot + use,
			"fx/b.go": nocgo + decl,
		}, want: map[string]int{"fx/a.go:F": 2}},
		{name: "the same in the other name order", files: map[string]string{
			"fx/a.go": nocgo + decl,
			"fx/b.go": cgo + dot + use,
		}, want: map[string]int{"fx/b.go:F": 2}},
		{name: "declared by another build, hidden by a local", files: map[string]string{
			"fx/a.go": cgo + dot + `func F() {
	WithTransientString := 1
	_ = WithTransientString
}
var _ = Require`,
			"fx/b.go": nocgo + decl,
		}, want: map[string]int{}},
		{name: "import name declared at package level by another build", files: map[string]string{
			"fx/a.go": cgo + plain + `func F() { _ = credential.WithTransientString(nil, nil) }`,
			"fx/b.go": nocgo + `var credential = struct{ WithTransientString func(any, any) error }{}`,
		}, want: map[string]int{"fx/a.go:F": 1}},
		{name: "the same function, method and variable in two builds", files: map[string]string{
			"fx/t.go": common + `type T struct{}`,
			"fx/a.go": cgo + plain + `func F() { _ = credential.WithTransientString(nil, nil) }
func (T) M() { _ = credential.WithTransientString }
var V = credential.WithTransientString(nil, nil)`,
			"fx/b.go": nocgo + dot + `func F() { _ = WithTransientString(nil, nil) }
func (T) M() { _ = WithTransientString }
var V = WithTransientString(nil, nil)`,
		}, want: map[string]int{"fx/a.go:F": 1, "fx/a.go:T.M": 1, "fx/a.go:V": 1, "fx/b.go:F": 1, "fx/b.go:T.M": 1, "fx/b.go:V": 1}},
		{name: "the same type with other fields in two builds, no helper-named key", files: map[string]string{
			"fx/a.go": cgo + `type T struct{ A int }`,
			"fx/b.go": nocgo + `type T struct{ B int }`,
			"fx/c.go": common + dot + `func F() (T, T) { return T{A: 1}, T{B: WithBytes(nil, nil)} }`,
		}, want: map[string]int{"fx/c.go:F": 1}},
		{name: "helper package declaring a helper in two builds", files: map[string]string{
			"internal/credential/a.go": "//go:build cgo\n\n" + helperPkg + `func WithBytes(any, any) error { return nil }
func G() { _ = WithBytes(nil, nil) }
func (T) M() { _ = WithBytes }`,
			"internal/credential/b.go": "//go:build !cgo\n\n" + helperPkg + `func WithBytes(any, any) error { return nil }
func G() { _ = WithBytes(nil, nil) }
func (T) M() { WithBytes := 1; _ = WithBytes }`,
			"internal/credential/t.go": helperPkg + `type T struct{}`,
		}, want: map[string]int{"internal/credential/a.go:G": 1, "internal/credential/a.go:T.M": 1, "internal/credential/b.go:G": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "pkg")
			writeFixtureTree(t, root, tc.files)
			got, err := collectPlaintextSites(root)
			if err != nil {
				t.Fatalf("scan fixture: %v", err)
			}
			want := map[string]int{}
			for name, n := range tc.want {
				want["pkg/"+name] = n
			}
			if diff := diffSiteCounts(want, got); diff != "" {
				t.Errorf("scanner found the wrong sites:\n%s", diff)
			}
		})
	}

	// A key of the helper's name in a literal of a type that two builds
	// declare cannot be judged: in one build it may be a field name, in the
	// other a map key. The scan fails, in a package and in the helper package.
	for name, files := range map[string]map[string]string{
		"package": {
			"fx/a.go": cgo + `type T struct{ WithBytes int }`,
			"fx/b.go": nocgo + `type T map[any]int`,
			"fx/c.go": common + dot + `var V = T{WithBytes: 1}`,
		},
		"helper package": {
			"internal/credential/a.go": "//go:build cgo\n\n" + helperPkg + `type T struct{ WithBytes int }
func WithBytes(any, any) error { return nil }`,
			"internal/credential/b.go": "//go:build !cgo\n\n" + helperPkg + `type T struct{ A int }
func WithBytes(any, any) error { return nil }`,
			"internal/credential/c.go": helperPkg + `var V = T{WithBytes: 1}`,
		},
	} {
		root := filepath.Join(t.TempDir(), "pkg")
		writeFixtureTree(t, root, files)
		if _, err := collectPlaintextSites(root); err == nil || !strings.Contains(err.Error(), "more than one build") {
			t.Errorf("%s: a key of a type declared by two builds was judged: %v", name, err)
		}
	}
}

// writeFixtureTree writes each file, by its path under root.
func writeFixtureTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, src := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCredentialResidueScannerUnjudged holds that a name the scanner cannot
// judge fails the scan instead of being skipped: here the key of a literal
// whose type comes from an unresolved package, in a file that dot-imports the
// helper package.
func TestCredentialResidueScannerUnjudged(t *testing.T) {
	dir := t.TempDir()
	src := "package fixture\n\nimport . `github.com/jeremyhahn/go-auth/pkg/internal/credential`\nimport `example.com/dep`\n\nvar V = dep.Options{WithBytes: 1}\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := collectPlaintextSites(dir); err == nil || !strings.Contains(err.Error(), "cannot be resolved") {
		t.Fatalf("an unjudged name was skipped: %v", err)
	}
}

// TestCredentialResidueImportPathUndecodable holds that an import path the
// scanner cannot decode fails the scan instead of being skipped.
func TestCredentialResidueImportPathUndecodable(t *testing.T) {
	file := &ast.File{Imports: []*ast.ImportSpec{{Path: &ast.BasicLit{Kind: token.STRING, Value: `"pkg/internal/cred\qntial"`}}}}
	if _, err := helperNamesIn("pkg/x/x.go", file); err == nil {
		t.Fatal("an undecodable import path was skipped")
	}
}

// collectPlaintextSites returns path:function -> number of plaintext-exposing
// uses, for every non-test .go file under root. Paths are relative to root's
// parent, so a scan of <repo>/pkg yields "pkg/...".
//
// A name counts by what it refers to, not by its spelling: the files of each
// package (one directory and package name), of every build, are type-checked
// together with go/types and an empty importer, so a local or package-level
// declaration that hides a helper or the helper package's import name is told
// from the helper. Files of different builds can declare the same names; how
// each case is judged is stated at helper and at twoBuilds, and a name that
// cannot be judged fails the scan. Selecting the plaintext method WithBytes
// stays by name, on any value: a local variable that hides the import name
// and has a method WithBytes counts once, as the method.
func collectPlaintextSites(root string) (map[string]int, error) {
	type unit struct {
		rel     string
		file    *ast.File
		helpers helperNames
	}
	groups := map[string][]unit{}
	var importErr error
	fset := token.NewFileSet()
	err := walkGoFiles(root, fset, func(rel string, file *ast.File) {
		helpers, err := helperNamesIn(rel, file)
		if err != nil {
			importErr = cmp.Or(importErr, err)
			return
		}
		key := path.Dir(rel) + " " + file.Name.Name
		groups[key] = append(groups[key], unit{rel, file, helpers})
	})
	if err = cmp.Or(err, importErr); err != nil {
		return nil, err
	}
	sites := map[string]int{}
	var problems []string
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		units := groups[key]
		var files []*ast.File
		for _, u := range units {
			files = append(files, u.file)
		}
		info := &types.Info{
			Defs:  map[*ast.Ident]types.Object{},
			Uses:  map[*ast.Ident]types.Object{},
			Types: map[ast.Expr]types.TypeAndValue{},
		}
		conf := types.Config{Importer: emptyImporter{}, FakeImportC: true, Error: func(error) {}}
		pkg, _ := conf.Check(strings.Fields(key)[0], fset, files, info)
		twoBuilds := redeclaresType(files)
		for _, u := range units {
			c := &siteCounter{helperNames: u.helpers, info: info, pkg: pkg, rel: u.rel, sites: sites, problems: &problems, literals: map[*ast.KeyValueExpr]types.Type{}, twoBuilds: twoBuilds}
			c.declarations(u.file)
		}
	}
	if len(problems) > 0 {
		return sites, errors.New(strings.Join(problems, "\n"))
	}
	return sites, nil
}

// redeclaresType reports whether more than one of files declares the same
// package-level type name, as files of different builds can.
func redeclaresType(files []*ast.File) bool {
	seen := map[string]bool{}
	for _, file := range files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				name := spec.(*ast.TypeSpec).Name.Name
				if seen[name] && name != "_" {
					return true
				}
				seen[name] = true
			}
		}
	}
	return false
}

// walkGoFiles parses every non-test .go file under root, whatever its build
// constraints, and passes it to visit with its path relative to root's parent.
func walkGoFiles(root string, fset *token.FileSet, visit func(rel string, file *ast.File)) error {
	base := filepath.Dir(root)

	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || (strings.HasPrefix(name, ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		visit(filepath.ToSlash(rel), file)
		return nil
	})
}

// helperNames is how one file can refer to the helper package.
type helperNames struct {
	qualifiers map[string]bool // names the package is imported under
	bare       bool            // helpers are in scope unqualified
	dot        bool            // because the file dot-imports the package
}

// helperNamesIn reads file's imports. The helper package itself uses its
// helpers unqualified, as a file that dot-imports it does.
func helperNamesIn(rel string, file *ast.File) (helperNames, error) {
	names := helperNames{qualifiers: map[string]bool{}, bare: path.Dir(rel) == helperPackage}
	for _, imp := range file.Imports {
		// Decode the literal: an import path may be spelled with escapes.
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return names, fmt.Errorf("%s: import path %s: %w", rel, imp.Path.Value, err)
		}
		if !strings.HasSuffix(importPath, "/"+helperPackage) {
			continue
		}
		switch {
		case imp.Name == nil:
			names.qualifiers[path.Base(helperPackage)] = true
		case imp.Name.Name == ".":
			names.bare, names.dot = true, true
		default:
			names.qualifiers[imp.Name.Name] = true
		}
	}
	return names, nil
}

// siteCounter counts the uses in one file, with its package's resolution.
type siteCounter struct {
	helperNames
	info     *types.Info
	pkg      *types.Package
	rel      string
	sites    map[string]int
	problems *[]string
	literals map[*ast.KeyValueExpr]types.Type // the literal each key belongs to
	// twoBuilds: a package-level type name is declared by more than one file,
	// so the joint check gives a literal the type of one build only.
	twoBuilds bool
}

// declarations counts every part of each declaration of the file: receiver,
// type parameters, signature and body of a function; the type and values of a
// variable or constant; a type's parameters and definition. A site outside a
// body is named by what is declared. Declared names are not uses.
func (c *siteCounter) declarations(file *ast.File) {
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			site := c.rel + ":" + funcName(decl)
			if decl.Recv != nil {
				c.count(site, decl.Recv)
			}
			c.count(site, decl.Type)
			if decl.Body != nil {
				c.count(site, decl.Body)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					if spec.TypeParams != nil {
						c.count(c.rel+":"+spec.Name.Name, spec.TypeParams)
					}
					c.count(c.rel+":"+spec.Name.Name, spec.Type)
				case *ast.ValueSpec:
					if spec.Type != nil {
						c.count(c.rel+":"+spec.Names[0].Name, spec.Type)
					}
					for i, value := range spec.Values {
						// One call can initialize several variables; name the first.
						name := spec.Names[0]
						if len(spec.Names) == len(spec.Values) {
							name = spec.Names[i]
						}
						c.count(c.rel+":"+name.Name, value)
					}
				}
			}
		}
	}
}

// count adds to the site each use of a plaintext method or helper in node.
func (c *siteCounter) count(site string, node ast.Node) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if n.Sel.Name == plaintextMethod || (plaintextHelpers[n.Sel.Name] && c.helperPackage(n.X)) {
				c.sites[site]++
			}
			// Only the operand: the selected name is not a bare identifier.
			c.count(site, n.X)
			return false
		case *ast.Field:
			// A field's or parameter's names are declared, not used.
			c.count(site, n.Type)
			return false
		case *ast.CompositeLit:
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					c.literals[kv] = c.info.TypeOf(n)
				}
			}
		case *ast.KeyValueExpr:
			// The key of a struct literal is a field name, not a use; the key
			// of a map literal is an expression. The literal's type tells.
			id, ok := n.Key.(*ast.Ident)
			if !ok {
				break
			}
			if c.bare && plaintextHelpers[id.Name] && c.twoBuilds {
				// The literal's type may be a struct in one build and a map
				// in another: the key cannot be judged from one of them.
				c.problem(id, "a key of a literal whose type more than one build declares")
				c.count(site, n.Value)
				return false
			}
			switch kind := c.literalKind(n).(type) {
			case *types.Map:
			case *types.Struct:
				c.count(site, n.Value)
				return false
			default:
				if kind == nil && c.bare && plaintextHelpers[id.Name] {
					c.problem(id, "a key of a literal whose type cannot be resolved")
				}
				c.count(site, n.Value)
				return false
			}
		case *ast.Ident:
			if c.bare && plaintextHelpers[n.Name] && c.helper(n) {
				c.sites[site]++
			}
		}
		return true
	})
}

// helper reports whether a bare name refers to a helper. A declared name does
// not. In a file that dot-imports the helper package, the empty importer gives
// that package no names, so a reference to a helper resolves to nothing. The
// files of every build are checked together, so a name there can also resolve
// to a package-level declaration of another file; Go refuses a package-level
// declaration of a name that a file of the same build dot-imports, so that
// declaration is of another build and the name is still the helper. Only an
// object of an inner scope (a function, a block) hides it. In the helper
// package, the name must resolve to its package-level declaration, of any build.
func (c *siteCounter) helper(id *ast.Ident) bool {
	if _, declared := c.info.Defs[id]; declared {
		return false
	}
	obj, ok := c.info.Uses[id]
	switch {
	case !ok && c.dot:
		return true
	case !ok:
		c.problem(id, "a name that does not resolve")
		return false
	}
	return obj.Parent() == c.pkg.Scope()
}

// helperPackage reports whether x is the import name of the helper package,
// and not a local declaration that hides it.
func (c *siteCounter) helperPackage(x ast.Expr) bool {
	id, ok := x.(*ast.Ident)
	if !ok {
		return false
	}
	switch obj := c.info.Uses[id].(type) {
	case *types.PkgName:
		return strings.HasSuffix(obj.Imported().Path(), "/"+helperPackage)
	case nil:
		if c.qualifiers[id.Name] {
			c.problem(id, "an import name that does not resolve")
		}
	}
	return false
}

// literalKind is the underlying type of the composite literal kv belongs to,
// through a pointer, or nil when it cannot be resolved.
func (c *siteCounter) literalKind(kv *ast.KeyValueExpr) types.Type {
	t := c.literals[kv]
	if t == nil || t == types.Typ[types.Invalid] {
		return nil
	}
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	return t.Underlying()
}

// problem records a name the scan cannot judge: it fails the scan.
func (c *siteCounter) problem(id *ast.Ident, what string) {
	*c.problems = append(*c.problems, fmt.Sprintf("%s: %s: %s", c.rel, id.Name, what))
}

// registerRow is one row of the residue register's table.
type registerRow struct {
	id     string
	text   string   // the whole line
	sites  []string // the path:function names in its file:function column
	closed bool     // the residue was removed and has no site
	name   string   // the first name in its file:function column
	// packages are the other pkg/ names in that column that are not sites.
	packages []string
	// arguments are the quoted names in that column written after the word
	// "argument": each is a reviewed parameter of every site of the row.
	arguments []string
	// others are the quoted names in that column that are none of these.
	others []string
}

var (
	registerIDPattern        = regexp.MustCompile(`^R[0-9]+$`)
	registerDelimiterPattern = regexp.MustCompile(`^:?-+:?$`)
	// A site: a Go file under pkg/ and a function or Type.method in it, with
	// the identifiers Go allows.
	registerSitePattern = regexp.MustCompile(`^pkg/[^\s:]+\.go:[\pL_][\pL\pN_]*(\.[\pL_][\pL\pN_]*)?$`)
	// A package under pkg/. "pkg/" alone is the tree, not a package.
	registerPackagePattern = regexp.MustCompile(`^pkg/[\pL\pN_.-]+(/[\pL\pN_.-]+)*$`)
	// Anything that refers to a Go file under pkg/, well formed or not.
	registerRefPattern = regexp.MustCompile(`pkg/\S*\.go`)
	// The text before a quoted name that makes it an argument.
	registerArgumentPattern = regexp.MustCompile(`\bargument\s*$`)
)

// parseRegister returns the rows of the register's table, and a problem for
// each line of it, or table row outside it, that it cannot read as a row.
func parseRegister(register string) ([]registerRow, []string) {
	lines := strings.Split(register, "\n")
	header := -1
	for i, line := range lines {
		if cells := tableCells(line); len(cells) > 1 && cells[0] == "ID" {
			header = i
			break
		}
	}
	if header < 0 || header+1 == len(lines) || !isDelimiterRow(lines[header+1]) {
		return nil, []string{fmt.Sprintf("%s: no register table: want a header row \"| ID | file:function | ...\" and its delimiter row", residueRegister)}
	}
	width := len(tableCells(lines[header]))
	problems := renderingProblems(lines, header)

	// The table runs to the first blank line; every line in it is a row.
	var rows []registerRow
	end := len(lines)
	for i := header + 2; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			end = i
			break
		}
		if !strings.HasPrefix(line, "|") {
			problems = append(problems, fmt.Sprintf("%s: this row does not start with a pipe in the first column, so it may not render as a table row:\n%s", residueRegister, line))
		}
		cells := tableCells(line)
		if len(cells) != width {
			problems = append(problems, fmt.Sprintf("%s: this row has %d cells, the table %d:\n%s", residueRegister, len(cells), width, line))
			continue
		}
		if !registerIDPattern.MatchString(cells[0]) {
			problems = append(problems, fmt.Sprintf("%s: the first cell %q of this row is not a residue ID R<n>:\n%s", residueRegister, cells[0], line))
			continue
		}
		if slices.Contains(cells[1:], "") {
			problems = append(problems, fmt.Sprintf("%s: this row has an empty cell:\n%s", residueRegister, line))
			continue
		}
		row := registerRow{id: cells[0], text: line, closed: strings.Contains(cells[1], "(closed)")}
		// Every name in the column is read: one that refers to a file under
		// pkg/ must be quoted, well formed and, below, a listed site.
		parts := strings.Split(cells[1], "`")
		if len(parts)%2 == 0 {
			problems = append(problems, fmt.Sprintf("%s: this row has an unbalanced backtick:\n%s", residueRegister, line))
			continue
		}
		for j, part := range parts {
			if j%2 == 0 {
				if ref := registerRefPattern.FindString(part); ref != "" {
					problems = append(problems, fmt.Sprintf("%s: this row names %q outside backticks:\n%s", residueRegister, ref, line))
				}
				continue
			}
			if row.name == "" {
				row.name = part
			}
			switch {
			case registerSitePattern.MatchString(part):
				row.sites = append(row.sites, part)
			case registerRefPattern.MatchString(part):
				problems = append(problems, fmt.Sprintf("%s: %q is a malformed site, want `pkg/...go:function`:\n%s", residueRegister, part, line))
			case registerPackagePattern.MatchString(part):
				row.packages = append(row.packages, part)
			case registerArgumentPattern.MatchString(parts[j-1]):
				row.arguments = append(row.arguments, part)
			default:
				row.others = append(row.others, part)
			}
		}
		rows = append(rows, row)
	}

	// A row elsewhere would render, but in a table the gate does not read.
	for i, line := range lines {
		if i >= header && i < end {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "|") || isDelimiterRow(line) {
			problems = append(problems, fmt.Sprintf("%s: this table row is outside the register table:\n%s", residueRegister, line))
		}
	}
	return rows, problems
}

// renderingProblems holds the register table to one GitHub renders as a
// table, by a strict rule rather than a Markdown parser: the header and the
// delimiter start with a pipe in the first column, and no line above the table
// leaves a fenced code block open (three or more backticks or tildes, closed
// only by a bare fence of the same character and at least the same length) or
// opens HTML. Any line above the table that starts with "<", or holds "<!--",
// is refused, whether or not it is closed before the table; the register has
// none. The header follows a blank line or starts the file, so no paragraph or
// list item takes it in, and the delimiter has as many cells as the header.
// Cells split at every pipe not escaped by a backslash, inside a code span too,
// as GitHub splits them (tableCells).
func renderingProblems(lines []string, header int) []string {
	var problems []string
	if header > 0 && strings.TrimSpace(lines[header-1]) != "" {
		problems = append(problems, fmt.Sprintf("%s: the register table's header must follow a blank line, or the line above may take it in:\n%s", residueRegister, lines[header-1]))
	}
	if h, d := len(tableCells(lines[header])), len(tableCells(lines[header+1])); h != d {
		problems = append(problems, fmt.Sprintf("%s: the table's delimiter row has %d cells, its header %d, so the table does not render", residueRegister, d, h))
	}
	for _, line := range lines[header : header+2] {
		if !strings.HasPrefix(line, "|") {
			problems = append(problems, fmt.Sprintf("%s: the table's header and delimiter must start with a pipe in the first column, or the table may not render:\n%s", residueRegister, line))
		}
	}
	fence := ""
	for _, line := range lines[:header] {
		text := strings.TrimLeft(line, " \t")
		run := func() string {
			for _, c := range "`~" {
				n := len(text) - len(strings.TrimLeft(text, string(c)))
				if n >= 3 {
					return text[:n]
				}
			}
			return ""
		}()
		switch {
		case fence == "" && run != "":
			fence = run
		case fence != "":
			if run != "" && run[0] == fence[0] && len(run) >= len(fence) && strings.TrimSpace(text[len(run):]) == "" {
				fence = ""
			}
		case strings.HasPrefix(text, "<") || strings.Contains(line, "<!--"):
			problems = append(problems, fmt.Sprintf("%s: this line above the register table opens HTML, which may hide the table:\n%s", residueRegister, line))
		}
	}
	if fence != "" {
		problems = append(problems, fmt.Sprintf("%s: the register table stands in a fenced code block opened by %q above it", residueRegister, fence))
	}
	return problems
}

// tableCells splits a table row into its trimmed cells. The outer pipes are
// optional, as in GitHub's Markdown; an escaped pipe does not split.
func tableCells(line string) []string {
	line = strings.TrimSpace(line)
	if !strings.Contains(strings.ReplaceAll(line, `\|`, ""), "|") {
		return []string{line}
	}
	line = strings.TrimPrefix(line, "|")
	if strings.HasSuffix(line, "|") && !strings.HasSuffix(line, `\|`) {
		line = strings.TrimSuffix(line, "|")
	}
	var cells []string
	start := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '|':
			cells = append(cells, strings.TrimSpace(line[start:i]))
			start = i + 1
		}
	}
	return append(cells, strings.TrimSpace(line[start:]))
}

// isDelimiterRow reports whether line is a table's delimiter row, |---|---|.
func isDelimiterRow(line string) bool {
	cells := tableCells(line)
	if len(cells) < 2 {
		return false
	}
	for _, cell := range cells {
		if !registerDelimiterPattern.MatchString(cell) {
			return false
		}
	}
	return true
}

// registeredSites returns the "ID name" pairs the register must name: the
// residues of the call-site allowlist, the string credentials and the reviewed
// closed rows.
// closedResidueRows are the reviewed rows of residues that were removed, as
// "ID name", where name is the first name in the row's file:function column.
// They name no site, so only this list keeps one from being added, doubled or
// deleted unnoticed.
var closedResidueRows = []string{
	"R4 pkg/otp", // pquerna/otp, removed by #46
}

// multiSiteRegisterRows are the reviewed rows of the register that name more
// than one site, each as its ID and its sites. Any other row names exactly one
// site, so two rows cannot be merged into one and lose the text of either.
var multiSiteRegisterRows = [][]string{
	// One bind: Authenticate lends the password that ldapConn.Bind passes on.
	{"R1", "pkg/ldap/authenticator.go:Authenticator.Authenticate", "pkg/ldap/authenticator.go:ldapConn.Bind"},
	// One code: the plain and the PKCE exchange take it the same way.
	{"R7", "pkg/oauth/authenticator.go:Authenticator.ExchangeAuthorizationCode", "pkg/oauth/pkce.go:Authenticator.ExchangeAuthorizationCodePKCE"},
	// One encoded seed: the secret and the provisioning URI that carries it.
	{"R8", "pkg/otp/seed.go:EncodeSecret", "pkg/otp/authenticator.go:Authenticator.ProvisioningURI"},
	// One code: derive returns it and Generate hands it out.
	{"R8", "pkg/otp/authenticator.go:Authenticator.derive", "pkg/otp/authenticator.go:Authenticator.Generate"},
}

func registeredSites(residues map[string]bool, review registerReview) map[string]bool {
	want := map[string]bool{}
	for residue := range residues {
		want[residue] = true
	}
	for _, c := range review.credentials {
		want[c.residue+" "+c.function] = true
	}
	for _, closed := range review.closed {
		want[closed] = true
	}
	return want
}

// The reviewed lists below each give the row that owns an entry first, as its
// ID and its sites ("R2 pkg/x/x.go:F", or a reviewed group of
// multiSiteRegisterRows in any order), then the entry's names. An entry is
// accepted on its own row only, so it cannot move to a sibling row of the
// same ID unnoticed.

// supportingRegisterFunctions are the reviewed functions a row names beside
// its sites, in full. They are not sites: each must be declared in the file it
// names and still be reached from each owning site, and all of a row's must be
// on that one row, so none is renamed, added, dropped, left unused or moved
// unnoticed.
var supportingRegisterFunctions = [][]string{
	// The Message-Authenticator HMAC, keyed by the shared secret, that the
	// EAP-TLS conversation computes and checks on every round trip.
	{"R2 pkg/radius/eaptls.go:Authenticator.authenticateEAPTLS", "pkg/radius/eap.go:setMessageAuthenticator", "pkg/radius/eap.go:verifyMessageAuthenticator"},
}

// registerNames are the reviewed quoted names of the file:function column that
// name nothing in the code: not a site, a package, a supporting function or an
// argument. A Go identifier is refused here: a parameter is written "argument
// `name`" and taken from the owning sites' entries in stringCredentials.
var registerNames = [][]string{
	// The tree, in "no `pkg/` call site": it names no package.
	{"R7 pkg/otp/seed.go:DecodeSeed", "pkg/"},
}

// registerPackages are the reviewed packages an active row may name beside its
// sites. A closed row names its package through closedResidueRows instead.
var registerPackages = [][]string{}

// registerReview is what the register is checked against besides its sites.
type registerReview struct {
	groups   [][]string // reviewed rows of more than one site
	support  [][]string // reviewed supporting functions, by owning row
	names    [][]string // reviewed other names, by owning row
	packages [][]string // reviewed packages of active rows, by owning row
	// credentials are the reviewed string credentials: their sites must have a
	// row, and their named parameters are the arguments a row may name.
	credentials []stringCredential
	closed      []string // reviewed closed rows, "ID name"
	root        string   // where the files of the supporting functions are read
	// calls caches the packages read for the supporting functions, when set.
	calls map[string]*packageCalls
}

// realRegisterReview is the review of this repository's register.
func realRegisterReview() registerReview {
	return registerReview{groups: multiSiteRegisterRows, support: supportingRegisterFunctions, names: registerNames, packages: registerPackages, credentials: stringCredentials, closed: closedResidueRows, root: repoRoot}
}

// checkRegister checks the register against its sites and reviewed groups
// only, with no supporting functions and no other names.
func checkRegister(register string, want map[string]bool, groups [][]string) []string {
	return checkRegisterReviewed(register, want, registerReview{groups: groups})
}

// checkRegisterReviewed compares the register's rows with the "ID
// path:function" pairs it must name. Each pair needs exactly one row, so no row
// can be deleted unnoticed, and a row may name nothing else than its sites, its
// package, the arguments of its sites, and the supporting functions and names
// of the review. Every part of every reviewed entry must refer to something
// that exists: its owner to listed sites, its names to a row and to the code.
// The free text of a row (cause, bound, fix) and a credential's reason are not
// judged: no test can tell whether prose is right.
func checkRegisterReviewed(register string, want map[string]bool, review registerReview) []string {
	rows, problems := parseRegister(register)
	named := map[string]int{}
	// A reviewed group must be one row, always.
	reviewed, grouped := map[string]bool{}, map[string]int{}
	for _, group := range review.groups {
		key := groupKey(group[0], group[1:])
		if reviewed[key] {
			problems = append(problems, fmt.Sprintf("multiSiteRegisterRows: the %s group %s is listed twice", group[0], strings.Join(group[1:], ", ")))
		}
		reviewed[key] = true
	}
	// The arguments a row may name: the named parameters of its sites' entries
	// in stringCredentials, under the entry's residue ID.
	params := map[string]map[string]bool{}
	for _, c := range review.credentials {
		n, name, ok := strings.Cut(c.value, "=")
		if !ok || !strings.HasPrefix(n, "param") {
			continue
		}
		key := c.residue + " " + c.function
		if params[key] == nil {
			params[key] = map[string]bool{}
		}
		params[key][name] = true
	}
	// The owner of an entry of a reviewed list is an ID and one listed site,
	// or the sites of a reviewed group, and the entry names something.
	for _, list := range []struct {
		name    string
		entries [][]string
	}{{"supportingRegisterFunctions", review.support}, {"registerNames", review.names}, {"registerPackages", review.packages}} {
		for _, entry := range list.entries {
			id, rest, _ := strings.Cut(entry[0], " ")
			sites := strings.Fields(rest)
			if !registerIDPattern.MatchString(id) || len(sites) == 0 {
				problems = append(problems, fmt.Sprintf("%s: the owner %q of %v is not an ID and its sites", list.name, entry[0], entry[1:]))
			}
			for _, site := range sites {
				if !want[id+" "+site] {
					problems = append(problems, fmt.Sprintf("%s: the owner %q of %v names %s, which is not a listed %s site", list.name, entry[0], entry[1:], site, id))
				}
			}
			if len(sites) > 1 && !reviewed[groupKey(id, sites)] {
				problems = append(problems, fmt.Sprintf("%s: the owner %q of %v is not a reviewed group of multiSiteRegisterRows", list.name, entry[0], entry[1:]))
			}
			if len(entry) < 2 {
				problems = append(problems, fmt.Sprintf("%s: the entry of %q names nothing", list.name, entry[0]))
			}
		}
	}
	for _, entry := range review.names {
		for _, name := range entry[1:] {
			if token.IsIdentifier(name) {
				problems = append(problems, fmt.Sprintf("registerNames: %q of %q is a Go identifier: write a parameter as \"argument `%s`\", from stringCredentials", name, entry[0], name))
			}
		}
	}
	// An entry's key is its owner, as groupKey renders it, and its name.
	owned := func(list [][]string) map[string]int {
		keys := map[string]int{}
		for _, entry := range list {
			id, sites, _ := strings.Cut(entry[0], " ")
			for _, name := range entry[1:] {
				keys[groupKey(id, strings.Fields(sites))+" | "+name] = 0
			}
		}
		return keys
	}
	supporting, supported := map[string]bool{}, map[string]int{}
	for _, group := range review.support {
		id, sites, _ := strings.Cut(group[0], " ")
		for _, fn := range group[1:] {
			supporting[id+" "+fn] = true
		}
		supported[groupKey(id, strings.Fields(sites))+" | "+strings.Join(slices.Sorted(slices.Values(group[1:])), " ")] = 0
	}
	others, packages := owned(review.names), owned(review.packages)
	for _, row := range rows {
		var sites, helpers []string
		for _, site := range row.sites {
			if supporting[row.id+" "+site] {
				helpers = append(helpers, site)
			} else {
				sites = append(sites, site)
			}
		}
		row.sites = sites
		owner := groupKey(row.id, sites)
		for _, name := range row.others {
			key := owner + " | " + name
			if _, ok := others[key]; !ok {
				problems = append(problems, fmt.Sprintf("%s: this row names %q, which is not a site `pkg/...go:function`, a package, a reviewed supporting function or a reviewed name of this row in registerNames:\n%s", residueRegister, name, row.text))
				continue
			}
			others[key]++
		}
		if len(row.arguments) > 0 && len(sites) == 0 && !row.closed {
			problems = append(problems, fmt.Sprintf("%s: this row names an argument but no site:\n%s", residueRegister, row.text))
		}
		for _, name := range row.arguments {
			for _, site := range sites {
				if !params[row.id+" "+site][name] {
					problems = append(problems, fmt.Sprintf("%s: this row names the argument %q, which is not a reviewed parameter of %s %s in stringCredentials:\n%s", residueRegister, name, row.id, site, row.text))
				}
			}
		}
		if !row.closed {
			for _, pkg := range row.packages {
				key := owner + " | " + pkg
				if _, ok := packages[key]; !ok {
					problems = append(problems, fmt.Sprintf("%s: this active row names the package %q, which is not on registerPackages:\n%s", residueRegister, pkg, row.text))
					continue
				}
				packages[key]++
			}
		}
		if len(helpers) > 0 {
			key := owner + " | " + strings.Join(slices.Sorted(slices.Values(helpers)), " ")
			if _, ok := supported[key]; ok {
				supported[key]++
			} else {
				problems = append(problems, fmt.Sprintf("%s: the supporting functions of this row are not a reviewed group of supportingRegisterFunctions:\n%s", residueRegister, row.text))
			}
		}
		if row.closed {
			// A closed row names a site that is gone; it must be a reviewed one.
			key := row.id + " " + row.name
			if len(row.sites) > 0 || len(helpers) > 0 || len(row.packages) > 1 || len(row.arguments) > 0 {
				problems = append(problems, fmt.Sprintf("%s: a closed row names only its reviewed package, this closed row names more:\n%s", residueRegister, row.text))
				continue
			}
			if !want[key] || strings.Contains(row.name, ".go:") {
				problems = append(problems, fmt.Sprintf("%s: this (closed) row is not a reviewed closed row:\n%s", residueRegister, row.text))
				continue
			}
			named[key]++
			continue
		}
		if len(row.sites) == 0 {
			problems = append(problems, fmt.Sprintf("%s: this row names no `pkg/...go:function` and is not (closed):\n%s", residueRegister, row.text))
		}
		if len(row.sites) > 1 {
			key := groupKey(row.id, row.sites)
			if !reviewed[key] {
				problems = append(problems, fmt.Sprintf("%s: this row names more than one site and is not a reviewed group of multiSiteRegisterRows:\n%s", residueRegister, row.text))
			}
			grouped[key]++
		}
		for _, site := range row.sites {
			named[row.id+" "+site]++
		}
	}
	for residue, rows := range named {
		id, site, _ := strings.Cut(residue, " ")
		if !want[residue] {
			problems = append(problems, fmt.Sprintf("%s: the %s row for %s is not a listed site", residueRegister, id, site))
		}
		if rows > 1 {
			problems = append(problems, fmt.Sprintf("%s: more than one %s row names %s", residueRegister, id, site))
		}
	}
	for _, group := range review.groups {
		members := strings.Join(group[1:], ", ")
		if len(group) < 3 {
			problems = append(problems, fmt.Sprintf("multiSiteRegisterRows: the %s group %s has fewer than two sites", group[0], members))
		}
		for _, site := range group[1:] {
			if !want[group[0]+" "+site] {
				problems = append(problems, fmt.Sprintf("multiSiteRegisterRows: %s of the reviewed %s group %s is not a listed site", site, group[0], members))
			}
		}
		switch n := grouped[groupKey(group[0], group[1:])]; {
		case n == 0:
			problems = append(problems, fmt.Sprintf("%s: the reviewed %s group %s is not one row", residueRegister, group[0], members))
		case n > 1:
			problems = append(problems, fmt.Sprintf("%s: the reviewed %s group %s is named by %d rows", residueRegister, group[0], members, n))
		}
	}
	for residue := range want {
		if named[residue] == 0 {
			id, site, _ := strings.Cut(residue, " ")
			problems = append(problems, fmt.Sprintf("%s: no %s row names `%s`", residueRegister, id, site))
		}
	}
	declared := map[string]map[string]bool{}
	calls := review.calls
	if calls == nil {
		calls = map[string]*packageCalls{}
	}
	for _, group := range review.support {
		id, sites, _ := strings.Cut(group[0], " ")
		switch n := supported[groupKey(id, strings.Fields(sites))+" | "+strings.Join(slices.Sorted(slices.Values(group[1:])), " ")]; {
		case n == 0:
			problems = append(problems, fmt.Sprintf("%s: no row %s names the supporting functions %s", residueRegister, group[0], strings.Join(group[1:], ", ")))
		case n > 1:
			problems = append(problems, fmt.Sprintf("%s: more than one row %s names the supporting functions %s", residueRegister, group[0], strings.Join(group[1:], ", ")))
		}
		for _, fn := range group[1:] {
			if want[id+" "+fn] {
				problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: %s is a listed site, not a supporting function", fn))
			}
			file, name, ok := strings.Cut(fn, ".go:")
			if !ok || !registerSitePattern.MatchString(fn) {
				problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: %q is malformed, want `pkg/...go:function`", fn))
				continue
			}
			file += ".go"
			if declared[file] == nil {
				decls, err := declaredFunctions(filepath.Join(review.root, filepath.FromSlash(file)))
				if err != nil {
					problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: cannot read %s: %v", file, err))
					continue
				}
				declared[file] = decls
			}
			if !declared[file][name] {
				problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: %s is not declared in %s", fn, file))
				continue
			}
			// Each owning site must still reach it, by a call or a use as a
			// value, directly or through functions of its package.
			for _, site := range strings.Fields(sites) {
				dir := path.Dir(strings.SplitN(site, ".go:", 2)[0])
				if dir != path.Dir(file) {
					problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: %s is not in the package of %s", fn, site))
					continue
				}
				if calls[dir] == nil {
					pc, err := loadPackageCalls(review.root, dir)
					if err != nil {
						problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: cannot read %s: %v", dir, err))
						continue
					}
					calls[dir] = pc
				}
				if !calls[dir].reaches(site, fn) {
					problems = append(problems, fmt.Sprintf("supportingRegisterFunctions: %s does not reach the supporting function %s", site, fn))
				}
			}
		}
	}
	for name, n := range packages {
		owner, pkg, _ := strings.Cut(name, " | ")
		if n == 0 {
			problems = append(problems, fmt.Sprintf("%s: no row %s names the package `%s` of registerPackages", residueRegister, owner, pkg))
		}
		if info, err := os.Stat(filepath.Join(review.root, filepath.FromSlash(pkg))); err != nil || !info.IsDir() {
			problems = append(problems, fmt.Sprintf("registerPackages: %s is not a directory", pkg))
		}
	}
	for name, n := range others {
		if n == 0 {
			owner, other, _ := strings.Cut(name, " | ")
			problems = append(problems, fmt.Sprintf("%s: no row %s names `%s` of registerNames", residueRegister, owner, other))
		}
	}
	sort.Strings(problems)
	return problems
}

// packageCalls is which functions and methods of one package each one uses,
// by a call or as a value, resolved with go/types: a local variable, a
// function of another package or a method of another type with the same name
// is a different object, and a name in a comment or a string is no use.
type packageCalls struct {
	byName map[string]*types.Func        // "pkg/...go:Func" or "pkg/...go:Recv.Method"
	uses   map[*types.Func][]*types.Func // what each declared function uses
}

// loadPackageCalls type-checks the non-test files of dir, of every build, with
// imports left empty: only the package's own functions need to resolve, so
// errors about the rest are ignored and nothing is compiled.
func loadPackageCalls(root, dir string) (*packageCalls, error) {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var rels []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(dir), name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		if len(files) > 0 && file.Name.Name != files[0].Name.Name {
			continue
		}
		files = append(files, file)
		rels = append(rels, dir+"/"+name)
	}
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: emptyImporter{}, FakeImportC: true, Error: func(error) {}}
	pkg, _ := conf.Check(dir, fset, files, info)
	pc := &packageCalls{byName: map[string]*types.Func{}, uses: map[*types.Func][]*types.Func{}}
	for i, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			obj, ok := info.Defs[fn.Name].(*types.Func)
			if !ok {
				continue
			}
			pc.byName[rels[i]+":"+funcName(fn)] = obj
			ast.Inspect(fn, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if used, ok := info.Uses[id].(*types.Func); ok && used.Pkg() == pkg {
						pc.uses[obj] = append(pc.uses[obj], used.Origin())
					}
				}
				return true
			})
		}
	}
	return pc, nil
}

// reaches reports whether the function named from uses the function named to,
// directly or through other functions of the package.
func (pc *packageCalls) reaches(from, to string) bool {
	start, target := pc.byName[from], pc.byName[to]
	if start == nil || target == nil {
		return false
	}
	seen := map[*types.Func]bool{start: true}
	for queue := []*types.Func{start}; len(queue) > 0; queue = queue[1:] {
		for _, next := range pc.uses[queue[0]] {
			if next == target {
				return true
			}
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false
}

// emptyImporter gives every import as an empty package.
type emptyImporter struct{}

func (emptyImporter) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

// declaredFunctions returns the functions and methods a Go file declares, as
// "Func" or "Recv.Method". Parsing ignores build constraints, so a file of any
// build is read.
func declaredFunctions(path string) (map[string]bool, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decls := map[string]bool{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			decls[funcName(fn)] = true
		}
	}
	return decls, nil
}

// groupKey names a row's sites under its ID, in any order.
func groupKey(id string, sites []string) string {
	sorted := slices.Sorted(slices.Values(sites))
	return id + " " + strings.Join(sorted, " ")
}

// funcName renders a declaration as "Func" or "Recv.Method".
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if generic, ok := recv.(*ast.IndexExpr); ok {
		recv = generic.X
	}
	if generic, ok := recv.(*ast.IndexListExpr); ok {
		recv = generic.X
	}
	if ident, ok := recv.(*ast.Ident); ok {
		return ident.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// readResidueAllowlist parses the allowlist into path:function -> count, and
// the set of "ID path:function" residues it lists, leaving out internal sites. A
// site may appear on several lines, once per call.
func readResidueAllowlist(t *testing.T, path string) (map[string]int, map[string]bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read allowlist: %v", err)
	}
	sites, residues, problems := parseResidueAllowlist(string(data))
	for _, problem := range problems {
		t.Error(problem)
	}
	return sites, residues
}

// parseResidueAllowlist is readResidueAllowlist over the list's text.
func parseResidueAllowlist(text string) (map[string]int, map[string]bool, []string) {
	sites := map[string]int{}
	residues := map[string]bool{}
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		body, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(body)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !strings.Contains(fields[0], ":") || !residueIDPattern.MatchString(fields[1]) {
			problems = append(problems, fmt.Sprintf("%s:%d: want \"path:function ID\" with ID R<n> or internal, got %q", residueAllowlist, i+1, line))
			continue
		}
		sites[fields[0]]++
		if fields[1] != "internal" {
			residues[fields[1]+" "+fields[0]] = true
		}
	}
	return sites, residues, problems
}

// diffSiteCounts describes how got differs from want, or returns "".
func diffSiteCounts(want, got map[string]int) string {
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	var b strings.Builder
	for _, k := range sorted {
		w, g := want[k], got[k]
		if g > w {
			fmt.Fprintf(&b, "  + %s (%d unlisted call(s): in the code, not in the list)\n", k, g-w)
		}
		if w > g {
			fmt.Fprintf(&b, "  - %s (%d listed call(s) no longer in the code)\n", k, w-g)
		}
	}
	return b.String()
}
