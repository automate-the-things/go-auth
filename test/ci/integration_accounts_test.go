package ci_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// accountCommands change local accounts. The integration images create every
// account the suites need, so no test runs one of these.
var accountCommands = []string{
	"useradd", "userdel", "usermod", "adduser", "deluser",
	"chpasswd", "chage", "passwd", "groupadd", "groupdel", "groupmod", "gpasswd",
}

// TestIntegration_ChangesNoAccount fails when a Go file under test/integration
// names an account-management command in a string literal, as exec.Command
// or a shell line would.
func TestIntegration_ChangesNoAccount(t *testing.T) {
	root := filepath.Join(repoRoot, "test", "integration")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		for _, hit := range accountCommandLiterals(t, p) {
			t.Errorf("%s runs %s; create the account in the integration image instead", p, hit)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

// accountCommandLiterals returns every account command that starts a word of a
// string literal in the file, so "useradd" and "sh -c 'chage -d 0 x'" match
// and a comment does not.
func accountCommandLiterals(t *testing.T, file string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	var hits []string
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		for _, word := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == ';' || r == '&' || r == '|' || r == '\'' || r == '"'
		}) {
			for _, cmd := range accountCommands {
				if path.Base(word) == cmd {
					hits = append(hits, cmd)
				}
			}
		}
		return true
	})
	return hits
}
