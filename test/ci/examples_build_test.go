package ci_test

import (
	"go/build"
	"go/build/constraint"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// TestExamples_Compile type-checks every program under examples/ with go vet.
// `go build ./...` and `go test ./...` skip a file marked `//go:build ignore`,
// so without this test a library change can break such an example unseen.
//
// A file marked `//go:build ignore` is a program of its own and is vetted by
// path; every other file is vetted with its directory's package. Each program
// is one subtest. They run one after another: go vet already uses every CPU.
func TestExamples_Compile(t *testing.T) {
	programs := examplePrograms(t)
	if len(programs) == 0 {
		t.Fatal("no example program found under examples/")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go is required to compile the examples: %v", err)
	}
	for _, program := range programs {
		t.Run(program, func(t *testing.T) {
			cmd := exec.Command(goBin, "vet", "./"+program)
			cmd.Dir = repoRoot
			// No cgo, and no network: every module is in the module cache
			// once the packages of this module have been built.
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go vet ./%s: %v\n%s", program, err, out)
			}
		})
	}
}

// examplePrograms walks examples/ and returns what go vet must be given to
// cover every .go file there, as slash-separated paths from the module root.
// A file that neither way covers, such as one with another build tag, fails
// the test: it would otherwise go uncompiled without a word.
func examplePrograms(t *testing.T) []string {
	t.Helper()
	// Select files as the go vet run above does.
	buildCtx := build.Default
	buildCtx.CgoEnabled = false

	var programs []string
	packages := map[string]bool{}
	root := os.DirFS(repoRoot)
	err := fs.WalkDir(root, "examples", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || path.Ext(name) != ".go" {
			return nil
		}
		if buildIgnored(t, root, name) {
			programs = append(programs, name)
			return nil
		}
		dir := path.Dir(name)
		matched, err := buildCtx.MatchFile(filepath.Join(repoRoot, filepath.FromSlash(dir)), path.Base(name))
		if err != nil {
			return err
		}
		if !matched {
			t.Errorf("%s is not compiled: it is neither marked //go:build ignore nor part of its directory's package", name)
			return nil
		}
		if !packages[dir] {
			packages[dir] = true
			programs = append(programs, dir)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk examples: %v", err)
	}
	return programs
}

// buildIgnored reports whether the file's build constraint is exactly
// `//go:build ignore`.
func buildIgnored(t *testing.T, root fs.FS, name string) bool {
	t.Helper()
	source, err := fs.ReadFile(root, name)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	for line := range strings.Lines(string(source)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package ") {
			return false // a constraint is valid only above the package clause
		}
		if !constraint.IsGoBuild(line) {
			continue
		}
		expr, err := constraint.Parse(line)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return expr.String() == "ignore"
	}
	return false
}
