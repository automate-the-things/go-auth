package ci_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// ciTriggers is the part of ci.yml that decides what happens on merge_group.
type ciTriggers struct {
	RunName string `yaml:"run-name"`
	On      struct {
		MergeGroup *struct {
			Types []string `yaml:"types"`
		} `yaml:"merge_group"`
	} `yaml:"on"`
	Concurrency struct {
		Group string `yaml:"group"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		Name  string   `yaml:"name"`
		If    string   `yaml:"if"`
		Needs []string `yaml:"needs"`
		Steps []struct {
			Run string            `yaml:"run"`
			Env map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadCITriggers(t *testing.T) (ciTriggers, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	var wf ciTriggers
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	return wf, string(data)
}

// A merge queue entry waits for CI Gate, so every job has to run on
// merge_group, where github.event.pull_request does not exist.
func TestWorkflow_ReportsOnMergeGroup(t *testing.T) {
	wf, text := loadCITriggers(t)
	if wf.On.MergeGroup == nil || !slices.Equal(wf.On.MergeGroup.Types, []string{"checks_requested"}) {
		t.Fatalf("ci.yml on.merge_group = %+v, want types [checks_requested]", wf.On.MergeGroup)
	}
	// run-name reads it only on pull_request; TestWorkflow_RunNameMatchesPRClosed.
	if strings.Contains(strings.Replace(text, wf.RunName, "", 1), "github.event.pull_request") {
		t.Error("ci.yml reads github.event.pull_request outside run-name; it is empty on merge_group")
	}
	// github.ref is unique to a queue entry; github.workflow alone is not.
	if !strings.Contains(wf.Concurrency.Group, "github.ref }}") {
		t.Errorf("concurrency group %q is not keyed by github.ref: queue entries would cancel each other", wf.Concurrency.Group)
	}
	gate, ok := wf.Jobs["gate"]
	if !ok || gate.Name != "CI Gate" {
		t.Fatalf("ci.yml has no gate job named CI Gate: %+v", gate)
	}
	if gate.If != "always()" {
		t.Errorf("CI Gate if = %q, want always(): a skipped gate would not report", gate.If)
	}
	for name, job := range wf.Jobs {
		if name == "gate" {
			continue
		}
		if job.If != "" {
			t.Errorf("job %s has if=%q; it must run on every event CI Gate reports on", name, job.If)
		}
		if !slices.Contains(gate.Needs, name) {
			t.Errorf("CI Gate does not need job %s", name)
		}
	}
}

// pr-closed.yml cancels a closed pull request's CI runs by the start of their
// title, so ci.yml's run-name has to produce exactly that start.
func TestWorkflow_RunNameMatchesPRClosed(t *testing.T) {
	wf, _ := loadCITriggers(t)
	title := regexp.MustCompile(`^\$\{\{ github\.event_name == 'pull_request' && format\('([^']*)', ` +
		`github\.event\.pull_request\.number, github\.event\.pull_request\.base\.ref, github\.event\.pull_request\.head\.sha\) \|\| `).
		FindStringSubmatch(wf.RunName)
	if title == nil {
		t.Fatalf("ci.yml run-name = %q, want a pull_request title from the PR's number, base and head", wf.RunName)
	}
	got := strings.NewReplacer("{0}", "105", "{1}", "main", "{2}", "abc123").Replace(title[1])

	closed, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "pr-closed.yml"))
	if err != nil {
		t.Fatalf("read pr-closed.yml: %v", err)
	}
	match := regexp.MustCompile(`startswith\("([^"]*)" \+ \(\$pr \| tostring\) \+ "([^"]*)"\)`).FindStringSubmatch(string(closed))
	if match == nil {
		t.Fatal("pr-closed.yml no longer selects CI runs by the start of their title")
	}
	if want := match[1] + "105" + match[2]; !strings.HasPrefix(got, want) {
		t.Errorf("ci.yml titles a pull request run %q; pr-closed.yml looks for %q", got, want)
	}
}

// The gate passes only when every job it needs reports success; a skipped,
// canceled or unreadable result fails it.
func TestWorkflow_GateFailsClosed(t *testing.T) {
	wf, _ := loadCITriggers(t)
	gate := wf.Jobs["gate"]
	if len(gate.Steps) != 1 {
		t.Fatalf("CI Gate has %d steps, want 1", len(gate.Steps))
	}
	check := gate.Steps[0]
	jobOf := map[string]string{} // env name -> job
	ref := regexp.MustCompile(`^\$\{\{ needs\.([a-z]+)\.result \}\}$`)
	for env, expr := range check.Env {
		m := ref.FindStringSubmatch(expr)
		if m == nil {
			t.Fatalf("CI Gate env %s = %q is not a job result", env, expr)
		}
		jobOf[env] = m[1]
	}
	if len(jobOf) != len(gate.Needs) {
		t.Fatalf("CI Gate reads %d results for %d needed jobs", len(jobOf), len(gate.Needs))
	}
	run := func(changed, result string) error {
		cmd := exec.Command("bash", "-e", "-c", check.Run)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		for env := range jobOf {
			value := "success"
			if env == changed {
				value = result
			}
			cmd.Env = append(cmd.Env, env+"="+value)
		}
		return cmd.Run()
	}
	if err := run("", ""); err != nil {
		t.Fatalf("CI Gate fails with every job green: %v", err)
	}
	for env, job := range jobOf {
		if !slices.Contains(gate.Needs, job) {
			t.Errorf("CI Gate reads %s but does not need it", job)
		}
		for _, result := range []string{"failure", "cancelled", "skipped", ""} { //nolint:misspell // cancelled is GitHub's own job result value
			if run(env, result) == nil {
				t.Errorf("CI Gate passes with %s = %q", job, result)
			}
		}
	}
}

// savedGoSettings returns what the developer saved with `go env -w`, without the
// GOFLAGS line.
var savedGoSettings = sync.OnceValues(func() (string, error) {
	out, err := exec.Command("go", "env", "GOENV").Output()
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(string(out))
	if path == "" || path == "off" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var kept strings.Builder
	for line := range strings.Lines(string(data)) {
		if !strings.HasPrefix(line, "GOFLAGS=") {
			kept.WriteString(strings.TrimRight(line, "\r\n") + "\n")
		}
	}
	return kept.String(), nil
})

// goEnvFile writes a settings file for GOENV: the developer's own, with their
// GOFLAGS replaced by goflags, or left out when that is empty.
func goEnvFile(t *testing.T, goflags string) string {
	t.Helper()
	settings, err := savedGoSettings()
	if err != nil {
		t.Fatalf("read the saved go settings: %v", err)
	}
	if goflags != "" {
		settings += "GOFLAGS=" + goflags + "\n"
	}
	path := filepath.Join(t.TempDir(), "goenv")
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// dryRun returns the commands `make -n` prints for args in dir, with no GOFLAGS
// from the environment or from `go env -w`.
func dryRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return dryRunGOFLAGS(t, dir, "", goEnvFile(t, ""), args...)
}

// dryRunGOFLAGS is dryRun with GOFLAGS and go's settings file set by the caller.
func dryRunGOFLAGS(t *testing.T, dir, goflags, goEnv string, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"-n", "--no-print-directory"}, args...)...)
	cmd.Dir = filepath.Join(repoRoot, dir)
	cmd.Env = append(os.Environ(), "MAKEFLAGS=", "GOFLAGS="+goflags, "GO_BUILD_TAGS=", "GOENV="+goEnv)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestGoBuildTags_ReachCommands(t *testing.T) {
	cases := []struct {
		dir, target  string
		unset, extra string
	}{
		{"", "build", "go build ./...", "go build -tags=a,b ./..."},
		{"", "test-race", "go test -race -count=1 ./...", "go test -race -count=1 -tags=a,b ./..."},
		{"", "lint", "go vet github.com/", "go vet -tags=a,b github.com/"},
		{"", "lint", "run --timeout=5m ./...", "run --timeout=5m --build-tags=a,b ./..."},
		{"", "gosec", "-confidence medium  ./...", "-confidence medium -tags=a,b  ./..."},
		{"", "govulncheck", `"$GOVULN" ./...`, `"$GOVULN" -tags=a,b ./...`},
		{"", "otp-integration-test", "-tags=integration ", "-tags=integration,a,b "},
		{"", "yubikey-integration-test", "-tags integration ./...", "-tags integration,a,b ./..."},
		{"pkg/otp", "integration-test", "-tags=integration ", "-tags=integration,a,b "},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s/%s", c.dir, c.target), func(t *testing.T) {
			if out := dryRun(t, c.dir, c.target); !strings.Contains(out, c.unset) || strings.Contains(out, "a,b") {
				t.Errorf("unset: want %q in\n%s", c.unset, out)
			}
			for _, tags := range []string{"a b", "a,b", " a, b "} {
				if out := dryRun(t, c.dir, c.target, "GO_BUILD_TAGS="+tags); !strings.Contains(out, c.extra) {
					t.Errorf("GO_BUILD_TAGS=%q: want %q in\n%s", tags, c.extra, out)
				}
			}
		})
	}
}

// The module Makefiles run go themselves and add the tags to each command, so
// GOFLAGS reaches go untouched, from the environment or the make command line.
func TestGoBuildTags_ReachModuleTests(t *testing.T) {
	fakeGo := filepath.Join(t.TempDir(), "go")
	script := "#!/bin/sh\necho \"GOFLAGS=[$GOFLAGS] $*\"\n"
	if err := os.WriteFile(fakeGo, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, module := range moduleNames(t) {
		for _, onCommandLine := range []bool{false, true} {
			for tags, want := range map[string]string{"": "", "a b": "-tags=a,b "} {
				cmd := exec.Command("make", "-s", "--no-print-directory", module+"-test", "GO="+fakeGo)
				cmd.Dir = repoRoot
				cmd.Env = append(os.Environ(), "MAKEFLAGS=", "GOFLAGS=", "GO_BUILD_TAGS=")
				inputs := []string{"GOFLAGS=-mod=mod", "GO_BUILD_TAGS=" + tags}
				if onCommandLine {
					cmd.Args = append(cmd.Args, inputs...)
				} else {
					cmd.Env = append(cmd.Env, inputs...)
				}
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("make %s-test: %v\n%s", module, err, out)
				}
				got := string(out)
				if !strings.Contains(got, "GOFLAGS=[-mod=mod] test ") || !strings.Contains(got, want+"./...") ||
					(tags == "" && strings.Contains(got, "-tags")) {
					t.Errorf("%s-test, GO_BUILD_TAGS=%q, command line %v: want GOFLAGS=[-mod=mod] and %q in\n%s",
						module, tags, onCommandLine, want+"./...", got)
				}
			}
		}
	}
}

// moduleNames lists every pkg/<module> that has its own Makefile.
func moduleNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, "pkg", "*", "Makefile"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no module Makefiles found: %v", err)
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, filepath.Base(filepath.Dir(f)))
	}
	return names
}

// A command-line GOFLAGS outranks anything the root Makefile exports, so the
// tags have to be on the module's own go command.
func TestGoBuildTags_WithCommandLineGOFLAGS(t *testing.T) {
	for _, module := range moduleNames(t) {
		for goflags, want := range map[string]string{
			"-mod=mod":            "-tags=a,b ./...",
			"-mod=mod -tags=mine": "-tags=mine,a,b ./...", // go would let -tags=a,b replace it
		} {
			out := dryRun(t, "", module+"-test", "GOFLAGS="+goflags, "GO_BUILD_TAGS=a b")
			if !strings.Contains(out, want) {
				t.Errorf("%s-test GOFLAGS=%q: want %q in\n%s", module, goflags, want, out)
			}
		}
	}
}

// go accepts a whole GOFLAGS entry in quotes, with nothing escaped inside it,
// and the last -tags entry wins; the merged tags follow the same rules.
func TestGoBuildTags_WithQuotedGOFLAGS(t *testing.T) {
	cases := []struct{ name, goflags, want string }{
		{"single quotes", `'-tags=base extra' -mod=readonly`, "-tags=base,extra,a,b ./..."},
		{"double quotes", `-mod=readonly "-tags=base extra"`, "-tags=base,extra,a,b ./..."},
		{"two dashes", `'--tags=base extra'`, "-tags=base,extra,a,b ./..."},
		{"quoted then unquoted", `'-tags=base extra' -tags=last`, "-tags=last,a,b ./..."},
		{"unquoted then quoted", `-tags=first "-tags=base extra"`, "-tags=base,extra,a,b ./..."},
		{"quoted entry is not tags", `-tags=mine '-ldflags=-X -tags=no'`, "-tags=mine,a,b ./..."},
		{"other quote inside", `"-ldflags=-X 'm.v=1 2'" '-tags=base extra'`, "-tags=base,extra,a,b ./..."},
		{"no space after a quote", `'-mod=mod'"-tags=base extra"`, "-tags=base,extra,a,b ./..."},
		{"quote inside an entry", `-ldflags=it's '-tags=base extra'`, "-tags=base,extra,a,b ./..."},
		{"shell characters", `'-tags=base;id $(id)'`, "-tags='base;id,$(id),a,b' ./..."},
		{"single quote in a tag", `"-tags=it's;id"`, `-tags='it'\''s;id,a,b' ./...`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			goflags := "GOFLAGS=" + strings.ReplaceAll(c.goflags, "$", "$$") // make expands $
			if out := dryRun(t, "pkg/ldap", "unit", goflags, "GO_BUILD_TAGS=a b"); !strings.Contains(out, "go test "+c.want) {
				t.Errorf("GOFLAGS=%s: want %q in\n%s", c.goflags, c.want, out)
			}
			if out := dryRun(t, "pkg/ldap", "unit", goflags); !strings.Contains(out, "go test ./...") {
				t.Errorf("GOFLAGS=%s without GO_BUILD_TAGS changes the command:\n%s", c.goflags, out)
			}
		})
	}
}

func TestGoBuildTags_UnterminatedQuoteInGOFLAGS(t *testing.T) {
	for _, goflags := range []string{`'-tags=base extra`, `-mod=mod "-tags=base`, `'-tags=base"`} {
		cmd := exec.Command("make", "-n", "unit", "GOFLAGS="+goflags, "GO_BUILD_TAGS=a b")
		cmd.Dir = filepath.Join(repoRoot, "pkg/ldap")
		cmd.Env = append(os.Environ(), "MAKEFLAGS=")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "GOFLAGS has an unterminated") {
			t.Errorf("GOFLAGS=%s: want an unterminated quote error, got %v\n%s", goflags, err, out)
		}
		// Without GO_BUILD_TAGS the file does nothing and go reports it.
		dryRun(t, "pkg/ldap", "unit", "GOFLAGS="+goflags)
	}
}

// Tags saved with `go env -w GOFLAGS=...` are in go's env file, not in make's
// GOFLAGS, and an explicit -tags would replace them just the same. make asks go
// for them only when it needs them: GOFLAGS empty, and GO_BUILD_TAGS set or an
// integration target run.
func TestGoBuildTags_WithPersistedGOFLAGS(t *testing.T) {
	dir := t.TempDir()
	goEnv := goEnvFile(t, "-mod=readonly '-tags=saved more'")
	// The real go answers, so its own reading of the file is under test; the
	// wrapper records each call.
	calls := filepath.Join(dir, "calls")
	goWrapper := filepath.Join(dir, "go")
	script := "#!/bin/sh\necho \"$*\" >> \"$GO_CALLS\"\nexec go \"$@\"\n"
	if err := os.WriteFile(goWrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	const ask = "env GOFLAGS\n"
	cases := []struct {
		name, target string
		env          []string
		want, calls  string
	}{
		{"merged", "unit", []string{"GO_BUILD_TAGS=a b"}, " test -tags=saved,more,a,b ./...", ask},
		{"empty GOFLAGS", "unit", []string{"GO_BUILD_TAGS=a b", "GOFLAGS="}, " test -tags=saved,more,a,b ./...", ask},
		{"docker", "integration-test", []string{"GO_BUILD_TAGS=a b"}, "run --rm -e GO_BUILD_TAGS=saved,more,a,b ", ask},
		{"docker, no GO_BUILD_TAGS", "integration-test", nil, "run --rm -e GO_BUILD_TAGS=saved,more ", ask},
		{"docker, GOFLAGS wins", "integration-test", []string{"GOFLAGS=-tags=mine"}, "run --rm -e GO_BUILD_TAGS=mine ", ""},
		{"GOFLAGS wins", "unit", []string{"GO_BUILD_TAGS=a b", "GOFLAGS=-tags=mine"}, " test -tags=mine,a,b ./...", ""},
		{"GOFLAGS without tags wins", "unit", []string{"GO_BUILD_TAGS=a b", "GOFLAGS=-mod=mod"}, " test -tags=a,b ./...", ""},
		{"no GO_BUILD_TAGS", "unit", nil, " test ./...", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(calls, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			// env -u: a GOFLAGS that is unset, not just empty, unless c.env has one.
			args := []string{"-u", "GOFLAGS", "-u", "GO_BUILD_TAGS", "-u", "MAKEFLAGS", "GOENV=" + goEnv, "GO_CALLS=" + calls}
			args = append(args, c.env...)
			args = append(args, "make", "-n", "--no-print-directory", c.target, "GO="+goWrapper)
			cmd := exec.Command("env", args...)
			cmd.Dir = filepath.Join(repoRoot, "pkg/ldap")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %v\n%s", args, err, out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Errorf("want %q in\n%s", c.want, out)
			}
			got, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.calls {
				t.Errorf("make ran go with %q, want %q", got, c.calls)
			}
		})
	}
}

// The module Makefiles are entry points too: `cd pkg/otp && make unit`.
func TestGoBuildTags_InModuleDirectories(t *testing.T) {
	linted := false
	for _, module := range moduleNames(t) {
		dir := filepath.Join("pkg", module)
		text, err := os.ReadFile(filepath.Join(repoRoot, dir, "Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		wants := map[string]string{
			"unit":     "-tags=a,b ./...",
			"coverage": "-coverprofile=coverage.out -tags=a,b ./...",
		}
		if strings.Contains(string(text), "\nlint:") {
			linted = true
			wants["lint"] = "golangci-lint run --build-tags=a,b ./..."
		}
		for target, want := range wants {
			if out := dryRun(t, dir, target); strings.Contains(out, "tags") {
				t.Errorf("make -C %s %s without GO_BUILD_TAGS passes tags:\n%s", dir, target, out)
			}
			if out := dryRun(t, dir, target, "GO_BUILD_TAGS=a b"); !strings.Contains(out, want) {
				t.Errorf("make -C %s %s: want %q in\n%s", dir, target, want, out)
			}
		}
	}
	if !linted {
		t.Error("no module Makefile has a lint target; pkg/otp had one")
	}
}
