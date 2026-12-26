package ci_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

// gateJobResult is an expression that reads one needed job's result.
var gateJobResult = regexp.MustCompile(`^\$\{\{ needs\.([A-Za-z0-9_-]+)\.result \}\}$`)

// gateJobs returns the job each env variable of the gate reads. It is an error
// unless every needed job is read exactly once and no other job is read.
func gateJobs(env map[string]string, needs []string) (map[string]string, error) {
	jobOf := map[string]string{} // env name -> job
	for name, expr := range env {
		m := gateJobResult.FindStringSubmatch(expr)
		if m == nil {
			return nil, fmt.Errorf("%s = %q is not a job result", name, expr)
		}
		jobOf[name] = m[1]
	}
	var errs []error
	envOf := map[string]string{}
	for _, env := range slices.Sorted(maps.Keys(jobOf)) {
		job := jobOf[env]
		if first, ok := envOf[job]; ok {
			errs = append(errs, fmt.Errorf("%s and %s both read job %s", first, env, job))
			continue
		}
		envOf[job] = env
		if !slices.Contains(needs, job) {
			errs = append(errs, fmt.Errorf("%s reads job %s, which is not needed", env, job))
		}
	}
	for _, job := range needs {
		if _, ok := envOf[job]; !ok {
			errs = append(errs, fmt.Errorf("no env variable reads needed job %s", job))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return jobOf, nil
}

func TestGateJobs(t *testing.T) {
	needs := []string{"build", "security", "trivy"}
	tests := []struct {
		name string
		env  map[string]string
		want []string // parts of the error; none when the mapping is correct
	}{
		{
			name: "every needed job once",
			env: map[string]string{
				"BUILD":    "${{ needs.build.result }}",
				"SECURITY": "${{ needs.security.result }}",
				"TRIVY":    "${{ needs.trivy.result }}",
			},
		},
		{
			name: "one job twice and another missing",
			env: map[string]string{
				"BUILD":    "${{ needs.build.result }}",
				"SECURITY": "${{ needs.security.result }}",
				"TRIVY":    "${{ needs.security.result }}",
			},
			want: []string{"SECURITY and TRIVY both read job security", "no env variable reads needed job trivy"},
		},
		{
			name: "a job that is not needed",
			env: map[string]string{
				"BUILD":    "${{ needs.build.result }}",
				"SECURITY": "${{ needs.security.result }}",
				"TRIVY":    "${{ needs.lint.result }}",
			},
			want: []string{"TRIVY reads job lint, which is not needed", "no env variable reads needed job trivy"},
		},
		{
			name: "a missing job",
			env: map[string]string{
				"BUILD":    "${{ needs.build.result }}",
				"SECURITY": "${{ needs.security.result }}",
			},
			want: []string{"no env variable reads needed job trivy"},
		},
		{
			name: "not a job result",
			env: map[string]string{
				"BUILD":    "${{ needs.build.result }}",
				"SECURITY": "${{ needs.security.result }}",
				"TRIVY":    "success",
			},
			want: []string{`TRIVY = "success" is not a job result`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jobOf, err := gateJobs(tt.env, needs)
			if len(tt.want) == 0 {
				if err != nil {
					t.Fatalf("gateJobs: %v", err)
				}
				if len(jobOf) != len(needs) || jobOf["TRIVY"] != "trivy" {
					t.Errorf("gateJobs = %v, want one variable per needed job", jobOf)
				}
				return
			}
			if err == nil {
				t.Fatalf("gateJobs accepts %v for needs %v", tt.env, needs)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("gateJobs error = %q, want it to contain %q", err, want)
				}
			}
		})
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
	jobOf, err := gateJobs(check.Env, gate.Needs)
	if err != nil {
		t.Fatalf("CI Gate env: %v", err)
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
		for _, result := range []string{"failure", "cancelled", "skipped", ""} { //nolint:misspell // cancelled is GitHub's own job result value
			if run(env, result) == nil {
				t.Errorf("CI Gate passes with %s = %q", job, result)
			}
		}
	}
}

// dryRun returns the commands `make -n` prints for args in dir.
func dryRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"-n", "--no-print-directory"}, args...)...)
	cmd.Dir = filepath.Join(repoRoot, dir)
	cmd.Env = append(os.Environ(), "MAKEFLAGS=", "GOFLAGS=", "GO_BUILD_TAGS=")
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
