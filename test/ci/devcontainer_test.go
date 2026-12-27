package ci_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The devcontainer (handbook devcontainer.md §1 to §4, go-auth#91): one
// Dockerfile whose shipped stages toolchain and integration are built FROM
// base, base on the Go image pinned by digest at go.mod's version, no ARG or
// ENV carrying a proxy, and every download checked against a SHA-256 from
// the one pin file.

var (
	devcontainerDir  = filepath.Join(repoRoot, "build", "docker", "devcontainer")
	devcontainerFile = filepath.Join(devcontainerDir, "Dockerfile")
	composeFile      = filepath.Join(devcontainerDir, "compose.yaml")
	toolPinsFile     = filepath.Join(repoRoot, "scripts", "tool-pins.sh")
)

// dockerInstr is one Dockerfile instruction with its continuation lines
// joined and comment lines dropped.
type dockerInstr struct {
	op, args string
}

func parseDockerfile(text string) []dockerInstr {
	var out []dockerInstr
	var cur strings.Builder
	flush := func() {
		line := strings.TrimSpace(cur.String())
		cur.Reset()
		if line == "" {
			return
		}
		op, args, _ := strings.Cut(line, " ")
		out = append(out, dockerInstr{op: strings.ToUpper(op), args: strings.TrimSpace(args)})
	}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if cont, ok := strings.CutSuffix(line, "\\"); ok {
			cur.WriteString(cont + " ")
			continue
		}
		cur.WriteString(line)
		flush()
	}
	flush()
	return out
}

type dockerStage struct {
	name, parent string
	instrs       []dockerInstr
}

var fromArgs = regexp.MustCompile(`(?i)^(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?$`)

func dockerStages(instrs []dockerInstr) ([]*dockerStage, []string) {
	var stages []*dockerStage
	var problems []string
	for _, in := range instrs {
		if in.op == "FROM" {
			m := fromArgs.FindStringSubmatch(in.args)
			if m == nil {
				problems = append(problems, "unparsable FROM "+in.args)
				continue
			}
			stages = append(stages, &dockerStage{name: strings.ToLower(m[2]), parent: m[1]})
			continue
		}
		if len(stages) == 0 {
			if in.op != "ARG" {
				problems = append(problems, in.op+" before the first FROM")
			}
			continue
		}
		stages[len(stages)-1].instrs = append(stages[len(stages)-1].instrs, in)
	}
	return stages, problems
}

// envPairs returns the KEY=value pairs of an ENV or ARG instruction (an ARG
// without a default has an empty value), and the legacy `ENV KEY value` form.
func envPairs(in dockerInstr) [][2]string {
	fields := strings.Fields(in.args)
	if len(fields) == 0 {
		return nil
	}
	if in.op == "ENV" && !strings.Contains(fields[0], "=") {
		return [][2]string{{fields[0], strings.Join(fields[1:], " ")}}
	}
	var out [][2]string
	for _, f := range fields {
		k, v, _ := strings.Cut(f, "=")
		out = append(out, [2]string{k, strings.Trim(v, `"'`)})
	}
	return out
}

var (
	goImageRef  = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?golang:(\d+\.\d+\.\d+)[^@\s]*@sha256:[0-9a-f]{64}$`)
	digestRef   = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	goFetch     = regexp.MustCompile(`\bgo mod download\b|\bgo get\b|\bgo install\b`)
	netDownload = regexp.MustCompile(`\b(?:curl|wget)\s+-`) // an invocation, not the apt package
)

// devcontainerProblems checks the Dockerfile text against the pin file text
// and go.mod's go directive.
func devcontainerProblems(dockerfile, pins, goVersion string) []string {
	instrs := parseDockerfile(dockerfile)
	stages, problems := dockerStages(instrs)
	byName := map[string]*dockerStage{}
	for _, s := range stages {
		if s.name != "" {
			byName[s.name] = s
		}
	}

	for name, parent := range map[string]string{"toolchain": "base", "integration": "base"} {
		s := byName[name]
		switch {
		case s == nil:
			problems = append(problems, fmt.Sprintf("no %q stage", name))
		case strings.ToLower(s.parent) != parent:
			problems = append(problems, fmt.Sprintf("stage %s is FROM %s, want FROM %s", name, s.parent, parent))
		}
	}
	if base := byName["base"]; base == nil {
		problems = append(problems, `no "base" stage`)
	} else if m := goImageRef.FindStringSubmatch(base.parent); m == nil {
		problems = append(problems, fmt.Sprintf("stage base is FROM %s, want the golang image at an X.Y.Z tag pinned by @sha256 digest", base.parent))
	} else if m[1] != goVersion {
		problems = append(problems, fmt.Sprintf("stage base uses Go %s, go.mod says %s", m[1], goVersion))
	}

	// Every image that is not an earlier stage is pinned by digest, and a
	// golang one at go.mod's version.
	for _, s := range stages {
		if byName[strings.ToLower(s.parent)] != nil {
			continue
		}
		if !digestRef.MatchString(s.parent) {
			problems = append(problems, fmt.Sprintf("FROM %s is not pinned by @sha256 digest", s.parent))
		}
		if m := goImageRef.FindStringSubmatch(s.parent); m != nil && m[1] != goVersion {
			problems = append(problems, fmt.Sprintf("FROM %s: Go %s, go.mod says %s", s.parent, m[1], goVersion))
		}
	}

	goproxyOff, toolchainLocal := false, false
	for _, s := range stages {
		for _, in := range s.instrs {
			switch in.op {
			case "ARG", "ENV":
				for _, kv := range envPairs(in) {
					key, val := strings.ToUpper(kv[0]), kv[1]
					if strings.Contains(val, "://") {
						problems = append(problems, fmt.Sprintf("%s %s carries an address", in.op, kv[0]))
					}
					if strings.Contains(key, "PROXY") || strings.Contains(key, "MIRROR") || strings.Contains(key, "REGISTRY") {
						if in.op == "ENV" && key == "GOPROXY" && val == "off" {
							if s.name == "base" {
								goproxyOff = true
							}
							continue
						}
						problems = append(problems, fmt.Sprintf("%s %s carries a proxy: it reaches the build only as a BuildKit secret", in.op, kv[0]))
					}
					if in.op == "ENV" && key == "GOTOOLCHAIN" && val == "local" && s.name == "base" {
						toolchainLocal = true
					}
				}
			case "RUN":
				if netDownload.MatchString(in.args) {
					if !strings.Contains(in.args, "sha256sum -c") {
						problems = append(problems, "a RUN downloads without checking a SHA-256: "+abbrev(in.args))
					}
					if strings.Contains(in.args, "://") {
						problems = append(problems, "a RUN downloads from a literal URL; its URL and SHA-256 belong in scripts/tool-pins.sh: "+abbrev(in.args))
					}
				}
				if goFetch.MatchString(in.args) && !strings.Contains(in.args, "id=goproxy") {
					problems = append(problems, "a RUN fetches modules without the goproxy secret: "+abbrev(in.args))
				}
			}
		}
	}
	if !goproxyOff {
		problems = append(problems, "stage base does not set ENV GOPROXY=off")
	}
	if !toolchainLocal {
		problems = append(problems, "stage base does not set ENV GOTOOLCHAIN=local")
	}
	problems = append(problems, fetchAfterOffProblems(byName)...)
	return append(problems, pinProblems(pins, goVersion)...)
}

// fetchAfterOffProblems reports a module fetch after base sets GOPROXY=off,
// in base or in a stage built FROM it.
func fetchAfterOffProblems(byName map[string]*dockerStage) []string {
	var problems []string
	for _, name := range []string{"base", "toolchain", "integration"} {
		s := byName[name]
		if s == nil {
			continue
		}
		off := name != "base"
		for _, in := range s.instrs {
			if in.op == "ENV" && strings.Contains(in.args, "GOPROXY=off") {
				off = true
			}
			if off && in.op == "RUN" && goFetch.MatchString(in.args) {
				problems = append(problems, fmt.Sprintf("stage %s fetches modules after GOPROXY=off: %s", name, abbrev(in.args)))
			}
		}
	}
	return problems
}

var (
	pinAssign = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=("?)([^"\n]*)("?)\s*$`)
	pinURL    = regexp.MustCompile(`^([A-Z0-9_]+)_URL_([A-Z0-9]+)$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// pinProblems checks the pin file: every download URL has a SHA-256 for the
// same tool and architecture, every URL is https, and GO_VERSION equals
// go.mod's.
func pinProblems(pins, goVersion string) []string {
	var problems []string
	vals := map[string]string{}
	for _, m := range pinAssign.FindAllStringSubmatch(pins, -1) {
		vals[m[1]] = m[3]
	}
	if vals["GO_VERSION"] != goVersion {
		problems = append(problems, fmt.Sprintf("scripts/tool-pins.sh GO_VERSION %q, go.mod says %s", vals["GO_VERSION"], goVersion))
	}
	urls := 0
	for k, v := range vals {
		m := pinURL.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		urls++
		if !strings.HasPrefix(v, "https://") {
			problems = append(problems, fmt.Sprintf("%s is not an https URL", k))
		}
		sum := m[1] + "_SHA256_" + m[2]
		if !sha256Hex.MatchString(vals[sum]) {
			problems = append(problems, fmt.Sprintf("%s has no SHA-256: %s must be 64 lowercase hex digits", k, sum))
		}
	}
	if urls == 0 {
		problems = append(problems, "scripts/tool-pins.sh pins no download")
	}
	return problems
}

func abbrev(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

type composeFileT struct {
	Services map[string]struct {
		ReadOnly    bool           `yaml:"read_only"`
		NetworkMode string         `yaml:"network_mode"`
		CapDrop     []string       `yaml:"cap_drop"`
		SecurityOpt []string       `yaml:"security_opt"`
		Ulimits     map[string]any `yaml:"ulimits"`
		Build       map[string]any `yaml:"build"`
	} `yaml:"services"`
}

// composeProblems checks the integration service's hardening (§3).
func composeProblems(data []byte) []string {
	var c composeFileT
	if err := yaml.Unmarshal(data, &c); err != nil {
		return []string{"parse compose.yaml: " + err.Error()}
	}
	svc, ok := c.Services["integration"]
	if !ok {
		return []string{`compose.yaml has no "integration" service`}
	}
	var problems []string
	if !svc.ReadOnly {
		problems = append(problems, "integration: read_only is not true")
	}
	if svc.NetworkMode != "none" {
		problems = append(problems, fmt.Sprintf("integration: network_mode %q, want none", svc.NetworkMode))
	}
	if len(svc.CapDrop) != 1 || svc.CapDrop[0] != "ALL" {
		problems = append(problems, fmt.Sprintf("integration: cap_drop %v, want [ALL]", svc.CapDrop))
	}
	nnp := false
	for _, o := range svc.SecurityOpt {
		switch strings.ReplaceAll(o, "=", ":") {
		case "no-new-privileges", "no-new-privileges:true":
			nnp = true
		}
	}
	if !nnp {
		problems = append(problems, fmt.Sprintf("integration: security_opt %v lacks no-new-privileges:true", svc.SecurityOpt))
	}
	// memlock must be raised (go-enclave mlocks every credential page; -1 is
	// unlimited) and core must be 0, in the soft and the hard limit alike.
	for _, l := range []struct {
		name string
		ok   func(int) bool
		want string
	}{
		{"memlock", func(v int) bool { return v > 0 || v == -1 }, "above 0"},
		{"core", func(v int) bool { return v == 0 }, "0"},
	} {
		limits, err := ulimitValues(svc.Ulimits[l.name])
		if err != nil {
			problems = append(problems, fmt.Sprintf("integration: %s ulimit: %v", l.name, err))
			continue
		}
		for _, kind := range []string{"soft", "hard"} {
			if v := limits[kind]; !l.ok(v) {
				problems = append(problems, fmt.Sprintf("integration: %s ulimit %s is %d, want %s", l.name, kind, v, l.want))
			}
		}
	}
	if svc.Build["target"] != "integration" {
		problems = append(problems, fmt.Sprintf("integration: build target %v, want integration", svc.Build["target"]))
	}
	return problems
}

// ulimitValues reads a compose ulimit, either one number for both limits or a
// map with soft and hard.
func ulimitValues(v any) (map[string]int, error) {
	switch u := v.(type) {
	case nil:
		return nil, fmt.Errorf("not set")
	case int:
		return map[string]int{"soft": u, "hard": u}, nil
	case map[string]any:
		out := map[string]int{}
		for _, kind := range []string{"soft", "hard"} {
			n, ok := u[kind].(int)
			if !ok {
				return nil, fmt.Errorf("%s is %v, want a number", kind, u[kind])
			}
			out[kind] = n
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%v is neither a number nor soft/hard", v)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestDevcontainer_DockerfileAndPins(t *testing.T) {
	for _, p := range devcontainerProblems(readText(t, devcontainerFile), readText(t, toolPinsFile), goModVersion(t)) {
		t.Error(p)
	}
}

func TestDevcontainer_ComposeIsHardened(t *testing.T) {
	for _, p := range composeProblems([]byte(readText(t, composeFile))) {
		t.Error(p)
	}
}

// TestDevcontainer_LauncherRunsEverySuite: `compose run integration <suite>`
// goes through run-suite.sh, which must know every suite under
// test/integration, each with its own set-up function.
func TestDevcontainer_LauncherRunsEverySuite(t *testing.T) {
	launcher := readText(t, filepath.Join(devcontainerDir, "run-suite.sh"))
	m := regexp.MustCompile(`(?m)^SUITES="([^"]*)"$`).FindStringSubmatch(launcher)
	if m == nil {
		t.Fatal(`run-suite.sh has no SUITES="..." line`)
	}
	listed := map[string]bool{}
	for _, s := range strings.Fields(m[1]) {
		listed[s] = true
		if !strings.Contains(launcher, "\nsuite_"+s+"() {") {
			t.Errorf("run-suite.sh lists %s but has no suite_%s function", s, s)
		}
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot, "test", "integration"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && !listed[e.Name()] {
			t.Errorf("run-suite.sh does not list the suite test/integration/%s", e.Name())
		}
	}
	entry := `ENTRYPOINT ["/src/build/docker/devcontainer/run-suite.sh"]`
	stages, _ := dockerStages(parseDockerfile(readText(t, devcontainerFile)))
	found := false
	for _, st := range stages {
		if st.name != "integration" {
			continue
		}
		for _, in := range st.instrs {
			if in.op+" "+in.args == entry {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("stage integration lacks %s", entry)
	}
}

// Each mutation of the real files must be caught, so the checks above cannot
// pass vacuously.
func TestDevcontainerProblems_CatchMutations(t *testing.T) {
	dockerfile := readText(t, devcontainerFile)
	pins := readText(t, toolPinsFile)
	goVersion := goModVersion(t)
	digest := regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
	firstSum := regexp.MustCompile(`(?m)^[A-Z0-9_]+_SHA256_[A-Z0-9]+=.*\n`)

	for _, tc := range []struct {
		name, dockerfile, pins, goVersion, want string
	}{
		{"toolchain parent", strings.Replace(dockerfile, "FROM base AS toolchain", "FROM tools AS toolchain", 1), pins, goVersion, "stage toolchain is FROM tools"},
		{"integration parent", strings.Replace(dockerfile, "FROM base AS integration", "FROM toolchain AS integration", 1), pins, goVersion, "stage integration is FROM toolchain"},
		{"no integration stage", strings.Replace(dockerfile, "AS integration", "AS it", 1), pins, goVersion, `no "integration" stage`},
		{"digest removed", digest.ReplaceAllString(dockerfile, ""), pins, goVersion, "pinned by @sha256 digest"},
		{"go.mod moved", dockerfile, pins, "1.27.6", "go.mod says 1.27.6"},
		{"SHA-256 removed from the pins", dockerfile, firstSum.ReplaceAllString(pins, ""), goVersion, "has no SHA-256"},
		{"SHA-256 check removed", strings.ReplaceAll(dockerfile, "sha256sum -c", "true"), pins, goVersion, "without checking a SHA-256"},
		{"literal URL", strings.Replace(dockerfile, `"$url"; \`, `"https://example.invalid/x"; \`, 1), pins, goVersion, "literal URL"},
		{"proxy ARG", strings.Replace(dockerfile, "FROM base AS toolchain\n", "FROM base AS toolchain\nARG GO_BUILD_PROXY\n", 1), pins, goVersion, "ARG GO_BUILD_PROXY carries a proxy"},
		{"proxy ENV", strings.Replace(dockerfile, "ENV GOPROXY=off", "ENV GOPROXY=https://proxy.golang.org", 1), pins, goVersion, "carries"},
		{"GOPROXY=off removed", strings.Replace(dockerfile, "ENV GOPROXY=off", "", 1), pins, goVersion, "GOPROXY=off"},
		{"fetch after off", strings.Replace(dockerfile, "COPY --from=tools /out/ci-runner-tools.txt", "RUN --mount=type=secret,id=goproxy go mod download\nCOPY --from=tools /out/ci-runner-tools.txt", 1), pins, goVersion, "after GOPROXY=off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.dockerfile == dockerfile && tc.pins == pins && tc.goVersion == goVersion {
				t.Fatal("the mutation changed nothing: the fixture no longer matches the files")
			}
			got := devcontainerProblems(tc.dockerfile, tc.pins, tc.goVersion)
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Errorf("want a problem containing %q, got %q", tc.want, got)
			}
		})
	}

	compose := readText(t, composeFile)
	for _, tc := range []struct{ name, from, to, want string }{
		{"writable", "read_only: true", "read_only: false", "read_only"},
		{"network", "network_mode: none", "network_mode: bridge", "network_mode"},
		{"capabilities", "- ALL", "- NET_ADMIN", "cap_drop"},
		{"memlock", "memlock:", "nofile:", "memlock"},
		{"core", "core:", "nproc:", "core"},
		{"no-new-privileges false", "no-new-privileges:true", "no-new-privileges:false", "no-new-privileges"},
		{"no-new-privileges removed", "      - no-new-privileges:true\n", "", "no-new-privileges"},
		{"memlock soft zero", "memlock:\n        soft: 67108864", "memlock:\n        soft: 0", "memlock ulimit soft is 0"},
		{"memlock hard zero", "soft: 67108864\n        hard: 67108864", "soft: 67108864\n        hard: 0", "memlock ulimit hard is 0"},
		{"core soft above zero", "core:\n        soft: 0", "core:\n        soft: 1", "core ulimit soft is 1"},
		{"core hard above zero", "core:\n        soft: 0\n        hard: 0", "core:\n        soft: 0\n        hard: -1", "core ulimit hard is -1"},
	} {
		t.Run("compose "+tc.name, func(t *testing.T) {
			mutated := strings.Replace(compose, tc.from, tc.to, 1)
			if mutated == compose {
				t.Fatalf("%q is not in compose.yaml", tc.from)
			}
			got := composeProblems([]byte(mutated))
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Errorf("want a problem containing %q, got %q", tc.want, got)
			}
		})
	}
}
