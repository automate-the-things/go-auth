package ci_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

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

// lineContinuation matches the end of a line that Docker joins to the next: a
// backslash and any blanks after it. Like Docker, it does not look at what
// comes before the backslash, so a line ending in \\ is continued too.
var lineContinuation = regexp.MustCompile(`\\[ \t]*$`)

func parseDockerfile(text string) []dockerInstr {
	var out []dockerInstr
	var cur strings.Builder
	flush := func() {
		line := strings.TrimSpace(cur.String())
		cur.Reset()
		if line == "" {
			return
		}
		// Docker ends the opcode at any whitespace, a tab as well as a space.
		op, args := line, ""
		if i := strings.IndexFunc(line, unicode.IsSpace); i >= 0 {
			op, args = line[:i], line[i:]
		}
		out = append(out, dockerInstr{op: strings.ToUpper(op), args: strings.TrimSpace(args)})
	}
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		// Docker skips comment lines anywhere, and blank lines inside a
		// continued instruction, without ending it.
		if strings.HasPrefix(line, "#") || (line == "" && cur.Len() > 0) {
			continue
		}
		// Docker joins the lines with nothing between them and keeps their own
		// whitespace, so a word can be split across two lines.
		if lineContinuation.MatchString(raw) {
			cur.WriteString(lineContinuation.ReplaceAllString(raw, ""))
			continue
		}
		cur.WriteString(raw)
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
	Secrets map[string]map[string]any `yaml:"secrets"`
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
	// The build context is the checkout: a secret read from a file could be a
	// file inside it, which COPY puts into the image. compose.sh checks the
	// files and hands their content over in these variables.
	for name, env := range map[string]string{"goproxy": "DEVCONTAINER_GOPROXY", "gomodauth": "DEVCONTAINER_GOMODAUTH"} {
		sec, ok := c.Secrets[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("secret %s is not declared", name))
		case sec["file"] != nil:
			problems = append(problems, fmt.Sprintf("secret %s is read from file %v, which may be inside the build context; want environment: %s", name, sec["file"], env))
		case sec["environment"] != env:
			problems = append(problems, fmt.Sprintf("secret %s has environment %v, want %s", name, sec["environment"], env))
		}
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
	// The RUN_SUITE_* overrides exist for the tests below only.
	for _, f := range []string{devcontainerFile, composeFile} {
		if strings.Contains(readText(t, f), "RUN_SUITE_") {
			t.Errorf("%s sets a RUN_SUITE_* override, which only test/ci may set", filepath.Base(f))
		}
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
		{"goproxy from a file", "environment: DEVCONTAINER_GOPROXY\n", "file: ${DEVCONTAINER_GOPROXY_FILE:-/dev/null}\n", "secret goproxy is read from file"},
		{"gomodauth from a file", "environment: DEVCONTAINER_GOMODAUTH\n", "file: ${MODULE_ENV_FILE:-/dev/null}\n", "secret gomodauth is read from file"},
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

// launcherSandbox runs the real run-suite.sh outside the image: RUN_SUITE_SRC
// and RUN_SUITE_TMP point into a temporary directory, and a bin directory
// first in PATH holds a fake go and fake swtpm, socat and tpm2-tools. It needs
// bash, but neither Docker, root nor the network.
type launcherSandbox struct {
	dir, bin, tmp string
}

type launcherResult struct {
	status  int
	out     string
	goArgs  string // "<CGO_ENABLED> <go arguments>", empty when go was not run
	goTPM   string // the TPM2_DEVICE_PATH go was given
	started string // the fake daemons that were started, one per line
}

func newLauncherSandbox(t *testing.T) *launcherSandbox {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("the launcher tests need bash: %v", err)
	}
	// Short, because a unix socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "rs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sb := &launcherSandbox{dir: dir, bin: filepath.Join(dir, "bin"), tmp: filepath.Join(dir, "tmp")}
	for _, d := range []string{sb.bin, filepath.Join(sb.tmp, "go-auth-suite"), filepath.Join(dir, "src")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakes := map[string]string{
		"go":     "#!/bin/sh\nprintf '%s %s\\n' \"$CGO_ENABLED\" \"$*\" >\"$FAKE_GO_ARGS\"\nprintf '%s\\n' \"$TPM2_DEVICE_PATH\" >\"$FAKE_GO_TPM\"\ncat \"$FAKE_GO_OUTPUT\"\nexit \"$FAKE_GO_STATUS\"\n",
		"swtpm":  "#!/bin/sh\necho swtpm >>\"$FAKE_STARTED\"\nexec sleep 60\n",
		"socat":  "#!/bin/sh\necho socat >>\"$FAKE_STARTED\"\nexec sleep 60\n",
		"stdin0": "#!/bin/sh\ncat >/dev/null\n",
	}
	for _, tool := range []string{"tpm2_createprimary", "tpm2_evictcontrol", "tpm2_flushcontext", "tpm2_create", "tpm2_load", "tpm2_pcrread", "tpm2_createpolicy", "tpm2_dictionarylockout", "tpm2_getcap"} {
		fakes[tool] = fakes["stdin0"]
	}
	delete(fakes, "stdin0")
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(sb.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return sb
}

// listenTPM makes the sockets the fake swtpm and socat would make.
func (sb *launcherSandbox) listenTPM(t *testing.T) {
	t.Helper()
	for _, p := range []string{filepath.Join(sb.tmp, "swtpm-sock"), filepath.Join(sb.tmp, "go-auth-suite", "tpm-device.sock")} {
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
}

func (sb *launcherSandbox) run(t *testing.T, goOutput string, goStatus int, env []string, args ...string) launcherResult {
	t.Helper()
	output, goArgs := filepath.Join(sb.dir, "go-output"), filepath.Join(sb.dir, "go-args")
	goTPM := filepath.Join(sb.dir, "go-tpm")
	if err := os.WriteFile(output, []byte(goOutput), 0o644); err != nil {
		t.Fatal(err)
	}
	started := filepath.Join(sb.dir, "started")
	_ = os.Remove(goArgs)
	_ = os.Remove(goTPM)
	_ = os.Remove(started)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{filepath.Join(devcontainerDir, "run-suite.sh")}, args...)...)
	cmd.Env = append(os.Environ(),
		"PATH="+sb.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"RUN_SUITE_SRC="+filepath.Join(sb.dir, "src"),
		"RUN_SUITE_TMP="+sb.tmp,
		"RUN_SUITE_SOFTHSM_MODULE="+filepath.Join(sb.dir, "no-softhsm.so"),
		"TPM2_DEVICE_PATH=", // the launcher must set it, not the caller
		"FAKE_GO_TPM="+goTPM,
		"FAKE_GO_OUTPUT="+output,
		"FAKE_GO_ARGS="+goArgs,
		"FAKE_STARTED="+started,
		fmt.Sprintf("FAKE_GO_STATUS=%d", goStatus),
	)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	res := launcherResult{out: string(out)}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.status = exitErr.ExitCode()
	default:
		t.Fatalf("run-suite.sh: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(goArgs); err == nil {
		res.goArgs = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(goTPM); err == nil {
		res.goTPM = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(started); err == nil {
		res.started = strings.TrimSpace(string(b))
	}
	return res
}

func TestDevcontainer_LauncherVerdicts(t *testing.T) {
	const (
		pass        = "=== RUN   TestA\n--- PASS: TestA (0.00s)\nPASS\nok  \tpkg\t0.01s\n"
		subtestSkip = "=== RUN   TestA\n=== RUN   TestA/b\n--- PASS: TestA (0.00s)\n    --- SKIP: TestA/b (0.00s)\nPASS\nok  \tpkg\t0.01s\n"
	)
	for _, tc := range []struct {
		name     string
		args     []string
		goOutput string
		goStatus int
		env      func(sb *launcherSandbox) []string
		tpm      bool
		status   int
		want     string
		goArgs   string // checked when set; "-" means go must not run
		goTPM    string // checked when set: TPM2_DEVICE_PATH, below the sandbox's tmp
		noDaemon bool   // no fake daemon may have started
	}{
		{name: "failed run", args: []string{"otp"}, goOutput: "=== RUN   TestA\n--- FAIL: TestA (0.00s)\nFAIL\n", goStatus: 1,
			status: 1, want: "run-suite: FAILED otp: go test exited 1"},
		{name: "no test", args: []string{"otp"}, goOutput: "testing: warning: no tests to run\nPASS\nok  \tpkg\t0.01s [no tests to run]\n",
			status: 1, want: "run-suite: FAILED otp: no test ran"},
		{name: "only skipped tests", args: []string{"otp"}, goOutput: "=== RUN   TestA\n--- SKIP: TestA (0.00s)\nPASS\nok  \tpkg\t0.01s\n",
			status: 1, want: "run-suite: FAILED otp: no top-level test ran and passed"},
		{name: "passing run", args: []string{"otp"}, goOutput: pass,
			status: 0, want: "run-suite: PASSED otp", goArgs: "0 test -count=1 -v -tags integration ./test/integration/otp"},
		{name: "a skipped subtest outside auth and tpm2", args: []string{"ldap"}, goOutput: subtestSkip,
			status: 0, want: "run-suite: PASSED ldap"},
		{name: "unknown suite", args: []string{"nosuch"},
			status: 2, want: "usage: run-suite.sh <suite>", goArgs: "-"},
		{name: "auth without the SoftHSM module", args: []string{"auth"}, goOutput: pass,
			status: 1, want: "run-suite: FAILED auth: the SoftHSM module", goArgs: "-"},
		{name: "auth with a skipped subtest", args: []string{"auth"}, goOutput: subtestSkip,
			env:    func(sb *launcherSandbox) []string { return []string{"RUN_SUITE_SOFTHSM_MODULE=" + sb.softhsm(t)} },
			status: 1, want: "run-suite: FAILED auth: a test was skipped"},
		{name: "auth passing", args: []string{"auth"}, goOutput: pass,
			env:    func(sb *launcherSandbox) []string { return []string{"RUN_SUITE_SOFTHSM_MODULE=" + sb.softhsm(t)} },
			status: 0, want: "run-suite: PASSED auth", goArgs: "1 test -count=1 -v -tags integration pkcs11 ./test/integration/auth"},
		{name: "tpm2 passing on the relay socket", args: []string{"tpm2"}, goOutput: pass, tpm: true,
			env:    func(sb *launcherSandbox) []string { return []string{"RUN_SUITE_SOFTHSM_MODULE=" + sb.softhsm(t)} },
			status: 0, want: "run-suite: PASSED tpm2", goArgs: "1 test -count=1 -v -tags integration -timeout 120s ./test/integration/tpm2",
			goTPM: "go-auth-suite/tpm-device.sock"},
		{name: "tpm2 replaces the caller's device path", args: []string{"tpm2"}, goOutput: pass, tpm: true,
			env: func(sb *launcherSandbox) []string {
				return []string{"RUN_SUITE_SOFTHSM_MODULE=" + sb.softhsm(t), "TPM2_DEVICE_PATH=/dev/tpmrm0"}
			},
			status: 0, want: "run-suite: PASSED tpm2", goTPM: "go-auth-suite/tpm-device.sock"},
		{name: "tpm2 with a skipped subtest", args: []string{"tpm2"}, goOutput: subtestSkip, tpm: true,
			env:    func(sb *launcherSandbox) []string { return []string{"RUN_SUITE_SOFTHSM_MODULE=" + sb.softhsm(t)} },
			status: 1, want: "run-suite: FAILED tpm2: a test was skipped"},
		{name: "tpm2 without the SoftHSM module", args: []string{"tpm2"}, goOutput: pass, tpm: true,
			status: 1, want: "run-suite: FAILED tpm2: the SoftHSM module", goArgs: "-", noDaemon: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := newLauncherSandbox(t)
			if tc.tpm {
				sb.listenTPM(t)
			}
			var env []string
			if tc.env != nil {
				env = tc.env(sb)
			}
			res := sb.run(t, tc.goOutput, tc.goStatus, env, tc.args...)
			if res.status != tc.status {
				t.Errorf("exit status %d, want %d", res.status, tc.status)
			}
			if !strings.Contains(res.out, tc.want) {
				t.Errorf("output lacks %q", tc.want)
			}
			if tc.noDaemon && res.started != "" {
				t.Errorf("daemons started before the failure: %q", res.started)
			}
			if want := filepath.Join(sb.tmp, tc.goTPM); tc.goTPM != "" && res.goTPM != want {
				t.Errorf("go got TPM2_DEVICE_PATH=%q, want %q", res.goTPM, want)
			}
			switch tc.goArgs {
			case "":
			case "-":
				if res.goArgs != "" {
					t.Errorf("go was run (%s), want no run", res.goArgs)
				}
			default:
				if res.goArgs != tc.goArgs {
					t.Errorf("go ran as %q, want %q", res.goArgs, tc.goArgs)
				}
			}
			if t.Failed() {
				t.Logf("output:\n%s", res.out)
			}
		})
	}
}

func (sb *launcherSandbox) softhsm(t *testing.T) string {
	t.Helper()
	p := filepath.Join(sb.dir, "libsofthsm2.so")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDevcontainer_ComposeWrapperRefusesSecretsInTheCheckout runs the real
// compose.sh, copied into a fake checkout, with a fake docker: a secret file
// inside the checkout is refused for both variables, also when a symlink
// hides it, and a file outside reaches compose as the variable's content.
func TestDevcontainer_ComposeWrapperRefusesSecretsInTheCheckout(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("the wrapper tests need bash: %v", err)
	}
	dir := t.TempDir()
	co := filepath.Join(dir, "checkout")
	devDir := filepath.Join(co, "build", "docker", "devcontainer")
	outside := filepath.Join(dir, "outside")
	for _, d := range []string{devDir, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"compose.sh", "compose.yaml"} {
		data := readText(t, filepath.Join(devcontainerDir, name))
		if err := os.WriteFile(filepath.Join(devDir, name), []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	inside := filepath.Join(co, "secret")
	write(inside, "inside-content")
	safe := filepath.Join(outside, "secret")
	write(safe, "outside-content")
	link(inside, filepath.Join(outside, "link-to-inside"))
	link(co, filepath.Join(outside, "checkout-link"))
	link("../checkout/secret", filepath.Join(outside, "relative-link"))
	hardLinked := filepath.Join(outside, "hard-linked")
	write(hardLinked, "hard-linked-content")
	if err := os.Link(hardLinked, filepath.Join(co, "second-name")); err != nil {
		t.Fatal(err)
	}
	dockerLog := filepath.Join(dir, "docker.log")
	fakeDocker := filepath.Join(dir, "docker")
	write(fakeDocker, "#!/bin/sh\nprintf 'args=%s\\ngoproxy=%s\\ngomodauth=%s\\n' \"$*\" \"$DEVCONTAINER_GOPROXY\" \"$DEVCONTAINER_GOMODAUTH\" >\"$FAKE_DOCKER_LOG\"\n")
	if err := os.Chmod(fakeDocker, 0o755); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(devDir, "compose.sh")
	viaLink := filepath.Join(outside, "checkout-link", "build", "docker", "devcontainer", "compose.sh")

	for _, v := range []struct{ name, secret string }{
		{"DEVCONTAINER_GOPROXY_FILE", "goproxy"},
		{"MODULE_ENV_FILE", "gomodauth"},
	} {
		const nested, hard = "is inside the build context", "hard links; another name for it may be inside the build context"
		for _, tc := range []struct {
			name, wrapper, file string
			refusal             string // empty: the file must reach compose
		}{
			{"file inside the checkout", wrapper, inside, nested},
			{"symlink to a file inside", wrapper, filepath.Join(outside, "link-to-inside"), nested},
			{"relative symlink to a file inside", wrapper, filepath.Join(outside, "relative-link"), nested},
			{"path through a symlinked directory", wrapper, filepath.Join(outside, "checkout-link", "secret"), nested},
			{"wrapper reached through a symlinked checkout", viaLink, inside, nested},
			{"file outside with a hard link inside the checkout", wrapper, hardLinked, hard},
			{"file outside the checkout", wrapper, safe, ""},
		} {
			t.Run(v.name+" "+tc.name, func(t *testing.T) {
				_ = os.Remove(dockerLog)
				cmd := exec.Command("bash", tc.wrapper, "build", "integration")
				cmd.Env = append(os.Environ(), "DOCKER="+fakeDocker, "FAKE_DOCKER_LOG="+dockerLog,
					"DEVCONTAINER_GOPROXY_FILE=", "MODULE_ENV_FILE=", v.name+"="+tc.file)
				out, err := cmd.CombinedOutput()
				logged, logErr := os.ReadFile(dockerLog)
				if tc.refusal != "" {
					var exitErr *exec.ExitError
					if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
						t.Errorf("want exit status 1, got %v", err)
					}
					if !strings.Contains(string(out), v.name) || !strings.Contains(string(out), tc.refusal) {
						t.Errorf("want a refusal naming %s with %q, got %q", v.name, tc.refusal, out)
					}
					if logErr == nil {
						t.Errorf("docker was called: %s", logged)
					}
					return
				}
				if err != nil {
					t.Fatalf("compose.sh: %v\n%s", err, out)
				}
				if logErr != nil {
					t.Fatalf("docker was not called: %v", logErr)
				}
				for _, want := range []string{"compose.yaml build integration", v.secret + "=outside-content\n"} {
					if !strings.Contains(string(logged), want) {
						t.Errorf("docker log lacks %q:\n%s", want, logged)
					}
				}
			})
		}
	}
}

// hydraPinProblems: the OAuth suite runs hydra with DSN=memory, which only
// the sqlite builds of hydra support, so both pinned hydra archives must be
// a linux_sqlite build.
func hydraPinProblems(pins string) []string {
	vals := map[string]string{}
	for _, m := range pinAssign.FindAllStringSubmatch(pins, -1) {
		vals[m[1]] = m[3]
	}
	var problems []string
	for _, arch := range []string{"AMD64", "ARM64"} {
		key := "HYDRA_URL_" + arch
		u, ok := vals[key]
		switch {
		case !ok:
			problems = append(problems, key+" is not pinned")
		case !strings.Contains(path.Base(u), "-linux_sqlite_"):
			problems = append(problems, fmt.Sprintf("%s names %s, a build without SQLite: DSN=memory needs a linux_sqlite build", key, path.Base(u)))
		}
	}
	return problems
}

func TestDevcontainer_HydraPinIsTheSQLiteBuild(t *testing.T) {
	pins := readText(t, toolPinsFile)
	for _, p := range hydraPinProblems(pins) {
		t.Error(p)
	}
	for _, arch := range []string{"64bit", "arm64"} {
		t.Run("mutation "+arch, func(t *testing.T) {
			mutated := strings.Replace(pins, "-linux_sqlite_"+arch+".tar.gz", "-linux_"+arch+".tar.gz", 1)
			if mutated == pins {
				t.Fatalf("no linux_sqlite_%s hydra URL in the pin file", arch)
			}
			if len(hydraPinProblems(mutated)) == 0 {
				t.Errorf("the build without SQLite for %s was not caught", arch)
			}
		})
	}
}

// TestDevcontainer_PAMAccounts: the image makes every account the pam suite
// logs in with, in the state the tests expect, and suite_pam checks for each.
func TestDevcontainer_PAMAccounts(t *testing.T) {
	dockerfile := readText(t, devcontainerFile)
	launcher := readText(t, filepath.Join(devcontainerDir, "run-suite.sh"))
	getent := regexp.MustCompile(`(?m)^\s*getent passwd ([a-z ]+) >/dev/null \|\|$`).FindStringSubmatch(launcher)
	if getent == nil {
		t.Fatal("suite_pam has no getent passwd check")
	}
	checked := map[string]bool{}
	for _, a := range strings.Fields(getent[1]) {
		checked[a] = true
	}
	for _, a := range []struct{ name, password, state string }{
		{"pamuser", "secretpw", ""},
		{"expireduser", "secretpw", "chage -E 0 expireduser"},
		{"otheruser", "otherpw", ""},
		{"lockeduser", "secretpw", "usermod -L lockeduser"},
		{"changeuser", "secretpw", "chage -d 0 changeuser"},
	} {
		for _, want := range []string{"useradd -M -s /usr/sbin/nologin " + a.name + ";", "echo '" + a.name + ":" + a.password + "' | chpasswd;", a.state} {
			if want != "" && !strings.Contains(dockerfile, want) {
				t.Errorf("the Dockerfile lacks %q", want)
			}
		}
		if !checked[a.name] {
			t.Errorf("suite_pam does not check for the account %s", a.name)
		}
	}
}
