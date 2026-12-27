package ci_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// GO_BUILD_TAGS reaches a docker integration suite in two steps: make hands it
// to `docker run` as an environment variable, and the image's go test command
// adds it to the suite's own tags. Each test below covers one step.

func TestGoBuildTags_ReachIntegrationContainers(t *testing.T) {
	for _, dockerfile := range integrationDockerfiles(t) {
		module := filepath.Base(filepath.Dir(dockerfile))
		t.Run(module, func(t *testing.T) {
			target := module + "-integration-test"
			// DOCKER=docker: the caller may have another value in the environment.
			if out := dryRun(t, "", target, "DOCKER=docker"); !strings.Contains(out, "docker run --rm") || strings.Contains(out, "GO_BUILD_TAGS") {
				t.Errorf("unset: want a docker run without GO_BUILD_TAGS in\n%s", out)
			}
			want := "docker run --rm -e GO_BUILD_TAGS=a,b "
			for _, tags := range []string{"a b", "a,b", " a, b "} {
				if out := dryRun(t, "", target, "DOCKER=docker", "GO_BUILD_TAGS="+tags); !strings.Contains(out, want) {
					t.Errorf("GO_BUILD_TAGS=%q: want %q in\n%s", tags, want, out)
				}
			}
		})
	}
}

// Tags that are only in GOFLAGS, from the environment or saved with `go env -w`,
// reach a suite as well: its explicit -tags would replace them, and an image
// does not see GOFLAGS at all.
func TestGoBuildTags_GOFLAGSTagsReachIntegrationSuites(t *testing.T) {
	const goflags = "-mod=readonly '-tags=base extra'"
	sources := []struct{ name, env, saved string }{
		{"environment", goflags, ""},
		{"saved", "", goflags},
	}
	suites := []struct{ target, want string }{
		{"ldap-integration-test", "docker run --rm -e GO_BUILD_TAGS=base,extra "},
		{"otp-integration-test", "-tags=integration,base,extra "},
		{"yubikey-integration-test", "-tags integration,base,extra ./..."},
	}
	for _, source := range sources {
		for _, suite := range suites {
			t.Run(source.name+"/"+suite.target, func(t *testing.T) {
				out := dryRunGOFLAGS(t, "", source.env, goEnvFile(t, source.saved), suite.target, "DOCKER=docker")
				if !strings.Contains(out, suite.want) {
					t.Errorf("want %q in\n%s", suite.want, out)
				}
			})
		}
	}
}

var (
	execCMD    = regexp.MustCompile(`(?m)^CMD (\[.*\])\s*$`)
	goTestLine = regexp.MustCompile(`go test [^;\n]*`)
)

// containerGoTest returns the one go test command an image runs, as the shell
// in the container reads it: from its CMD, or from a script the file writes.
func containerGoTest(t *testing.T, dockerfile string) string {
	t.Helper()
	data, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\\\n", "")
	cmd := execCMD.FindStringSubmatch(text)
	if cmd == nil {
		t.Fatalf("%s has no exec-form CMD", dockerfile)
	}
	// Docker runs a CMD that is not valid JSON as a shell command instead.
	var args []string
	if err := json.Unmarshal([]byte(cmd[1]), &args); err != nil {
		t.Fatalf("%s: CMD is not a JSON array: %v", dockerfile, err)
	}
	found := goTestLine.FindAllString(strings.Join(args, "\n"), -1)
	if len(found) == 0 {
		found = goTestLine.FindAllString(text, -1)
	}
	if len(found) != 1 {
		t.Fatalf("%s: want one go test command, got %q", dockerfile, found)
	}
	return found[0]
}

func TestGoBuildTags_MergeInsideIntegrationContainers(t *testing.T) {
	for _, dockerfile := range integrationDockerfiles(t) {
		module := filepath.Base(filepath.Dir(dockerfile))
		t.Run(module, func(t *testing.T) {
			command := containerGoTest(t, dockerfile)
			own := "integration"
			if module == "pkcs11" {
				own = "integration,pkcs11"
			}
			for _, c := range []struct{ env, want string }{
				{"", own},
				{"a,b", own + ",a,b"},
				{"a;b $(c)", own + ",a;b $(c)"}, // stays one argument, nothing runs
			} {
				// A shell function stands in for go and prints its arguments.
				sh := exec.Command("sh", "-c", `go() { printf '[%s]' "$@"; }; `+command)
				sh.Env = []string{"PATH=" + os.Getenv("PATH"), "GO_BUILD_TAGS=" + c.env}
				out, err := sh.CombinedOutput()
				if err != nil {
					t.Fatalf("%s: %v\n%s", command, err, out)
				}
				if want := "[-tags][" + c.want + "]"; !strings.Contains(string(out), want) {
					t.Errorf("GO_BUILD_TAGS=%q: want %s in %s", c.env, want, out)
				}
			}
		})
	}
}
