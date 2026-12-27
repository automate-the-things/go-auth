package ci_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	oauthDockerfile = filepath.Join(repoRoot, "pkg", "oauth", "Dockerfile")

	// downloadToShell matches a download whose output a shell runs: piped into
	// one, or read through a process or command substitution.
	downloadToShell = regexp.MustCompile(`\b(?:curl|wget)\b[^;&]*\|\s*(?:\S*/)?(?:ba|da)?sh\b|(?:<|\$)\(\s*(?:curl|wget)\b`)
	// literalPin matches what only scripts/tool-pins.sh may state: a URL, a
	// release version or a SHA-256.
	literalPin = regexp.MustCompile(`https?://|\bv?\d+\.\d+\.\d+\b|\b[0-9a-f]{64}\b`)
)

// hydraInstallSteps returns the RUN steps of a Dockerfile that name hydra.
func hydraInstallSteps(dockerfile string) []string {
	var steps []string
	for _, in := range parseDockerfile(dockerfile) {
		if in.op == "RUN" && strings.Contains(strings.ToLower(in.args), "hydra") &&
			!strings.Contains(in.args, "/setup-hydra.sh") {
			steps = append(steps, in.args)
		}
	}
	return steps
}

// hydraInstallProblems checks that the OAuth image runs no downloaded script
// and takes the Hydra release from scripts/tool-pins.sh alone.
func hydraInstallProblems(dockerfile string) []string {
	var problems []string
	if strings.Contains(dockerfile, "install.sh") {
		problems = append(problems, "names an install.sh")
	}
	for _, in := range parseDockerfile(dockerfile) {
		if in.op == "RUN" && downloadToShell.MatchString(in.args) {
			problems = append(problems, "runs a download in a shell: "+in.args)
		}
	}
	steps := hydraInstallSteps(dockerfile)
	if len(steps) != 1 {
		return append(problems, fmt.Sprintf("%d RUN steps install hydra, want 1", len(steps)))
	}
	if !strings.Contains(steps[0], "scripts/tool-pins.sh") {
		problems = append(problems, "the hydra step does not read scripts/tool-pins.sh")
	}
	if lit := literalPin.FindString(steps[0]); lit != "" {
		problems = append(problems, fmt.Sprintf("the hydra step states %q; it belongs in scripts/tool-pins.sh", lit))
	}
	return problems
}

func TestOAuthImage_HydraIsPinned(t *testing.T) {
	for _, p := range hydraInstallProblems(readText(t, oauthDockerfile)) {
		t.Errorf("%s: %s", oauthDockerfile, p)
	}
}

func TestHydraInstallProblems_CatchUnpinnedInstalls(t *testing.T) {
	for name, step := range map[string]string{
		"process substitution": `bash -c "bash <(curl https://example.test/get) hydra"`,
		"pipe into sh":         `. scripts/tool-pins.sh; curl -sSf "$HYDRA_URL_AMD64" | sh -s`,
		"command substitution": `. scripts/tool-pins.sh; sh -c "$(curl -sSf "$HYDRA_URL_AMD64")"`,
		"literal version":      `. scripts/tool-pins.sh; curl -o hydra.tgz "$BASE/v2.2.0"`,
		"no pin file":          `curl -o hydra.tgz "$HYDRA_URL_AMD64"`,
	} {
		t.Run(name, func(t *testing.T) {
			if len(hydraInstallProblems("FROM scratch\nRUN "+step+"\n")) == 0 {
				t.Errorf("not caught: %s", step)
			}
		})
	}
}

// TestOAuthImage_HydraInstallStep runs the image's own install step with stub
// dpkg and curl commands and a pin file for a local archive.
func TestOAuthImage_HydraInstallStep(t *testing.T) {
	steps := hydraInstallSteps(readText(t, oauthDockerfile))
	if len(steps) != 1 || !strings.Contains(steps[0], "scripts/tool-pins.sh") {
		t.Fatalf("no single hydra install step that reads scripts/tool-pins.sh: %q", steps)
	}
	const binary = "#!/bin/sh\necho hydra\n"
	archive := hydraArchive(t, binary)
	good := fmt.Sprintf("%x", sha256.Sum256(archive))
	bad := strings.Repeat("0", 64)
	// The real tar, found before PATH puts the stubs first: the tar stub
	// records each call and then runs it.
	realTar, err := exec.LookPath("tar")
	if err != nil {
		t.Skipf("no tar: %v", err)
	}

	for _, tc := range []struct {
		name, arch, amd64Sum, arm64Sum string
		// wantURL is empty when nothing may be downloaded.
		wantURL string
		wantOK  bool
	}{
		{"amd64", "amd64", good, bad, "https://pins.test/amd64.tgz", true},
		{"arm64", "arm64", bad, good, "https://pins.test/arm64.tgz", true},
		{"wrong checksum", "amd64", bad, good, "https://pins.test/amd64.tgz", false},
		{"unsupported architecture", "riscv64", good, good, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string, mode os.FileMode) {
				t.Helper()
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("work/scripts/tool-pins.sh", fmt.Sprintf(
				"HYDRA_URL_AMD64=https://pins.test/amd64.tgz\nHYDRA_SHA256_AMD64=%s\n"+
					"HYDRA_URL_ARM64=https://pins.test/arm64.tgz\nHYDRA_SHA256_ARM64=%s\n",
				tc.amd64Sum, tc.arm64Sum), 0o644)
			write("archive.tgz", string(archive), 0o644)
			write("stubs/dpkg", "#!/bin/sh\necho "+tc.arch+"\n", 0o755)
			write("stubs/curl", `#!/bin/sh
printf '%s\n' "$@" > "$STUB_DIR/curl.args"
while [ $# -gt 0 ]; do
    if [ "$1" = -o ]; then cp "$STUB_DIR/archive.tgz" "$2"; fi
    shift
done
`, 0o755)
			write("stubs/tar", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$STUB_DIR/tar.calls\"\nexec '"+realTar+"' \"$@\"\n", 0o755)
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command("sh", "-c", strings.ReplaceAll(steps[0], "/usr/local/bin", bin))
			cmd.Dir = filepath.Join(dir, "work")
			cmd.Env = append(os.Environ(), "STUB_DIR="+dir,
				"PATH="+filepath.Join(dir, "stubs")+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantOK {
				t.Fatalf("install step error = %v, want success %v\n%s", err, tc.wantOK, out)
			}

			args, argsErr := os.ReadFile(filepath.Join(dir, "curl.args"))
			if tc.wantURL == "" {
				if !os.IsNotExist(argsErr) {
					t.Errorf("downloaded something: %q (%v)", args, argsErr)
				}
			} else {
				got := "\n" + string(args)
				for _, want := range []string{tc.wantURL, "=https", "--tlsv1.2", "--retry", "--retry-all-errors"} {
					if !strings.Contains(got, "\n"+want+"\n") {
						t.Errorf("curl arguments lack %q:\n%s", want, args)
					}
				}
			}

			// Nothing may be unpacked before the checksum matches, not even
			// into a staging directory.
			calls, callsErr := os.ReadFile(filepath.Join(dir, "tar.calls"))
			switch {
			case tc.wantOK && callsErr != nil:
				t.Errorf("tar never ran: %v", callsErr)
			case !tc.wantOK && !os.IsNotExist(callsErr):
				t.Errorf("tar ran on an archive that was not verified: %q (%v)", calls, callsErr)
			}

			installed, err := os.ReadFile(filepath.Join(bin, "hydra"))
			if !tc.wantOK {
				if !os.IsNotExist(err) {
					t.Errorf("hydra was installed by a failed step (%v)", err)
				}
				return
			}
			if err != nil || string(installed) != binary {
				t.Fatalf("installed hydra = %q, %v", installed, err)
			}
			if info, err := os.Stat(filepath.Join(bin, "hydra")); err != nil || info.Mode().Perm() != 0o755 {
				t.Errorf("hydra mode = %v, %v, want 0755", info, err)
			}
			left, err := filepath.Glob(filepath.Join(dir, "work", "*.tgz"))
			if err != nil || len(left) != 0 {
				t.Errorf("the archive stays in the layer: %q, %v", left, err)
			}
		})
	}
}

// hydraArchive returns a release-like tar.gz: hydra beside another file.
func hydraArchive(t *testing.T, binary string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{{"LICENSE", "license\n"}, {"hydra", binary}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
