package ci_test

// Tests of `make sbom`, which writes the CycloneDX SBOM of the module. The
// refusals run on the fake PATH of verify_tools_test.go; the content test runs
// the pinned generator, and installs it for itself when PATH has none.

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	modulePath  = "github.com/jeremyhahn/go-auth"
	sbomVersion = "v1.2.3-alpha"
)

type sbomLicenses []struct {
	License struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type sbomComponent struct {
	BOMRef   string       `json:"bom-ref"`
	Name     string       `json:"name"`
	Version  string       `json:"version"`
	PURL     string       `json:"purl"`
	Licenses sbomLicenses `json:"licenses"`
	Evidence struct {
		Licenses sbomLicenses `json:"licenses"`
	} `json:"evidence"`
}

// licensed reports whether c names at least one license, stated or detected.
func (c sbomComponent) licensed() bool {
	for _, set := range []sbomLicenses{c.Licenses, c.Evidence.Licenses} {
		for _, l := range set {
			if l.License.ID != "" || l.License.Name != "" || l.Expression != "" {
				return true
			}
		}
	}
	return false
}

// assertNoSBOM fails the test if dir holds anything; dir may be absent.
func assertNoSBOM(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		t.Errorf("a failed make sbom left %s", e.Name())
	}
}

// requireSBOMTool puts the pinned generator on PATH for this test. When none is
// installed it runs the installer, which checks the download's SHA-256, into a
// directory removed with the test; it fails, never skips, if that fails.
func requireSBOMTool(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("cyclonedx-gomod"); err == nil {
		return
	}
	bin := t.TempDir()
	cmd := exec.Command("scripts/install-sbom-tool.sh", bin)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install cyclonedx-gomod: %v\n%s", err, out)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestSBOM_MissingToolFails(t *testing.T) {
	f := newFakeEnv(t)
	dir := filepath.Join(t.TempDir(), "out")
	out, err := f.make("sbom", "VERSION="+sbomVersion, "SBOM_DIR="+dir)
	mustFail(t, out, err, "cyclonedx-gomod is not on PATH")
	assertNoSBOM(t, dir)
	f.assertNoInstallAttempt()
}

func TestSBOM_RejectsBadVersion(t *testing.T) {
	cases := map[string]string{
		"empty":               "",
		"no leading v":        "1.2.3",
		"two numbers":         "v1.2",
		"four numbers":        "v1.2.3.4",
		"empty number":        "v1..3",
		"trailing dot":        "v1.2.3.",
		"leading zero":        "v1.02.3",
		"not a number":        "v1.2.x",
		"other prerelease":    "v1.2.3-beta",
		"numbered prerelease": "v1.2.3-alpha.1",
		"alpha twice":         "v1.2.3-alpha-alpha",
		"path":                "v1.2.3/../../x",
		"glob":                "v1.2.*",
		"space":               "v1.2.3 -alpha",
		"shell command":       "v1.2.3;exit 0",
		"make expansion":      "$(shell echo v1.2.3)",
	}
	for name, version := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeEnv(t)
			log := f.recorder("cyclonedx-gomod", "0")
			dir := filepath.Join(t.TempDir(), "out")
			out, err := f.make("sbom", "VERSION="+version, "SBOM_DIR="+dir)
			mustFail(t, out, err, "is not of the form vX.Y.Z or vX.Y.Z-alpha")
			assertNoSBOM(t, dir)
			f.assertNoInstallAttempt()
			if _, err := os.Stat(log); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the generator ran for version %q", version)
			}
		})
	}
}

// The SBOM lists the build list, not only the modules the generator finds an
// import path to.
func TestSBOM_ListsBuildList(t *testing.T) {
	requireSBOMTool(t)
	dir := t.TempDir()
	cmd := exec.Command("make", "--no-print-directory", "sbom", "VERSION="+sbomVersion, "SBOM_DIR="+dir)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	mustPass(t, string(out), err)

	data, err := os.ReadFile(filepath.Join(dir, "go-auth-"+sbomVersion+".cdx.json"))
	if err != nil {
		t.Fatalf("read the SBOM: %v", err)
	}
	var bom struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component sbomComponent `json:"component"`
		} `json:"metadata"`
		Components   []sbomComponent `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatalf("parse the SBOM: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat is %q, want CycloneDX", bom.BOMFormat)
	}
	self := bom.Metadata.Component
	if self.Name != modulePath || self.Version != sbomVersion {
		t.Errorf("the SBOM describes %s %s, want %s %s", self.Name, self.Version, modulePath, sbomVersion)
	}
	if want := "pkg:golang/" + modulePath + "@" + sbomVersion; self.PURL != want {
		t.Errorf("the main component's purl is %q, want %q", self.PURL, want)
	}

	refs := map[string]bool{self.BOMRef: true}
	got := map[string]sbomComponent{}
	for _, c := range bom.Components {
		if _, dup := got[c.Name]; dup {
			t.Errorf("%s is listed twice", c.Name)
		}
		if refs[c.BOMRef] {
			t.Errorf("bom-ref %q is used twice", c.BOMRef)
		}
		got[c.Name] = c
		refs[c.BOMRef] = true
	}
	for _, d := range bom.Dependencies {
		for _, ref := range append([]string{d.Ref}, d.DependsOn...) {
			if !refs[ref] {
				t.Errorf("the dependency graph names %q, which is no component", ref)
			}
		}
	}

	list := exec.Command("go", "list", "-m", "-json", "all")
	list.Dir = repoRoot
	list.Env = append(os.Environ(), "GOWORK=off")
	var listErr strings.Builder
	list.Stderr = &listErr
	raw, err := list.Output()
	if err != nil {
		t.Fatalf("go list -m -json all: %v\n%s", err, listErr.String())
	}
	modules := 0
	for dec := json.NewDecoder(strings.NewReader(string(raw))); ; {
		var m struct {
			Path    string
			Version string
			Main    bool
		}
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("parse go list: %v", err)
		}
		if m.Main {
			continue
		}
		modules++
		c, ok := got[m.Path]
		switch {
		case !ok:
			t.Errorf("%s %s is in the build list and not in the SBOM", m.Path, m.Version)
		case c.Version != m.Version:
			t.Errorf("the SBOM lists %s %s, the build list selects %s", m.Path, c.Version, m.Version)
		case !c.licensed():
			t.Errorf("the SBOM names no license for %s", m.Path)
		}
	}
	if modules == 0 {
		t.Fatal("go list reports no dependency: nothing was compared")
	}
	if len(got) != modules {
		t.Errorf("the SBOM lists %d components, the build list has %d", len(got), modules)
	}
}
