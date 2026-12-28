package ci_test

// Tests of `make sbom`, which writes the CycloneDX SBOM of the module. The
// refusals run on the fake PATH of verify_tools_test.go; the content test runs
// the pinned generator, and installs it for itself when PATH has none.

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"maps"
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
	Scope    string       `json:"scope"`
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

	for name, want := range map[string]string{
		"github.com/golang-jwt/jwt/v5": "required", // every build
		"github.com/msteinert/pam/v2":  "required", // cgo only
		"github.com/miekg/pkcs11":      "required", // cgo and pkcs11 only
		"gopkg.in/yaml.v3":             "excluded", // tests only, listed by the generator
		"github.com/davecgh/go-spew":   "excluded", // no import path, added by the script
	} {
		if scope := got[name].Scope; scope != want {
			t.Errorf("%s has scope %q, want %q", name, scope, want)
		}
	}
}

// sbomDeps are the dependencies of the module newSBOMFixture builds, by the
// build that uses each of them, with the scope the SBOM must give it.
var sbomDeps = map[string]string{
	"example.com/default":    "required",
	"example.com/withcgo":    "required",
	"example.com/withpkcs11": "required",
	"example.com/testonly":   "excluded",
	"example.com/unused":     "excluded",
}

// sbomFixture is a small module that requires sbomDeps, served by a file proxy,
// and that has the Makefile and scripts of this repository.
type sbomFixture struct {
	t   *testing.T
	dir string
	env []string
}

// newSBOMFixture builds the module. The dependency named unlicensed, if any,
// comes without a license file.
func newSBOMFixture(t *testing.T, unlicensed string) *sbomFixture {
	t.Helper()
	requireSBOMTool(t)
	license, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE.md"))
	if err != nil {
		t.Fatalf("read the license: %v", err)
	}
	root := t.TempDir()
	f := &sbomFixture{t: t, dir: filepath.Join(root, "module")}
	proxy := filepath.Join(root, "proxy")
	f.env = append(os.Environ(),
		"GOPROXY=file://"+filepath.ToSlash(proxy),
		"GOSUMDB=off",
		"GONOPROXY=none",
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=-modcacherw", // t.TempDir must be able to remove the cache
		"GOMODCACHE="+filepath.Join(root, "modcache"),
		"CC="+filepath.Join(root, "no-c-compiler"),
	)

	gomod := "module example.com/app\n\ngo 1.21\n"
	for dep := range sbomDeps {
		gomod += "\nrequire " + dep + " v1.0.0\n"
		files := map[string]string{
			"go.mod": "module " + dep + "\n\ngo 1.21\n",
			"dep.go": "package dep\n",
		}
		if dep != unlicensed {
			files["LICENSE"] = string(license)
		}
		f.serve(proxy, dep, files)
	}
	for name, content := range map[string]string{
		"go.mod":              gomod,
		"LICENSE":             string(license),
		"pkg/a/a.go":          "package a\n\nimport _ \"example.com/default\"\n",
		"pkg/a/cgo.go":        "//go:build cgo\n\npackage a\n\n// #include <no-such-header.h>\nimport \"C\"\n\nimport _ \"example.com/withcgo\"\n",
		"pkg/a/cgo_pkcs11.go": "//go:build cgo && pkcs11\n\npackage a\n\nimport _ \"example.com/withpkcs11\"\n",
		"pkg/a/a_test.go":     "package a\n\nimport _ \"example.com/testonly\"\n",
	} {
		path := filepath.Join(f.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		writeFile(t, path, content)
	}
	for _, name := range []string{"Makefile", "mk", "scripts"} {
		target, err := filepath.Abs(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
		if err := os.Symlink(target, filepath.Join(f.dir, name)); err != nil {
			t.Fatalf("link %s: %v", name, err)
		}
	}
	// go.sum: "all" covers the module that nothing imports.
	if out, err := f.run("go", "mod", "download", "all"); err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	return f
}

// serve puts version v1.0.0 of module path in the file proxy at dir.
func (f *sbomFixture) serve(dir, path string, files map[string]string) {
	f.t.Helper()
	versions := filepath.Join(dir, filepath.FromSlash(path), "@v")
	if err := os.MkdirAll(versions, 0o755); err != nil {
		f.t.Fatalf("mkdir the proxy: %v", err)
	}
	writeFile(f.t, filepath.Join(versions, "v1.0.0.info"), `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)
	writeFile(f.t, filepath.Join(versions, "v1.0.0.mod"), files["go.mod"])
	var content strings.Builder
	archive := zip.NewWriter(&content)
	for name, text := range files {
		w, err := archive.Create(path + "@v1.0.0/" + name)
		if err != nil {
			f.t.Fatalf("zip %s: %v", path, err)
		}
		if _, err := io.WriteString(w, text); err != nil {
			f.t.Fatalf("zip %s: %v", path, err)
		}
	}
	if err := archive.Close(); err != nil {
		f.t.Fatalf("zip %s: %v", path, err)
	}
	writeFile(f.t, filepath.Join(versions, "v1.0.0.zip"), content.String())
}

func (f *sbomFixture) run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = f.dir
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The scope says whether a shipped build uses the module, not what the caller's
// CGO_ENABLED selects, and finding it out takes no C compiler or header.
func TestSBOM_ScopeFollowsShippedBuilds(t *testing.T) {
	f := newSBOMFixture(t, "")
	for _, cgo := range []string{"0", "1"} {
		t.Run("CGO_ENABLED="+cgo, func(t *testing.T) {
			dir := t.TempDir()
			// The Makefile exports CGO_ENABLED, so only an argument sets it.
			out, err := f.run("make", "--no-print-directory", "sbom",
				"VERSION="+sbomVersion, "SBOM_DIR="+dir, "CGO_ENABLED="+cgo)
			mustPass(t, out, err)
			data, err := os.ReadFile(filepath.Join(dir, "go-auth-"+sbomVersion+".cdx.json"))
			if err != nil {
				t.Fatalf("read the SBOM: %v", err)
			}
			var bom struct {
				Components []sbomComponent `json:"components"`
			}
			if err := json.Unmarshal(data, &bom); err != nil {
				t.Fatalf("parse the SBOM: %v", err)
			}
			got := map[string]string{}
			for _, c := range bom.Components {
				got[c.Name] = c.Scope
			}
			if !maps.Equal(got, sbomDeps) {
				t.Errorf("the scopes are %v, want %v", got, sbomDeps)
			}
		})
	}
}

func TestSBOM_MissingLicenceFails(t *testing.T) {
	for name, dep := range map[string]string{
		"listed by the generator": "example.com/default",
		"added by the script":     "example.com/unused",
	} {
		t.Run(name, func(t *testing.T) {
			f := newSBOMFixture(t, dep)
			dir := filepath.Join(t.TempDir(), "out")
			out, err := f.run("make", "--no-print-directory", "sbom",
				"VERSION="+sbomVersion, "SBOM_DIR="+dir)
			mustFail(t, out, err, "no licence found for: "+dep+"\n")
			assertNoSBOM(t, dir)
		})
	}
}
