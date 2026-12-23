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

// golangBase matches a FROM line on the official golang image, whatever its tag
// or digest, and captures the image reference, e.g. "golang:1.27.0-bookworm" in
// "FROM golang:1.27.0-bookworm AS build".
var golangBase = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--platform=\S+\s+)?((?:docker\.io/)?(?:library/)?golang(?:[:@]\S*)?)(?:\s|$)`)

// golangPatchTag matches a reference whose tag names an exact patch version,
// and captures that version.
var golangPatchTag = regexp.MustCompile(`(?i)golang:(\d+\.\d+\.\d+)(?:[-@]\S*)?$`)

// golangBaseProblems checks every official golang base image in the text of a
// Dockerfile. Each must name an exact patch version, because a floating tag can
// move the toolchain away from the pins, and that version must cover the go
// directive and equal pin.
func golangBaseProblems(dockerfile, directive, pin string) []string {
	var problems []string
	for _, m := range golangBase.FindAllStringSubmatch(dockerfile, -1) {
		ref := m[1]
		v := golangPatchTag.FindStringSubmatch(ref)
		if v == nil {
			problems = append(problems, fmt.Sprintf("base image %s: the tag must carry an explicit patch version (X.Y.Z)", ref))
			continue
		}
		if err := checkPinCoversDirective("base image "+ref+" version", v[1], directive); err != nil {
			problems = append(problems, err.Error())
		}
		if v[1] != pin {
			problems = append(problems, fmt.Sprintf("base image %s != integration.yml GO_VERSION %s: all pins carry one version", ref, pin))
		}
	}
	return problems
}

// integrationDockerfiles returns every Dockerfile under pkg/, which is where
// each integration suite's image is defined.
func integrationDockerfiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(filepath.Join(repoRoot, "pkg"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), "Dockerfile") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pkg/: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("found no Dockerfile under pkg/; the integration suites build their images from there")
	}
	return files
}

// The golang images set GOTOOLCHAIN=local, so an image older than the go
// directive cannot build the module at all. go-auth#25: 2c0f220 moved go.mod to
// 1.26.7 while all seven integration images stayed on golang:1.26.6, and every
// Docker-backed suite failed before running a test. The images follow the
// workflows' rule (checkPinCoversDirective) and all carry integration.yml's
// GO_VERSION, so none of them lags on a security patch.
func TestIntegrationDockerfiles_GoVersionMatchesGoMod(t *testing.T) {
	directive := goModVersion(t)
	pin := integrationGoVersion(t)
	for _, path := range integrationDockerfiles(t) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, problem := range golangBaseProblems(string(data), directive, pin) {
			t.Errorf("%s: %s", path, problem)
		}
	}
}

func TestGolangBaseProblems(t *testing.T) {
	const floating = "explicit patch version"
	for _, tc := range []struct {
		name, dockerfile string
		// want holds, per expected problem, the image reference and a second
		// substring it must contain.
		want [][2]string
	}{
		{"accepted", "FROM golang:1.27.5-bookworm AS build\n", nil},
		{"accepted forms", "from --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5\r\nFROM library/golang:1.27.5@sha256:abc\n", nil},
		{"no tag", "FROM golang\n", [][2]string{{"golang", floating}}},
		{"no tag, with stage name", "FROM --platform=linux/amd64 docker.io/golang AS build\n", [][2]string{{"docker.io/golang", floating}}},
		{"latest", "from library/golang:latest\n", [][2]string{{"library/golang:latest", floating}}},
		{"distribution only", "FROM golang:bookworm\n", [][2]string{{"golang:bookworm", floating}}},
		{"minor only", "FROM golang:1.27-bookworm\n", [][2]string{{"golang:1.27-bookworm", floating}}},
		{"digest without tag", "FROM golang@sha256:abc\n", [][2]string{{"golang@sha256:abc", floating}}},
		{"ARG tag", "FROM golang:${GO_VERSION}\n", [][2]string{{"golang:${GO_VERSION}", floating}}},
		{"second stage floats", "FROM golang:1.27.5 AS build\nFROM golang:bookworm\n", [][2]string{{"golang:bookworm", floating}}},
		{"older than the pin", "FROM golang:1.27.4\n", [][2]string{{"golang:1.27.4", "GO_VERSION 1.27.5"}}},
		{"not the official image", "FROM golangci/golangci-lint:latest\nFROM golang-custom\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := golangBaseProblems(tc.dockerfile, "1.27.4", "1.27.5")
			if len(got) != len(tc.want) {
				t.Fatalf("problems = %q, want %d", got, len(tc.want))
			}
			for i, w := range tc.want {
				if !strings.Contains(got[i], "base image "+w[0]) || !strings.Contains(got[i], w[1]) {
					t.Errorf("problem %q does not name %q and %q", got[i], w[0], w[1])
				}
			}
		})
	}
}

// integrationGoVersion returns the GO_VERSION pin of integration.yml.
func integrationGoVersion(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "integration.yml"))
	if err != nil {
		t.Fatalf("read integration.yml: %v", err)
	}
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse integration.yml: %v", err)
	}
	return wf.Env["GO_VERSION"]
}

func TestIntegrationWorkflow_GoVersionMatchesGoMod(t *testing.T) {
	// Same rule as ci.yml: the pin may lead the directive by patch versions on
	// the same minor (Company Agent convention, m2289 (4)).
	if err := checkPinCoversDirective("integration.yml GO_VERSION", integrationGoVersion(t), goModVersion(t)); err != nil {
		t.Fatal(err)
	}
}

// Each workflow may lead the directive on its own, so the directive check alone
// lets integration.yml stay behind a security update made to ci.yml.
func TestIntegrationWorkflow_GoVersionMatchesCI(t *testing.T) {
	ci, integration := loadCI(t).Env["GO_VERSION"], integrationGoVersion(t)
	if ci == "" || integration == "" || ci != integration {
		t.Fatalf("ci.yml GO_VERSION %q and integration.yml GO_VERSION %q must be set and equal", ci, integration)
	}
}
