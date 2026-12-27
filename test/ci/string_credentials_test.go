package ci_test

// The string-credential gate.
//
// A credential crosses this module's API in an enclave.ByteAccess. The few
// exported functions that take or return one as a string are listed in
// stringCredentials, each with its row in the residue register.
//
// No scanner can tell a password from a host name, so the test makes a reviewer
// do it: every string that an exported function under pkg/ takes or returns is
// either in stringCredentials or in testdata/string-signatures.allow, the
// reviewed strings that are not credentials. A new one is in neither and fails.
//
// Covered are exported functions, the exported methods of exported types and
// interfaces, exported function types, and exported variables of function type,
// declared or inferred. So are the exported methods a type promotes from an
// unexported or internal embedded type, and those of an unexported type that an
// exported signature takes or hands out. A string counts wherever it is in the
// parameter's or result's type: a named string type, a slice, a map, a callback.
// The fields of a struct do not. Packages under internal/ cannot be imported by
// a consumer: their types are read, their API is not listed.
//
// The packages are type-checked with go/types, from source, with the files a
// build on this platform compiles, so names resolve as the compiler resolves
// them: imports by path, aliases, instantiations, method values and method
// expressions. A type error under pkg/, or a type the scan cannot classify,
// fails it. Packages outside the module are checked too, so their named string
// types are followed; their own API is not listed.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

const stringSignatures = "testdata/string-signatures.allow"

// stringCredentials are the credentials that cross the exported API as a
// string.
var stringCredentials = []struct {
	function string // path:function
	value    string // the parameter's name, or result<n>
	residue  string // its row in the residue register
	reason   string
}{
	{
		"pkg/otp/seed.go:DecodeSeed", "encoded", "R7",
		"a stored base32 seed reaches the consumer as text",
	},
	{
		"pkg/otp/seed.go:EncodeSecret", "result1", "R8",
		"enrollment stores the seed as base32 text",
	},
	{
		"pkg/otp/authenticator.go:Authenticator.Generate", "result1", "R8",
		"a one-time code is handed out to be typed or sent",
	},
	{
		"pkg/otp/authenticator.go:Authenticator.ProvisioningURI", "result1", "R8",
		"a QR code is rendered from an otpauth:// URI that holds the seed",
	},
	{
		"pkg/ldap/authenticator.go:ldapConn.Bind", "password", "R1",
		"the string lent to go-ldap's Bind; WithDialContext takes the interface as a test seam",
	},
	{
		"pkg/oauth/authenticator.go:Authenticator.ExchangeAuthorizationCode", "code", "R7",
		"net/http has already parsed the redirect's query into strings",
	},
	{
		"pkg/oauth/pkce.go:Authenticator.ExchangeAuthorizationCodePKCE", "code", "R7",
		"net/http has already parsed the redirect's query into strings",
	},
}

func TestStringCredentialList(t *testing.T) {
	got, err := collectStringSignatures(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("scan pkg/: %v", err)
	}

	want := readStringSignatures(t, filepath.Join(repoRoot, "test", "ci", stringSignatures))
	for _, c := range stringCredentials {
		if c.reason == "" || !strings.HasPrefix(c.residue, "R") {
			t.Errorf("%s %s: a string credential needs a reason and a residue ID", c.function, c.value)
		}
		key := c.function + " " + c.value
		if want[key] != 0 {
			t.Errorf("%s is listed twice, or as a credential and in %s", key, stringSignatures)
		}
		want[key]++
	}

	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("the strings in the exported API of pkg/ differ from the reviewed lists.\n"+
			"A new credential belongs in an enclave.ByteAccess. If it has to be a string, add it to\n"+
			"stringCredentials with a row in %s;\n"+
			"a string that is not a credential goes in %s.\n%s", residueRegister, stringSignatures, diff)
	}
}

// TestStringCredentialScanner runs the scanner over a fixture with each kind of
// exported signature, so that it cannot go blind.
func TestStringCredentialScanner(t *testing.T) {
	root := writeModule(t, map[string]string{
		"a/a.go": `package a

import (
	"context"
	"net"

	"example.com/m/pkg/b"
)

type T struct{ Field string }
type Secret string
type Secrets []Secret
type hidden struct{}

func Login(ctx context.Context, user, password string) error { return nil }
func Reveal(n int) (string, error)                           { return "", nil }
func Named() (code string, err error)                        { return "", nil }
func Unnamed(int, string)                                    {}
func (t *T) Method(s Secrets)                                {}
func Other(p b.PIN)                                          {}
func Nested(m map[string]int, cb func(string), v ...string)  {}
func Dial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) {}
func Register(cb Callback)                                   {}
func Clean(n int, t T, b []byte) error                       { return nil }
func private(s string)                                       {}
func (h hidden) Method(s string)                             {}

type Iface interface{ Do(token string) error }
type Callback func(otp string)
type unexported interface{ Do(s string) }

var Hook = func(pin string) {}
var Typed func(pin string)
var hook = func(s string) {}
var Named2 Callback
var Remote b.Handler
var Inferred = Login
var Converted = Callback(nil)
var Imported = b.Fn
`,
		"b/b.go":               "package b\n\ntype PIN string\ntype Handler func(user string, secret []byte)\n\nfunc Fn(pin string) {}\n",
		"internal/c/c.go":      "package c\n\nfunc F(s string) {}\n",
		"a/a_test.go":          "package a\n\nfunc G(s string) {}\n",
		"a/testdata/x/skip.go": "package x\n\nfunc H(s string) {}\n",
		// The import's name, not the directory's, qualifies a type; and two
		// packages may share a base name.
		"c/c.go": `package c

import (
	bapi "example.com/m/pkg/b"
	. "example.com/m/pkg/d"
	other "example.com/m/pkg/x/b"
)

func Aliased(p bapi.PIN)            {}
func AliasedCallback(h bapi.Handler) {}
func Dotted(t Token)                 {}
func DottedCallback(cb Hook)         {}
func SameBase(k other.Key, n other.PIN) {}

var AliasedInferred = bapi.Fn
var DottedInferred = DFn
var DottedNamed Hook
var Indirect = fallback
var fallback Hook
`,
		"d/d.go":   "package d\n\ntype Token string\ntype Hook func(secret string)\n\nfunc DFn(code string) {}\n",
		"x/b/b.go": "package b\n\ntype Key string\ntype PIN int\ntype Handler func(n int)\n\nfunc Fn(n int) {}\n",
		// A method value, a method expression and an instantiated callback.
		"f/f.go": `package f

type client struct{}

func (c *client) Login(user, password string) error { return nil }

var std = &client{}

var Login = std.Login
var LoginExpr = (*client).Login

type Hook[T any] func(T)

func Register(cb Hook[string]) {}
`,
		// Promoted and reachable methods are exported API too.
		"e/e.go": `package e

type Session interface {
	verifier
	Close() error
}
type verifier interface{ Verify(pin string) error }

type Client struct{ *base }
type base struct{}

func (b *base) Login(password string) error { return nil }
func (b *base) reset(s string)              {}

func New() *impl { return nil }

type impl struct{}

func (i *impl) Unlock(code string) {}
`,
	})

	got, err := collectStringSignatures(root)
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	want := map[string]int{}
	for _, key := range []string{
		"Login user", "Login password", "Reveal result1", "Named code", "Unnamed param2",
		"T.Method s", "Other p", "Nested m", "Nested cb.param1", "Nested v", "Dial dial.network", "Dial dial.addr", "Register cb.otp",
		"Iface.Do token", "Callback otp", "Hook pin", "Typed pin",
		"Named2 otp", "Remote user", "Inferred user", "Inferred password", "Converted otp", "Imported pin",
	} {
		want["pkg/a/a.go:"+key] = 1
	}
	for _, key := range []string{
		"Aliased p", "AliasedCallback h.user", "Dotted t", "DottedCallback cb.secret", "SameBase k",
		"AliasedInferred pin", "DottedInferred code", "DottedNamed secret", "Indirect secret",
	} {
		want["pkg/c/c.go:"+key] = 1
	}
	want["pkg/b/b.go:Handler user"] = 1
	want["pkg/b/b.go:Fn pin"] = 1
	want["pkg/d/d.go:Hook secret"] = 1
	want["pkg/d/d.go:DFn code"] = 1
	want["pkg/e/e.go:Session.Verify pin"] = 1
	want["pkg/e/e.go:Client.Login password"] = 1
	want["pkg/e/e.go:impl.Unlock code"] = 1
	for _, key := range []string{
		"Login user", "Login password", "LoginExpr user", "LoginExpr password",
		"client.Login user", "client.Login password", "Register cb.param1",
	} {
		want["pkg/f/f.go:"+key] = 1
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Fatalf("scanner found the wrong strings:\n%s", diff)
	}
}

// TestStringCredentialScannerUnresolved holds that a type the scanner cannot
// resolve fails the scan instead of being skipped.
func TestStringCredentialScannerUnresolved(t *testing.T) {
	for _, tc := range []struct{ name, src, problem string }{
		{"unknown qualifier", "package a\n\nfunc F(x zz.T) {}\n", "undefined: zz"},
		{"unknown type", "package a\n\nfunc F(x Missing) {}\n", "Missing"},
		{"type missing from a module package", "package a\n\nimport \"example.com/m/pkg/b\"\n\nfunc F(x b.Nope) {}\n", "b.Nope"},
		{"module package that is not there", "package a\n\nimport \"example.com/m/pkg/gone\"\n\nfunc F(x gone.T) {}\n", "could not import example.com/m/pkg/gone"},
		{"name missing from a dot import outside the module", "package a\n\nimport . \"strings\"\n\nfunc F(x Nope) {}\n", "Nope"},
		{"unknown callback type", "package a\n\nfunc F(cb func(x Missing)) {}\n", "Missing"},
		{"unknown variable type", "package a\n\nvar V Missing\n", "Missing"},
		{"unknown function value", "package a\n\nimport \"example.com/m/pkg/b\"\n\nvar V = b.Nope\n", "b.Nope"},
		{"unknown method receiver", "package a\n\nfunc (m *Missing) Do(s string) {}\n", "Missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeModule(t, map[string]string{
				"a/a.go": tc.src,
				"b/b.go": "package b\n\ntype PIN string\n",
			})
			_, err := collectStringSignatures(root)
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Fatalf("want an error naming %q, got %v", tc.problem, err)
			}
		})
	}
}

// writeModule writes files under pkg/ of a new module example.com/m and returns
// the pkg directory.
func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "pkg")
	for name, src := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// collectStringSignatures returns "path:function value" for every string that
// the exported API under root takes or returns. root is the pkg directory of a
// module whose go.mod is beside it.
//
// The packages are type-checked with go/types, from source, as the compiler
// sees them on this platform: names, imports, aliases, instantiations, method
// values and method expressions resolve as they do in a build. A type error in
// a package under root fails the scan, as does a type it cannot classify.
func collectStringSignatures(root string) (map[string]int, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	module := filepath.Dir(root)
	listed, err := listPackages(module, "./"+filepath.Base(root)+"/...")
	if err != nil {
		return nil, err
	}
	loader := &typeLoader{root: root, module: module, listed: listed, byDir: map[string]*listedPackage{}, checked: map[string]*types.Package{}}
	var paths []string
	for p, lp := range listed {
		loader.byDir[lp.Dir] = lp
		if within(root, lp.Dir) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	scan := &signatureScan{root: root, module: module, found: map[string]int{}, reached: map[*types.TypeName]bool{}, problems: map[string]bool{}}
	var pkgs []*types.Package
	for _, p := range paths {
		pkg, err := loader.load(p)
		if err != nil {
			scan.problems[err.Error()] = true
			continue
		}
		pkgs = append(pkgs, pkg)
	}
	for _, p := range loader.problems {
		scan.problems[p] = true
	}
	// The exported API of the packages a consumer can import.
	for _, pkg := range pkgs {
		if !isInternal(pkg.Path()) {
			scan.addPackage(pkg)
		}
	}
	// The exported methods of unexported types an exported signature takes or
	// hands out, until no new type is reached.
	for done := map[*types.TypeName]bool{}; ; {
		var next []*types.TypeName
		for obj := range scan.reached {
			if !done[obj] {
				done[obj] = true
				next = append(next, obj)
			}
		}
		if len(next) == 0 {
			break
		}
		sort.Slice(next, func(i, j int) bool { return next[i].Pos() < next[j].Pos() })
		for _, obj := range next {
			if n, ok := obj.Type().(*types.Named); ok {
				scan.members(scan.rel(obj.Pos()), obj.Name(), n, map[*types.TypeName]bool{}, true)
			}
		}
	}

	if len(scan.problems) > 0 {
		problems := make([]string, 0, len(scan.problems))
		for p := range scan.problems {
			problems = append(problems, p)
		}
		sort.Strings(problems)
		return nil, fmt.Errorf("cannot resolve the exported API:\n%s", strings.Join(problems, "\n"))
	}
	return scan.found, nil
}

// listedPackage is what go list reports of a package.
type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	CgoFiles   []string
	ImportMap  map[string]string
	Standard   bool
	Module     *struct{ Main bool }
	Error      *struct{ Err string }
}

// listPackages lists the packages that match pattern in module, and every
// package they import, with the files a cgo build compiles. Listing compiles
// nothing, so no C toolchain or header is needed.
func listPackages(module, pattern string) (map[string]*listedPackage, error) {
	cmd := exec.Command("go", "list", "-e", "-deps",
		"-json=ImportPath,Dir,GoFiles,CgoFiles,ImportMap,Standard,Module,Error", pattern)
	cmd.Dir = module
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list %s: %v\n%s", pattern, err, stderr.String())
	}
	listed := map[string]*listedPackage{}
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		lp := &listedPackage{}
		if err := dec.Decode(lp); err != nil {
			return nil, fmt.Errorf("go list %s: %v", pattern, err)
		}
		listed[lp.ImportPath] = lp
	}
	return listed, nil
}

// typesFset holds the positions of every package checked, and depCache the
// packages outside the module, which are the same in every scan.
var (
	typesFset = token.NewFileSet()
	depCache  = struct {
		sync.Mutex
		pkgs map[string]*types.Package
	}{pkgs: map[string]*types.Package{}}
)

// typeLoader type-checks the listed packages from source, on demand.
type typeLoader struct {
	root, module string
	listed       map[string]*listedPackage
	byDir        map[string]*listedPackage
	checked      map[string]*types.Package
	problems     []string
}

func (l *typeLoader) Import(path string) (*types.Package, error) {
	return l.ImportFrom(path, "", 0)
}

// ImportFrom resolves path as the package in dir imports it: the standard
// library vendors some packages under another path.
func (l *typeLoader) ImportFrom(path, dir string, _ types.ImportMode) (*types.Package, error) {
	if lp := l.byDir[dir]; lp != nil {
		if mapped, ok := lp.ImportMap[path]; ok {
			path = mapped
		}
	}
	return l.load(path)
}

func (l *typeLoader) load(path string) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	if pkg := l.checked[path]; pkg != nil {
		return pkg, nil
	}
	lp := l.listed[path]
	if lp == nil {
		return nil, fmt.Errorf("package %s is not listed", path)
	}
	scanned := within(l.root, lp.Dir)
	shared := lp.Standard || (lp.Module != nil && !lp.Module.Main)
	if shared {
		depCache.Lock()
		pkg := depCache.pkgs[lp.Dir]
		depCache.Unlock()
		if pkg != nil {
			l.checked[path] = pkg
			return pkg, nil
		}
	}
	if lp.Error != nil && (scanned || len(lp.GoFiles)+len(lp.CgoFiles) == 0) {
		return nil, fmt.Errorf("package %s: %s", path, lp.Error.Err)
	}
	cgo := map[string]bool{}
	for _, name := range lp.CgoFiles {
		cgo[filepath.Join(lp.Dir, name)] = true
	}
	var files []*ast.File
	for _, name := range append(append([]string{}, lp.GoFiles...), lp.CgoFiles...) {
		file, err := parser.ParseFile(typesFset, filepath.Join(lp.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("package %s: %v", path, err)
		}
		files = append(files, file)
	}
	conf := types.Config{
		Importer:         l,
		FakeImportC:      true, // cgo is not run; the C names are not part of the API
		IgnoreFuncBodies: true,
		Error: func(err error) {
			// Without cgo, the C names, and constants defined from them in a cgo
			// dependency, have no type or value: code built from them has
			// errors, and two such constants are "duplicate" unknowns. A type
			// of the API built from them is still invalid, which hasString
			// reports.
			if terr, ok := err.(types.Error); ok && (cgo[typesFset.Position(terr.Pos).Filename] ||
				strings.HasPrefix(terr.Msg, "duplicate key unknown") || strings.HasPrefix(terr.Msg, "duplicate case unknown")) {
				return
			}
			if scanned {
				l.problems = append(l.problems, l.describe(err))
			}
		},
	}
	pkg, _ := conf.Check(path, typesFset, files, nil)
	l.checked[path] = pkg
	if shared {
		depCache.Lock()
		depCache.pkgs[lp.Dir] = pkg
		depCache.Unlock()
	}
	return pkg, nil
}

// describe names a type error by its path in the module.
func (l *typeLoader) describe(err error) string {
	if terr, ok := err.(types.Error); ok {
		pos := typesFset.Position(terr.Pos)
		return fmt.Sprintf("%s:%d: %s", relTo(l.module, pos.Filename), pos.Line, terr.Msg)
	}
	return err.Error()
}

// within reports whether path is dir or below it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// relTo returns file relative to dir, with slashes.
func relTo(dir, file string) string {
	rel, err := filepath.Rel(dir, file)
	if err != nil {
		return file
	}
	return filepath.ToSlash(rel)
}

// isInternal reports whether a consumer outside the module cannot import path.
func isInternal(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if part == "internal" {
			return true
		}
	}
	return false
}

// signatureScan collects the strings of the exported API.
type signatureScan struct {
	root, module string
	found        map[string]int
	reached      map[*types.TypeName]bool
	problems     map[string]bool
	at           string // what is being recorded, for a problem
}

func (s *signatureScan) rel(pos token.Pos) string {
	return relTo(s.module, typesFset.Position(pos).Filename)
}

// addPackage records the exported functions, variables and types of pkg.
func (s *signatureScan) addPackage(pkg *types.Package) {
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		rel := s.rel(obj.Pos())
		s.at = rel + ":" + name
		switch obj := obj.(type) {
		case *types.Func:
			s.record(s.at, obj.Signature())
		case *types.Var:
			// A variable of function type, whatever its initializer: a
			// literal, a function, a method value or expression, a call.
			if sig, ok := obj.Type().Underlying().(*types.Signature); ok {
				s.reach(obj.Type())
				s.record(s.at, sig)
			} else {
				s.hasString(obj.Type(), map[types.Type]bool{})
			}
		case *types.TypeName:
			if sig, ok := obj.Type().Underlying().(*types.Signature); ok {
				s.reach(obj.Type())
				s.record(s.at, sig)
			}
			n, ok := types.Unalias(obj.Type()).(*types.Named)
			switch {
			case !ok:
				s.literalMembers(rel, name, obj.Type().Underlying())
			case !obj.IsAlias():
				s.members(rel, name, n, map[*types.TypeName]bool{}, true)
			case !s.covered(n.Origin().Obj()):
				// An alias of a type that is not listed under its own name.
				s.members(rel, name, n, map[*types.TypeName]bool{}, true)
			}
		}
	}
}

// covered reports whether a type's methods are listed under its own name, or
// are not this module's API: an exported type of a package a consumer can
// import, or a type declared outside root.
func (s *signatureScan) covered(obj *types.TypeName) bool {
	if obj.Pkg() == nil || !within(s.root, typesFset.Position(obj.Pos()).Filename) {
		return true
	}
	return obj.Exported() && !isInternal(obj.Pkg().Path())
}

// reach notes a named type an exported signature uses: when its methods are
// not listed under its own name, a consumer can still call them.
func (s *signatureScan) reach(t types.Type) {
	if n, ok := types.Unalias(t).(*types.Named); ok && !s.covered(n.Origin().Obj()) {
		s.reached[n.Origin().Obj()] = true
	}
}

// members records, under name, the methods a named type adds to the API: an
// interface's, those promoted from an embedded type that is not listed under
// its own name, and, when methods is set, the type's declared ones.
func (s *signatureScan) members(rel, name string, n *types.Named, seen map[*types.TypeName]bool, methods bool) {
	obj := n.Origin().Obj()
	if seen[obj] {
		return
	}
	seen[obj] = true
	s.at = rel + ":" + name
	s.literalMembers(rel, name, n.Underlying())
	switch u := n.Underlying().(type) {
	case *types.Interface:
		for i := range u.NumEmbeddeds() {
			s.promote(rel, name, u.EmbeddedType(i), seen)
		}
	case *types.Struct:
		for i := range u.NumFields() {
			if f := u.Field(i); f.Embedded() {
				s.promote(rel, name, f.Type(), seen)
			}
		}
	}
	if !methods {
		return
	}
	own := name == obj.Name() && rel == s.rel(obj.Pos())
	for i := range n.NumMethods() {
		m := n.Method(i)
		if !m.Exported() {
			continue
		}
		key := rel + ":" + name + "." + m.Name()
		if own {
			key = s.rel(m.Pos()) + ":" + obj.Name() + "." + m.Name()
		}
		s.record(key, m.Signature())
		s.at = rel + ":" + name
	}
}

// literalMembers records the methods an interface declares itself.
func (s *signatureScan) literalMembers(rel, name string, t types.Type) {
	if iface, ok := t.(*types.Interface); ok {
		for i := range iface.NumExplicitMethods() {
			if m := iface.ExplicitMethod(i); m.Exported() {
				s.record(rel+":"+name+"."+m.Name(), m.Signature())
			}
		}
	}
}

// promote records the methods an embedded type promotes into name. A type
// listed under its own name, or declared outside the module, is not repeated.
func (s *signatureScan) promote(rel, name string, t types.Type, seen map[*types.TypeName]bool) {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	switch t := t.(type) {
	case *types.Named:
		if !s.covered(t.Origin().Obj()) {
			s.members(rel, name, t, seen, true)
		}
	case *types.Interface: // an interface literal embedded in an interface
		s.literalMembers(rel, name, t)
	}
}

// record records the strings in sig's parameters and results under function.
func (s *signatureScan) record(function string, sig *types.Signature) {
	s.addSignature(function, "", sig, map[*types.Signature]bool{})
}

func (s *signatureScan) addSignature(function, prefix string, sig *types.Signature, seen map[*types.Signature]bool) {
	s.addVars(function, prefix, "param", sig.Params(), seen)
	s.addVars(function, prefix, "result", sig.Results(), seen)
}

// addVars records each string in vars under its name, or under its kind and
// position when it has none. A callback is not recorded as a whole: each string
// it takes or returns is, as "callback.name", so that a string added to a
// reviewed callback is new.
func (s *signatureScan) addVars(function, prefix, kind string, vars *types.Tuple, seen map[*types.Signature]bool) {
	for i := range vars.Len() {
		v := vars.At(i)
		value := v.Name()
		if value == "" || value == "_" {
			value = fmt.Sprintf("%s%d", kind, i+1)
		}
		if cb, ok := v.Type().Underlying().(*types.Signature); ok {
			s.reach(v.Type())
			if !seen[cb] { // a recursive function type
				seen[cb] = true
				s.addSignature(function, prefix+value+".", cb, seen)
				delete(seen, cb)
			}
			continue
		}
		if s.hasString(v.Type(), map[types.Type]bool{}) {
			s.found[function+" "+prefix+value]++
		}
	}
}

// hasString reports whether t is or is built from string. It follows named
// types, except into structs and interfaces, and every type argument. A type it
// cannot classify is a problem, not a skip.
func (s *signatureScan) hasString(t types.Type, seen map[types.Type]bool) bool {
	some := func(ts ...types.Type) bool {
		found := false
		for _, x := range ts {
			if s.hasString(x, seen) {
				found = true
			}
		}
		return found
	}
	vars := func(tuple *types.Tuple) []types.Type {
		var ts []types.Type
		for i := range tuple.Len() {
			ts = append(ts, tuple.At(i).Type())
		}
		return ts
	}

	switch t := t.(type) {
	case *types.Basic:
		if t.Kind() == types.Invalid {
			break
		}
		return t.Info()&types.IsString != 0
	case *types.Alias:
		return some(types.Unalias(t))
	case *types.Named:
		if seen[t] {
			return false
		}
		seen[t] = true
		s.reach(t)
		var args []types.Type
		for i := range t.TypeArgs().Len() {
			args = append(args, t.TypeArgs().At(i))
		}
		found := some(args...)
		switch t.Underlying().(type) {
		case *types.Struct, *types.Interface:
			return found
		}
		return some(t.Underlying()) || found
	case *types.TypeParam:
		if seen[t] {
			return false
		}
		seen[t] = true
		return some(t.Constraint())
	case *types.Pointer:
		return some(t.Elem())
	case *types.Slice:
		return some(t.Elem())
	case *types.Array:
		return some(t.Elem())
	case *types.Map:
		return some(t.Key(), t.Elem())
	case *types.Chan:
		return some(t.Elem())
	case *types.Signature:
		ts := append(vars(t.Params()), vars(t.Results())...)
		for i := range t.TypeParams().Len() {
			ts = append(ts, t.TypeParams().At(i).Constraint())
		}
		return some(ts...)
	case *types.Struct:
		var ts []types.Type
		for i := range t.NumFields() {
			ts = append(ts, t.Field(i).Type())
		}
		return some(ts...)
	case *types.Interface:
		var ts []types.Type
		for i := range t.NumExplicitMethods() {
			ts = append(ts, t.ExplicitMethod(i).Type())
		}
		for i := range t.NumEmbeddeds() {
			ts = append(ts, t.EmbeddedType(i))
		}
		return some(ts...)
	case *types.Union:
		var ts []types.Type
		for i := range t.Len() {
			ts = append(ts, t.Term(i).Type())
		}
		return some(ts...)
	}
	s.problems[fmt.Sprintf("%s: a type the scan cannot classify: %v", s.at, t)] = true
	return false
}

// readStringSignatures parses the reviewed strings that are not credentials.
func readStringSignatures(t *testing.T, file string) map[string]int {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatalf("open the string list: %v", err)
	}
	defer f.Close()

	list := map[string]int{}
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		text, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !strings.Contains(fields[0], ":") {
			t.Errorf("%s:%d: want \"path:function value\", got %q", stringSignatures, line, scanner.Text())
			continue
		}
		list[fields[0]+" "+fields[1]]++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read the string list: %v", err)
	}
	return list
}
