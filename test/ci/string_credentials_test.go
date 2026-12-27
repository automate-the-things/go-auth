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
// Names are resolved as the compiler does, through each file's imports, by
// import path. A name the scan cannot resolve fails it. A package outside the
// module is not read: its types are not followed.

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Fatalf("scanner found the wrong strings:\n%s", diff)
	}
}

// TestStringCredentialScannerUnresolved holds that a type the scanner cannot
// resolve fails the scan instead of being skipped.
func TestStringCredentialScannerUnresolved(t *testing.T) {
	for _, tc := range []struct{ name, src, problem string }{
		{"unknown qualifier", "package a\n\nfunc F(x zz.T) {}\n", "zz.T"},
		{"unknown type", "package a\n\nfunc F(x Missing) {}\n", "Missing"},
		{"type missing from a module package", "package a\n\nimport \"example.com/m/pkg/b\"\n\nfunc F(x b.Nope) {}\n", "b.Nope"},
		{"module package that is not there", "package a\n\nimport \"example.com/m/pkg/gone\"\n\nfunc F(x gone.T) {}\n", "gone.T"},
		{"name from a dot import outside the module", "package a\n\nimport . \"strings\"\n\nfunc F(x Builder) {}\n", "Builder"},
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
// module whose go.mod is beside it. A type or name the scan cannot resolve is an
// error, not a skip.
func collectStringSignatures(root string) (map[string]int, error) {
	module, err := modulePath(filepath.Join(filepath.Dir(root), "go.mod"))
	if err != nil {
		return nil, err
	}
	type parsed struct {
		rel  string
		file *ast.File
	}
	var files []parsed
	if err := walkGoFiles(root, func(rel string, file *ast.File) {
		files = append(files, parsed{rel, file})
	}); err != nil {
		return nil, err
	}

	scan := &signatureScan{
		module:   module,
		pkgs:     map[string]*sigPackage{},
		found:    map[string]int{},
		problems: map[string]bool{},
		reached:  map[string]sigDecl{},
	}
	// The packages, named by their package clause. Internal packages declare
	// types an exported signature may use, so they are read too.
	for _, f := range files {
		dir := module + "/" + path.Dir(f.rel)
		if scan.pkgs[dir] == nil {
			scan.pkgs[dir] = &sigPackage{
				path: dir, name: f.file.Name.Name, internal: strings.Contains("/"+f.rel, "/internal/"),
				types: map[string]sigDecl{}, funcs: map[string]sigDecl{}, values: map[string]sigDecl{},
				methods: map[string][]sigMethod{},
			}
		}
	}
	// What each file declares, in the scope of its imports.
	scopes := make([]*sigScope, len(files))
	for i, f := range files {
		sc := scan.fileScope(module+"/"+path.Dir(f.rel), f.file)
		scopes[i] = sc
		for _, decl := range f.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			switch {
			case ok && fn.Recv == nil:
				sc.pkg.funcs[fn.Name.Name] = sigDecl{rel: f.rel, name: fn.Name.Name, expr: fn.Type, scope: sc, key: sc.pkg.path + "." + fn.Name.Name}
			case ok:
				recv, _, _ := strings.Cut(funcName(fn), ".")
				sc.pkg.methods[recv] = append(sc.pkg.methods[recv], sigMethod{f.rel, fn, sc})
			}
		}
		forEachSpec(f.file, func(spec ast.Spec) {
			switch spec := spec.(type) {
			case *ast.TypeSpec:
				sc.pkg.types[spec.Name.Name] = sigDecl{
					rel: f.rel, name: spec.Name.Name, expr: spec.Type, scope: sc,
					key: sc.pkg.path + "." + spec.Name.Name, tparams: spec.TypeParams, alias: spec.Assign.IsValid(),
				}
			case *ast.ValueSpec:
				for j, name := range spec.Names {
					d := sigDecl{rel: f.rel, name: name.Name, expr: spec.Type, scope: sc, key: sc.pkg.path + "." + name.Name}
					if spec.Type == nil && len(spec.Values) == len(spec.Names) {
						d.value = spec.Values[j]
					}
					sc.pkg.values[name.Name] = d
				}
			}
		})
	}

	// The exported API of the packages a consumer can import.
	for i, f := range files {
		sc := scopes[i]
		if sc.pkg.internal {
			continue
		}
		for _, decl := range f.file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				scan.addDecl(f.rel, fn, sc, false, "")
			}
		}
		forEachSpec(f.file, func(spec ast.Spec) {
			switch spec := spec.(type) {
			case *ast.TypeSpec:
				if ast.IsExported(spec.Name.Name) {
					d := sc.pkg.types[spec.Name.Name]
					scan.at = f.rel + ":" + d.name
					if fn, fnScope := scan.funcType(withParams(sc, d.tparams), spec.Type); fn != nil {
						scan.record(f.rel+":"+d.name, fnScope, fn)
					}
					scan.addMembers(f.rel, d.name, d, map[string]bool{}, false)
				}
			case *ast.ValueSpec:
				for _, name := range spec.Names {
					if !ast.IsExported(name.Name) {
						continue
					}
					scan.at = f.rel + ":" + name.Name
					d := sc.pkg.values[name.Name]
					if fn, fnScope := scan.declFuncType(d, 0); fn != nil {
						scan.add(f.rel, name.Name, fnScope, fn)
					} else {
						scan.reachValue(d)
					}
				}
			}
		})
	}
	// The exported methods of unexported types an exported signature hands out,
	// until no new type is reached.
	for done := map[string]bool{}; ; {
		var next []sigDecl
		for key, d := range scan.reached {
			if !done[key] {
				done[key] = true
				next = append(next, d)
			}
		}
		if len(next) == 0 {
			break
		}
		sort.Slice(next, func(i, j int) bool { return next[i].key < next[j].key })
		for _, d := range next {
			scan.addMembers(d.rel, d.name, d, map[string]bool{}, true)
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

// modulePath reads the module path from a go.mod file.
func modulePath(gomod string) (string, error) {
	data, err := os.ReadFile(gomod)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`), nil
		}
	}
	return "", fmt.Errorf("%s: no module line", gomod)
}

// forEachSpec visits every package-level type, variable and constant spec.
func forEachSpec(file *ast.File, visit func(ast.Spec)) {
	for _, decl := range file.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range gen.Specs {
				visit(spec)
			}
		}
	}
}

// signatureScan records the strings in the signatures of a module's exported
// API. It resolves names as the compiler does, through each file's imports, and
// reads the module's own packages; a package outside the module is not read.
type signatureScan struct {
	module   string
	pkgs     map[string]*sigPackage // import path -> package
	found    map[string]int
	problems map[string]bool
	reached  map[string]sigDecl // unexported types an exported signature uses
	at       string             // the declaration being scanned, for problems
}

// sigPackage is what one of the module's packages declares.
type sigPackage struct {
	path, name string
	internal   bool
	types      map[string]sigDecl
	funcs      map[string]sigDecl // expr is the *ast.FuncType
	values     map[string]sigDecl // expr is the type, or value the initializer
	methods    map[string][]sigMethod
}

// sigDecl is a package-level declaration and the scope its names resolve in.
type sigDecl struct {
	rel, name, key string
	expr, value    ast.Expr
	scope          *sigScope
	tparams        *ast.FieldList
	alias          bool // type A = B
}

// sigMethod is a method declaration.
type sigMethod struct {
	rel   string
	decl  *ast.FuncDecl
	scope *sigScope
}

// sigScope resolves the names of one file, or of a generic declaration in it.
type sigScope struct {
	pkg     *sigPackage
	imports map[string]string // name -> import path
	dots    []string          // dot-imported paths
	tparams map[string]ast.Expr
	parent  *sigScope
}

var (
	builtinTypes = map[string]bool{
		"any": true, "bool": true, "byte": true, "comparable": true, "complex64": true, "complex128": true,
		"error": true, "float32": true, "float64": true, "int": true, "int8": true, "int16": true,
		"int32": true, "int64": true, "rune": true, "string": true, "uint": true, "uint8": true,
		"uint16": true, "uint32": true, "uint64": true, "uintptr": true,
	}
	builtinValues = map[string]bool{
		"nil": true, "true": true, "false": true, "iota": true, "append": true, "cap": true, "clear": true,
		"close": true, "complex": true, "copy": true, "delete": true, "imag": true, "len": true, "make": true,
		"max": true, "min": true, "new": true, "panic": true, "print": true, "println": true, "real": true,
		"recover": true,
	}
	majorVersionPattern = regexp.MustCompile(`^v[0-9]+$`)
)

// fileScope returns the scope of file, in the package with import path dir.
func (s *signatureScan) fileScope(dir string, file *ast.File) *sigScope {
	sc := &sigScope{pkg: s.pkgs[dir], imports: map[string]string{}}
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, "`\"")
		switch {
		case imp.Name == nil:
			if pkg := s.pkgs[p]; pkg != nil {
				sc.imports[pkg.name] = p
			} else {
				sc.imports[defaultImportName(p)] = p
			}
		case imp.Name.Name == ".":
			sc.dots = append(sc.dots, p)
		case imp.Name.Name != "_":
			sc.imports[imp.Name.Name] = p
		}
	}
	return sc
}

// defaultImportName guesses the name of a package outside the module from its
// path, as its package clause usually reads: example.com/go-x/v2 is x.
func defaultImportName(p string) string {
	parts := strings.Split(p, "/")
	name := parts[len(parts)-1]
	if len(parts) > 1 && majorVersionPattern.MatchString(name) {
		name = parts[len(parts)-2]
	}
	if i := strings.Index(name, ".v"); i > 0 {
		name = name[:i]
	}
	return strings.ReplaceAll(strings.TrimPrefix(name, "go-"), "-", "")
}

// inModule reports whether the import path p is a package of the module.
func (s *signatureScan) inModule(p string) bool {
	return strings.HasPrefix(p+"/", s.module+"/")
}

// withParams returns sc with the type parameters params in scope.
func withParams(sc *sigScope, params *ast.FieldList) *sigScope {
	if params == nil || len(params.List) == 0 {
		return sc
	}
	child := &sigScope{pkg: sc.pkg, imports: sc.imports, dots: sc.dots, tparams: map[string]ast.Expr{}, parent: sc}
	for _, field := range params.List {
		for _, name := range field.Names {
			child.tparams[name.Name] = field.Type
		}
	}
	return child
}

// problem records that expr cannot be resolved where it is written.
func (s *signatureScan) problem(expr ast.Expr, why string) {
	s.problems[fmt.Sprintf("%s: %s: %s", s.at, types.ExprString(expr), why)] = true
}

// lookupType resolves the type name expr. It returns the declaration when the
// type is the module's, a zero declaration with ok when it is predeclared or
// outside the module, and records a problem when it cannot be resolved.
func (s *signatureScan) lookupType(sc *sigScope, expr ast.Expr) (d sigDecl, ok bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		for p := sc; p != nil; p = p.parent {
			if c, ok := p.tparams[e.Name]; ok {
				return sigDecl{expr: c, scope: p, key: fmt.Sprintf("%p.%s", p, e.Name)}, true
			}
		}
		if d, ok := sc.pkg.types[e.Name]; ok {
			return d, true
		}
		if builtinTypes[e.Name] {
			return sigDecl{}, true
		}
		for _, p := range sc.dots {
			pkg := s.pkgs[p]
			if pkg == nil {
				s.problem(expr, fmt.Sprintf("may come from the dot import %q, which the scan does not read", p))
				return sigDecl{}, false
			}
			if d, ok := pkg.types[e.Name]; ok {
				return d, true
			}
		}
		s.problem(expr, "no such type")
		return sigDecl{}, false
	case *ast.SelectorExpr:
		q, ok := e.X.(*ast.Ident)
		if !ok {
			break
		}
		p, ok := sc.imports[q.Name]
		if !ok {
			s.problem(expr, "no import is named "+q.Name)
			return sigDecl{}, false
		}
		if !s.inModule(p) {
			return sigDecl{}, true
		}
		pkg := s.pkgs[p]
		if pkg == nil {
			s.problem(expr, fmt.Sprintf("no package %q in the module", p))
			return sigDecl{}, false
		}
		if d, ok := pkg.types[e.Sel.Name]; ok {
			return d, true
		}
		s.problem(expr, fmt.Sprintf("no such type in %q", p))
		return sigDecl{}, false
	}
	s.problem(expr, "not a type name")
	return sigDecl{}, false
}

// lookupValue resolves a package-level function, variable or constant name.
func (s *signatureScan) lookupValue(sc *sigScope, expr ast.Expr) (sigDecl, bool) {
	find := func(pkg *sigPackage, name string) (sigDecl, bool) {
		if d, ok := pkg.funcs[name]; ok {
			return d, true
		}
		d, ok := pkg.values[name]
		return d, ok
	}
	switch e := expr.(type) {
	case *ast.Ident:
		if d, ok := find(sc.pkg, e.Name); ok {
			return d, true
		}
		for _, p := range sc.dots {
			if pkg := s.pkgs[p]; pkg != nil {
				if d, ok := find(pkg, e.Name); ok {
					return d, true
				}
			} else {
				return sigDecl{}, false // the dot import outside the module
			}
		}
		if !builtinValues[e.Name] && !s.namesType(sc, e) {
			s.problem(expr, "no such value")
		}
	case *ast.SelectorExpr:
		q, ok := e.X.(*ast.Ident)
		if !ok {
			return sigDecl{}, false
		}
		p, ok := sc.imports[q.Name]
		if !ok || !s.inModule(p) {
			return sigDecl{}, false // a field or method, or outside the module
		}
		if pkg := s.pkgs[p]; pkg != nil {
			if d, ok := find(pkg, e.Sel.Name); ok {
				return d, true
			}
			if _, ok := pkg.types[e.Sel.Name]; ok {
				return sigDecl{}, false
			}
		}
		s.problem(expr, fmt.Sprintf("no such value in %q", p))
	}
	return sigDecl{}, false
}

// namesType reports, without recording a problem, whether expr names a type.
func (s *signatureScan) namesType(sc *sigScope, expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return s.namesType(sc, e.X)
	case *ast.FuncType, *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.InterfaceType, *ast.StructType:
		return true
	case *ast.Ident:
		for p := sc; p != nil; p = p.parent {
			if _, ok := p.tparams[e.Name]; ok {
				return true
			}
		}
		if _, ok := sc.pkg.types[e.Name]; ok || builtinTypes[e.Name] {
			return true
		}
		for _, p := range sc.dots {
			if pkg := s.pkgs[p]; pkg != nil {
				if _, ok := pkg.types[e.Name]; ok {
					return true
				}
			}
		}
	case *ast.SelectorExpr:
		if q, ok := e.X.(*ast.Ident); ok {
			if pkg := s.pkgs[sc.imports[q.Name]]; pkg != nil {
				_, ok := pkg.types[e.Sel.Name]
				return ok
			}
		}
	}
	return false
}

// addDecl records a function or method declaration, under as when it is set. A
// method of an unexported type is recorded only when reached is set: the type is
// handed out, or embedded in one that is.
func (s *signatureScan) addDecl(rel string, fn *ast.FuncDecl, sc *sigScope, reached bool, as string) {
	name := funcName(fn)
	if as == "" {
		as = rel + ":" + name
	}
	s.at = as
	if fn.Recv == nil {
		s.add(rel, name, withParams(sc, fn.Type.TypeParams), fn.Type)
		return
	}
	recv, _, _ := strings.Cut(name, ".")
	d, ok := sc.pkg.types[recv]
	if !ok || recv == name {
		s.problem(fn.Recv.List[0].Type, "the receiver is not a type of the package")
		return
	}
	if !ast.IsExported(fn.Name.Name) || (!reached && !ast.IsExported(recv)) {
		return
	}
	// The receiver's type parameters, under the names the receiver gives them.
	msc := sc
	if d.tparams != nil {
		var names []*ast.Ident
		switch g := typeArgs(fn.Recv.List[0].Type).(type) {
		case *ast.IndexExpr:
			names = append(names, identOf(g.Index))
		case *ast.IndexListExpr:
			for _, x := range g.Indices {
				names = append(names, identOf(x))
			}
		}
		var params []*ast.Field
		i := 0
		for _, field := range d.tparams.List {
			for range field.Names {
				if i < len(names) {
					params = append(params, &ast.Field{Names: []*ast.Ident{names[i]}, Type: field.Type})
				}
				i++
			}
		}
		msc = withParams(sc, &ast.FieldList{List: params})
	}
	s.record(as, msc, fn.Type)
}

// typeArgs strips the pointer from a receiver type.
func typeArgs(expr ast.Expr) ast.Expr {
	if star, ok := expr.(*ast.StarExpr); ok {
		return star.X
	}
	return expr
}

// identOf returns expr as an identifier, or the blank one.
func identOf(expr ast.Expr) *ast.Ident {
	if id, ok := expr.(*ast.Ident); ok {
		return id
	}
	return ast.NewIdent("_")
}

// addMembers records, under name, the methods a type adds to the API: an
// interface's, those promoted from an embedded type that is not recorded under
// its own name, and, when methods is set, the type's declared ones.
func (s *signatureScan) addMembers(rel, name string, d sigDecl, seen map[string]bool, methods bool) {
	if d.scope == nil || seen[d.key] {
		return
	}
	seen[d.key] = true
	s.at = rel + ":" + name
	sc := withParams(d.scope, d.tparams)
	switch typ := d.expr.(type) {
	case *ast.InterfaceType:
		for _, m := range typ.Methods.List {
			if fn, ok := m.Type.(*ast.FuncType); ok && len(m.Names) == 1 {
				if ast.IsExported(m.Names[0].Name) {
					s.record(rel+":"+name+"."+m.Names[0].Name, sc, fn)
				}
				continue
			}
			s.promote(rel, name, sc, m.Type, seen)
		}
	case *ast.StructType:
		for _, field := range typ.Fields.List {
			if len(field.Names) == 0 {
				s.promote(rel, name, sc, field.Type, seen)
			}
		}
	case *ast.Ident, *ast.SelectorExpr, *ast.ParenExpr, *ast.IndexExpr, *ast.IndexListExpr:
		// A type defined from another keeps its interface's methods and its
		// struct's promoted ones; an alias keeps the declared ones too.
		if td, ok := s.lookupType(sc, typeName(typ)); ok && td.expr != nil && !s.covered(td) {
			s.addMembers(rel, name, td, seen, d.alias)
		}
	}
	if !methods {
		return
	}
	for _, m := range d.scope.pkg.methods[d.name] {
		if !ast.IsExported(m.decl.Name.Name) {
			continue
		}
		as := ""
		if name != d.name || rel != d.rel {
			as = rel + ":" + name + "." + m.decl.Name.Name
		}
		s.addDecl(m.rel, m.decl, m.scope, true, as)
		s.at = rel + ":" + name
	}
}

// typeName strips the parentheses, pointer and instantiation from a named type.
func typeName(expr ast.Expr) ast.Expr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		default:
			return expr
		}
	}
}

// covered reports whether a type is recorded under its own name: it is
// exported, in a package a consumer can import.
func (s *signatureScan) covered(d sigDecl) bool {
	return ast.IsExported(d.name) && !d.scope.pkg.internal
}

// reach notes an unexported type that an exported signature uses: a consumer
// can call its exported methods.
func (s *signatureScan) reach(d sigDecl) {
	if d.name != "" && d.scope != nil && !s.covered(d) {
		s.reached[d.key] = d
	}
}

// reachValue notes the type of an exported variable that is not a function.
func (s *signatureScan) reachValue(d sigDecl) {
	expr := d.expr
	if expr == nil {
		expr = d.value
		if u, ok := expr.(*ast.UnaryExpr); ok {
			expr = u.X
		}
		lit, ok := expr.(*ast.CompositeLit)
		if !ok || lit.Type == nil {
			return
		}
		expr = lit.Type
	}
	s.hasString(d.scope, expr, map[string]bool{})
}

// promote records the methods an embedded type promotes into name. An exported
// embedded type is recorded under its own name instead.
func (s *signatureScan) promote(rel, name string, sc *sigScope, expr ast.Expr, seen map[string]bool) {
	switch expr.(type) {
	case *ast.UnaryExpr, *ast.BinaryExpr: // a constraint's type set
		return
	}
	d, ok := s.lookupType(sc, typeName(expr))
	if !ok || d.expr == nil || s.covered(d) {
		return
	}
	s.addMembers(rel, name, d, seen, true)
}

// add records the strings fn takes or returns, if every part of name is
// exported.
func (s *signatureScan) add(rel, name string, sc *sigScope, fn *ast.FuncType) {
	for _, part := range strings.Split(name, ".") {
		if !ast.IsExported(part) {
			return
		}
	}
	s.record(rel+":"+name, sc, fn)
}

// record records the strings in fn's parameters and results under function.
func (s *signatureScan) record(function string, sc *sigScope, fn *ast.FuncType) {
	s.addFunc(function, "", sc, fn, map[token.Pos]bool{})
}

// addFunc records the strings in fn's parameters and results, each under
// prefix and its name.
func (s *signatureScan) addFunc(function, prefix string, sc *sigScope, fn *ast.FuncType, seen map[token.Pos]bool) {
	s.addFields(function, prefix, "param", sc, fn.Params, seen)
	s.addFields(function, prefix, "result", sc, fn.Results, seen)
}

// addFields records each string in fields under its name, or under its kind and
// position when it has none. A callback is not recorded as a whole: each string
// it takes or returns is, as "callback.name", so that a string added to a
// reviewed callback is new.
func (s *signatureScan) addFields(function, prefix, kind string, sc *sigScope, fields *ast.FieldList, seen map[token.Pos]bool) {
	if fields == nil {
		return
	}
	position := 0
	for _, field := range fields.List {
		names := field.Names
		if len(names) == 0 {
			names = []*ast.Ident{ast.NewIdent("_")}
		}
		for _, name := range names {
			position++
			value := name.Name
			if value == "_" {
				value = fmt.Sprintf("%s%d", kind, position)
			}
			if fn, fnScope := s.funcType(sc, field.Type); fn != nil {
				if !seen[fn.Pos()] { // a recursive function type
					seen[fn.Pos()] = true
					s.addFunc(function, prefix+value+".", fnScope, fn, seen)
					delete(seen, fn.Pos())
				}
				continue
			}
			if s.hasString(sc, field.Type, map[string]bool{}) {
				s.found[function+" "+prefix+value]++
			}
		}
	}
}

// funcType returns the signature expr denotes when it is a function type, a
// literal or one of the module's named types, and the scope its names resolve
// in.
func (s *signatureScan) funcType(sc *sigScope, expr ast.Expr) (*ast.FuncType, *sigScope) {
	for range 16 { // a chain of named types; a cycle is not a function type
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
			continue
		case *ast.FuncType:
			return e, sc
		case *ast.IndexExpr: // an instantiation: its constraint's, not its argument's
			expr = e.X
			continue
		case *ast.IndexListExpr:
			expr = e.X
			continue
		case *ast.Ident, *ast.SelectorExpr:
			d, ok := s.lookupType(sc, e)
			if !ok || d.expr == nil {
				return nil, nil
			}
			s.reach(d)
			sc, expr = withParams(d.scope, d.tparams), d.expr
			continue
		}
		return nil, nil
	}
	return nil, nil
}

// declFuncType returns the signature of a package-level function, or of a
// variable whose type or initializer is a function.
func (s *signatureScan) declFuncType(d sigDecl, depth int) (*ast.FuncType, *sigScope) {
	switch {
	case d.scope == nil || depth > 16:
		return nil, nil
	case d.expr != nil:
		if fn, ok := d.expr.(*ast.FuncType); ok && d.scope.pkg.funcs[d.name].key == d.key {
			return fn, withParams(d.scope, fn.TypeParams)
		}
		return s.funcType(d.scope, d.expr)
	case d.value != nil:
		return s.valueFuncType(d.scope, d.value, depth+1)
	}
	return nil, nil
}

// valueFuncType returns the signature of an initializer that is a function
// value: a literal, a function or function variable of the module, a conversion
// to a function type, or a call of a function whose one result is a function.
func (s *signatureScan) valueFuncType(sc *sigScope, value ast.Expr, depth int) (*ast.FuncType, *sigScope) {
	switch v := value.(type) {
	case *ast.ParenExpr:
		return s.valueFuncType(sc, v.X, depth)
	case *ast.FuncLit:
		return v.Type, sc
	case *ast.Ident, *ast.SelectorExpr:
		if d, ok := s.lookupValue(sc, v); ok {
			return s.declFuncType(d, depth+1)
		}
	case *ast.CallExpr:
		if s.namesType(sc, v.Fun) {
			return s.funcType(sc, v.Fun) // a conversion
		}
		if called, calledScope := s.valueFuncType(sc, v.Fun, depth+1); called != nil &&
			called.Results != nil && len(called.Results.List) == 1 && len(called.Results.List[0].Names) <= 1 {
			return s.funcType(calledScope, called.Results.List[0].Type)
		}
	}
	return nil, nil
}

// hasString reports whether expr is or is built from string. It follows the
// module's named types, except into structs and interfaces, and resolves every
// name it meets, so that one it cannot resolve is a problem, not a skip.
func (s *signatureScan) hasString(sc *sigScope, expr ast.Expr, seen map[string]bool) bool {
	some := func(exprs ...ast.Expr) bool {
		found := false
		for _, x := range exprs {
			if s.hasString(sc, x, seen) {
				found = true
			}
		}
		return found
	}
	fieldTypes := func(lists ...*ast.FieldList) []ast.Expr {
		var exprs []ast.Expr
		for _, list := range lists {
			if list != nil {
				for _, field := range list.List {
					exprs = append(exprs, field.Type)
				}
			}
		}
		return exprs
	}

	switch e := expr.(type) {
	case nil:
		return false
	case *ast.Ident, *ast.SelectorExpr:
		if id, ok := e.(*ast.Ident); ok && id.Name == "string" {
			return true
		}
		d, ok := s.lookupType(sc, e)
		if !ok || d.expr == nil || seen[d.key] {
			return false
		}
		seen[d.key] = true
		switch d.expr.(type) {
		case *ast.StructType, *ast.InterfaceType:
			if d.name != "" { // a named struct or interface, not a constraint
				s.reach(d)
				return false
			}
		}
		s.reach(d)
		return s.hasString(withParams(d.scope, d.tparams), d.expr, seen)
	case *ast.ParenExpr:
		return some(e.X)
	case *ast.StarExpr:
		return some(e.X)
	case *ast.UnaryExpr: // ~T in a constraint
		return some(e.X)
	case *ast.BinaryExpr: // A | B in a constraint
		return some(e.X, e.Y)
	case *ast.ArrayType: // not its length
		return some(e.Elt)
	case *ast.Ellipsis:
		return some(e.Elt)
	case *ast.MapType:
		return some(e.Key, e.Value)
	case *ast.ChanType:
		return some(e.Value)
	case *ast.IndexExpr:
		return some(e.X, e.Index)
	case *ast.IndexListExpr:
		return some(append([]ast.Expr{e.X}, e.Indices...)...)
	case *ast.FuncType:
		return some(fieldTypes(e.TypeParams, e.Params, e.Results)...)
	case *ast.StructType:
		return some(fieldTypes(e.Fields)...)
	case *ast.InterfaceType:
		return some(fieldTypes(e.Methods)...)
	}
	s.problem(expr, "not a type the scan can read")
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
