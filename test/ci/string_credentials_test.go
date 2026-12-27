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
// interfaces, exported function types, and exported variables of function type.
// A string counts wherever it is in the parameter's or result's type: a named
// string type, a slice, a map, a callback. The fields of a struct do not.
// Packages under internal/ cannot be imported by a consumer and are left out.

import (
	"bufio"
	"fmt"
	"go/ast"
	"os"
	"path"
	"path/filepath"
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
	root := filepath.Join(t.TempDir(), "pkg")
	for name, src := range map[string]string{
		"a/a.go": `package a

import "example.com/m/pkg/b"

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
	} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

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
	want["pkg/b/b.go:Handler user"] = 1
	want["pkg/b/b.go:Fn pin"] = 1
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Fatalf("scanner found the wrong strings:\n%s", diff)
	}
}

// collectStringSignatures returns "path:function value" for every string that
// the exported API under root takes or returns.
func collectStringSignatures(root string) (map[string]int, error) {
	files := map[string]*ast.File{}
	types := map[string]ast.Expr{}      // "package.Type" -> its definition
	funcs := map[string]*ast.FuncType{} // "package.Func" -> its signature
	err := walkGoFiles(root, func(rel string, file *ast.File) {
		if strings.Contains("/"+rel, "/internal/") {
			return
		}
		files[rel] = file
		pkg := path.Base(path.Dir(rel))
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				funcs[pkg+"."+fn.Name.Name] = fn.Type
			}
		}
		forEachSpec(file, func(spec ast.Spec) {
			if ts, ok := spec.(*ast.TypeSpec); ok {
				types[pkg+"."+ts.Name.Name] = ts.Type
			}
		})
	})
	if err != nil {
		return nil, err
	}

	found := map[string]int{}
	for rel, file := range files {
		pkg := path.Base(path.Dir(rel))
		scan := signatureScan{types: types, funcs: funcs, found: found}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				scan.add(rel, funcName(fn), pkg, fn.Type)
			}
		}
		forEachSpec(file, func(spec ast.Spec) {
			switch spec := spec.(type) {
			case *ast.TypeSpec:
				switch typ := spec.Type.(type) {
				case *ast.FuncType:
					scan.add(rel, spec.Name.Name, pkg, typ)
				case *ast.InterfaceType:
					for _, m := range typ.Methods.List {
						if fn, ok := m.Type.(*ast.FuncType); ok {
							scan.add(rel, spec.Name.Name+"."+m.Names[0].Name, pkg, fn)
						}
					}
				}
			case *ast.ValueSpec:
				for i, name := range spec.Names {
					var fn *ast.FuncType
					fnPkg := pkg
					switch {
					case spec.Type != nil:
						fn, fnPkg = scan.funcType(pkg, spec.Type)
					case i < len(spec.Values):
						fn, fnPkg = scan.valueFuncType(pkg, spec.Values[i])
					}
					if fn != nil {
						scan.add(rel, name.Name, fnPkg, fn)
					}
				}
			}
		})
	}
	return found, nil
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

// signatureScan records the strings in the signatures of the module.
type signatureScan struct {
	types map[string]ast.Expr
	funcs map[string]*ast.FuncType
	found map[string]int
}

// add records the strings fn, written in package pkg, takes or returns, if
// every part of name is exported.
func (s signatureScan) add(rel, name, pkg string, fn *ast.FuncType) {
	for _, part := range strings.Split(name, ".") {
		if !ast.IsExported(part) {
			return
		}
	}
	s.addFunc(rel+":"+name, "", pkg, fn, map[string]bool{})
}

// addFunc records the strings in fn's parameters and results, each under
// prefix and its name.
func (s signatureScan) addFunc(function, prefix, pkg string, fn *ast.FuncType, seen map[string]bool) {
	s.addFields(function, prefix, "param", pkg, fn.Params, seen)
	s.addFields(function, prefix, "result", pkg, fn.Results, seen)
}

// addFields records each string in fields under its name, or under its kind and
// position when it has none. A callback is not recorded as a whole: each string
// it takes or returns is, as "callback.name", so that a string added to a
// reviewed callback is new.
func (s signatureScan) addFields(function, prefix, kind, pkg string, fields *ast.FieldList, seen map[string]bool) {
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
			if fn, fnPkg := s.funcType(pkg, field.Type); fn != nil {
				key := fnPkg + "." + fmt.Sprint(fn.Pos())
				if !seen[key] { // a recursive function type
					seen[key] = true
					s.addFunc(function, prefix+value+".", fnPkg, fn, seen)
					delete(seen, key)
				}
				continue
			}
			if s.hasString(pkg, field.Type, map[string]bool{}) {
				s.found[function+" "+prefix+value]++
			}
		}
	}
}

// funcType returns the signature expr denotes when it is a function type, a
// literal or one of the module's named types, and the package its names are
// written in.
func (s signatureScan) funcType(pkg string, expr ast.Expr) (*ast.FuncType, string) {
	for range 16 { // a chain of named types; a cycle is not a function type
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
			continue
		case *ast.FuncType:
			return e, pkg
		case *ast.Ident:
			def, ok := s.types[pkg+"."+e.Name]
			if !ok {
				return nil, ""
			}
			expr = def
			continue
		case *ast.SelectorExpr:
			q, ok := e.X.(*ast.Ident)
			if !ok {
				return nil, ""
			}
			def, ok := s.types[q.Name+"."+e.Sel.Name]
			if !ok {
				return nil, ""
			}
			pkg, expr = q.Name, def
			continue
		}
		return nil, ""
	}
	return nil, ""
}

// valueFuncType returns the signature of a variable's initializer when it is a
// function value: a literal, one of the module's functions, a conversion to a
// function type, or a call of a function whose one result is a function.
func (s signatureScan) valueFuncType(pkg string, value ast.Expr) (*ast.FuncType, string) {
	switch v := value.(type) {
	case *ast.ParenExpr:
		return s.valueFuncType(pkg, v.X)
	case *ast.FuncLit:
		return v.Type, pkg
	case *ast.Ident:
		if fn, ok := s.funcs[pkg+"."+v.Name]; ok {
			return fn, pkg
		}
	case *ast.SelectorExpr:
		if q, ok := v.X.(*ast.Ident); ok {
			if fn, ok := s.funcs[q.Name+"."+v.Sel.Name]; ok {
				return fn, q.Name
			}
		}
	case *ast.CallExpr:
		if fn, fnPkg := s.funcType(pkg, v.Fun); fn != nil {
			return fn, fnPkg // a conversion
		}
		if called, calledPkg := s.valueFuncType(pkg, v.Fun); called != nil &&
			called.Results != nil && len(called.Results.List) == 1 && len(called.Results.List[0].Names) <= 1 {
			return s.funcType(calledPkg, called.Results.List[0].Type)
		}
	}
	return nil, ""
}

// hasString reports whether expr, written in package pkg, is or is built from
// string. It follows the module's named types, except into structs and
// interfaces.
func (s signatureScan) hasString(pkg string, expr ast.Expr, seen map[string]bool) bool {
	named := func(pkg, name string) bool {
		key := pkg + "." + name
		def, ok := s.types[key]
		if !ok || seen[key] {
			return false
		}
		seen[key] = true
		switch def.(type) {
		case *ast.StructType, *ast.InterfaceType:
			return false
		}
		return s.hasString(pkg, def, seen)
	}

	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if q, ok := n.X.(*ast.Ident); ok && named(q.Name, n.Sel.Name) {
				found = true
			}
			return false
		case *ast.Field: // a callback's parameter: its type, not its name
			if s.hasString(pkg, n.Type, seen) {
				found = true
			}
			return false
		case *ast.Ident:
			if n.Name == "string" || named(pkg, n.Name) {
				found = true
			}
		}
		return !found
	})
	return found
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
