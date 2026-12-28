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
// exported signature takes or hands out, and the methods of an instantiated
// generic type with its type arguments substituted. A string counts wherever it
// is in the parameter's or result's type: a named string type, a slice, a map, a
// callback. The fields of a struct do not: exported struct fields are not
// scanned. Packages under internal/ cannot be imported by a consumer: their
// types are read, their API is not listed.
//
// Each entry names its type: "path:function value type". A change of type, also
// deep inside a map or a callback, is a new entry, and the reviewed one is stale:
// both fail until a reviewer looks again. A named type of the module built from
// string has its own entry, "path:Name type underlying", and so has an alias of
// the module, "path:Name type right-hand side", generic or naming another alias,
// so a change behind a name, at any depth, fails too.
//
// The packages are type-checked with go/types, from source, once for each build
// in scanBuilds (cgo on, cgo on with the pkcs11 tag, cgo off), and the entries
// of the builds are taken together. A non-test file under pkg/ that no scanned
// build compiles, for another platform or another tag, fails the scan. cgo is
// not run, so no C toolchain or header is needed. Names resolve as the
// compiler resolves them: imports by path, aliases, instantiations, method values and method
// expressions. A type error under pkg/, or a type the scan cannot classify,
// fails it.
//
// The scope is the API this module declares. A dependency's types are its own
// API: the methods of a dependency's interface or named type, and the signature
// of its named function type, are not listed. The dependency type is named in
// the entry of the value that uses it, "path:function value dep.Type", whenever
// it is built from string (its methods do not count), so a change of type is a
// new entry; a function that only returns a dependency's interface has none.
// The types this module declares, exported or not, that its API reaches are in
// scope, also through a dependency's generic type, a named function type or an
// alias.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const stringSignatures = "testdata/string-signatures.allow"

// stringCredential is one reviewed string credential of the exported API.
type stringCredential struct {
	function string // path:function
	value    string // param<n> or result<n>, with "=name" when it has one
	typ      string // its type, as the scan writes it
	residue  string // its row in the residue register
	reason   string
}

// stringCredentials are the credentials that cross the exported API as a
// string.
var stringCredentials = []stringCredential{
	{
		"pkg/otp/seed.go:DecodeSeed", "param1=encoded", "string", "R7",
		"a stored base32 seed reaches the consumer as text",
	},
	{
		"pkg/otp/seed.go:EncodeSecret", "result1", "string", "R8",
		"enrollment stores the seed as base32 text",
	},
	{
		"pkg/otp/authenticator.go:Authenticator.Generate", "result1", "string", "R8",
		"a one-time code is handed out to be typed or sent",
	},
	{
		"pkg/otp/authenticator.go:Authenticator.ProvisioningURI", "result1", "string", "R8",
		"a QR code is rendered from an otpauth:// URI that holds the seed",
	},
	{
		"pkg/ldap/authenticator.go:ldapConn.Bind", "param2=password", "string", "R1",
		"the string lent to go-ldap's Bind; WithDialContext takes the interface as a test seam",
	},
	{
		"pkg/oauth/authenticator.go:Authenticator.ExchangeAuthorizationCode", "param2=code", "string", "R7",
		"net/http has already parsed the redirect's query into strings",
	},
	{
		"pkg/oauth/pkce.go:Authenticator.ExchangeAuthorizationCodePKCE", "param2=code", "string", "R7",
		"net/http has already parsed the redirect's query into strings",
	},
}

func TestStringCredentialList(t *testing.T) {
	got, err := collectStringSignatures(filepath.Join(repoRoot, "pkg"))
	if err != nil {
		t.Fatalf("scan pkg/: %v", err)
	}

	allowed := readStringSignatures(t, filepath.Join(repoRoot, "test", "ci", stringSignatures))
	for _, problem := range credentialListProblems(stringCredentials, allowed, got) {
		t.Error(problem)
	}
}

// credentialListProblems compares the strings the scan found with the reviewed
// credentials and the reviewed strings that are not credentials. A credential's
// reason is free text: only its presence is checked.
func credentialListProblems(credentials []stringCredential, allowed, got map[string]int) []string {
	var problems []string
	want := maps.Clone(allowed)
	for _, c := range credentials {
		if c.reason == "" || c.typ == "" || !registerIDPattern.MatchString(c.residue) {
			problems = append(problems, fmt.Sprintf("stringCredentials: %s %s: a string credential needs a type, a reason and a residue ID", c.function, c.value))
		}
		key := c.function + " " + c.value + " " + c.typ
		if want[key] != 0 {
			problems = append(problems, fmt.Sprintf("stringCredentials: %s is listed twice, or as a credential and in %s", key, stringSignatures))
		}
		want[key]++
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		problems = append(problems, fmt.Sprintf("the strings in the exported API of pkg/ differ from the reviewed lists.\n"+
			"A new credential belongs in an enclave.ByteAccess. If it has to be a string, add it to\n"+
			"stringCredentials with a row in %s;\n"+
			"a string that is not a credential goes in %s.\n%s", residueRegister, stringSignatures, diff))
	}
	return problems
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
		"Callback param1=otp string",
		"Converted(pkg/a.Callback) param1=otp string",
		"Dial param1=dial.param3=addr string",
		"Dial param1=dial.param2=network string",
		"Hook param1=pin string",
		"Iface.Do param1=token string",
		"Imported param1=pin string",
		"Inferred param3=password string",
		"Inferred param2=user string",
		"Login param3=password string",
		"Login param2=user string",
		"Named result1=code string",
		"Named2(pkg/a.Callback) param1=otp string",
		"Nested param2=cb.param1 string",
		"Nested param1=m map[string]int",
		"Nested param3=v ...string",
		"Other param1=p pkg/b.PIN",
		"Register param1=cb(pkg/a.Callback).param1=otp string",
		"Remote(pkg/b.Handler) param1=user string",
		"Reveal result1 string",
		"Secret type string",
		"Secrets type []pkg/a.Secret",
		"T.Method param1=s pkg/a.Secrets",
		"Typed param1=pin string",
		"Unnamed param2 string",
	} {
		want["pkg/a/a.go:"+key] = 1
	}
	for _, key := range []string{
		"Fn param1=pin string",
		"Handler param1=user string",
		"PIN type string",
	} {
		want["pkg/b/b.go:"+key] = 1
	}
	for _, key := range []string{
		"Aliased param1=p pkg/b.PIN",
		"AliasedCallback param1=h(pkg/b.Handler).param1=user string",
		"AliasedInferred param1=pin string",
		"Dotted param1=t pkg/d.Token",
		"DottedCallback param1=cb(pkg/d.Hook).param1=secret string",
		"DottedInferred param1=code string",
		"DottedNamed(pkg/d.Hook) param1=secret string",
		"Indirect(pkg/d.Hook) param1=secret string",
		"SameBase param1=k pkg/x/b.Key",
	} {
		want["pkg/c/c.go:"+key] = 1
	}
	for _, key := range []string{
		"DFn param1=code string",
		"Hook param1=secret string",
		"Token type string",
	} {
		want["pkg/d/d.go:"+key] = 1
	}
	for _, key := range []string{
		"Client.Login param1=password string",
		"Session.Verify param1=pin string",
		"impl.Unlock param1=code string",
	} {
		want["pkg/e/e.go:"+key] = 1
	}
	for _, key := range []string{
		"Login param2=password string",
		"Login param1=user string",
		"LoginExpr param3=password string",
		"LoginExpr param2=user string",
		"Register param1=cb(pkg/f.Hook[string]).param1 string",
		"client.Login param2=password string",
		"client.Login param1=user string",
	} {
		want["pkg/f/f.go:"+key] = 1
	}
	for _, key := range []string{
		"Key type string",
	} {
		want["pkg/x/b/b.go:"+key] = 1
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

// TestStringCredentialScannerTypes holds that an entry follows its type: a
// string added anywhere inside a reviewed parameter changes the entry, and the
// type arguments of a reached generic type reach its methods.
func TestStringCredentialScannerTypes(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	// A reviewed map of strings becomes a map of callbacks that take a password.
	before := scan("package g\n\nfunc BuildAuthURL(additionalParams map[string]string) {}\n")
	after := scan("package g\n\nfunc BuildAuthURL(additionalParams map[string]func(password string) string) {}\n")
	if diffSiteCounts(before, after) == "" {
		t.Errorf("a callback added inside a reviewed map left the entries unchanged: %v", after)
	}

	got := scan(`package g

import "strings"

type client[T any] struct{}

func (c *client[T]) Set(value T) {}

func New() *client[string] { return nil }

type Box[T any] struct{}

func (b *Box[T]) Put(value T) {}

type Strings = Box[string]

type Outer struct{ Box[[]string] }

type Wrapped struct{ *strings.Builder }

type Secret string

func Keep(s Secret) {}
`)
	for _, want := range []string{
		"pkg/g/g.go:client[string].Set param1=value string",
		"pkg/g/g.go:Strings.Put(pkg/g.Box[string]) param1=value string",
		"pkg/g/g.go:Outer.Put(pkg/g.Box[[]string]) param1=value []string",
		"pkg/g/g.go:Wrapped.WriteString param1=s string",
		"pkg/g/g.go:Wrapped.String result1 string",
		"pkg/g/g.go:Keep param1=s pkg/g.Secret",
		"pkg/g/g.go:Secret type string",
	} {
		if got[want] != 1 {
			t.Errorf("missing %q in %v", want, got)
		}
	}

	// A named type of the module changes behind its name: its definition is
	// an entry too.
	if diffSiteCounts(scan("package g\n\ntype Secret string\n\nfunc Keep(s Secret) {}\n"),
		scan("package g\n\ntype Secret map[string]func(password string)\n\nfunc Keep(s Secret) {}\n")) == "" {
		t.Error("a named type whose definition changed left the entries unchanged")
	}

	// A generic type whose methods expand it without end still ends the scan.
	root := writeModule(t, map[string]string{"h/h.go": `package h

type List[T any] struct{}

func (l *List[T]) Next() *List[List[T]] { return nil }

func Start() *List[string] { return nil }
`})
	if _, err := collectStringSignatures(root); err == nil || !strings.Contains(err.Error(), "nest deeper") {
		t.Errorf("want an error naming the nesting, got %v", err)
	}
}

// TestStringCredentialScannerPromoted holds that the methods a struct
// promotes from an embedded type, an interface or a struct, exported or not,
// by value or by pointer, are scanned as the struct's own.
func TestStringCredentialScannerPromoted(t *testing.T) {
	got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": `package g

type checker interface{ Check(password string) error }

type Login struct{ checker }

type store struct{}

func (store) Save(pin string) {}

func (*store) Load() (seed string) { return "" }

type ByValue struct{ store }

type ByPointer struct{ *store }

type Opener interface{ Open(code string) }

type Session struct{ Opener }

type deep struct{ ByPointer }

func Deep() deep { return deep{} }
`}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	for _, want := range []string{
		"pkg/g/g.go:Login.Check param1=password string",
		"pkg/g/g.go:ByValue.Save param1=pin string",
		"pkg/g/g.go:ByValue.Load result1=seed string",
		"pkg/g/g.go:ByPointer.Save param1=pin string",
		"pkg/g/g.go:ByPointer.Load result1=seed string",
		"pkg/g/g.go:Session.Open param1=code string",
		"pkg/g/g.go:deep.Load result1=seed string",
	} {
		if got[want] != 1 {
			t.Errorf("missing %q in %v", want, got)
		}
	}
}

// TestStringCredentialScannerAnonymousStructs holds that the methods an
// anonymous struct promotes are scanned wherever a consumer can reach it: an
// exported variable lists them under its own name, and a parameter, result,
// element, field or type argument of that type is an entry of its own, so a
// change of what the struct embeds is a new entry.
func TestStringCredentialScannerAnonymousStructs(t *testing.T) {
	got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": `package g

import "strings"

type store struct{}

func (*store) Save(pin string) {}

type Box[T any] struct{ v T }

var Default struct{ *strings.Builder }

var Pointer *struct{ *strings.Builder }

var Module struct{ *store }

type Wrapper = struct{ *store }

func Slice(s []struct{ *strings.Builder }) {}

func Map() map[int]struct{ *strings.Builder } { return nil }

func Chan(c chan struct{ *store }) {}

func Field(p struct{ Inner struct{ *strings.Builder } }) {}

func Result() (r struct{ *store }) { return }

func Arg(b Box[struct{ *strings.Builder }]) {}

func Plain(p struct{ n int }) {}
`}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	for _, want := range []string{
		"pkg/g/g.go:Default.String result1 string",
		"pkg/g/g.go:Default.WriteString param1=s string",
		"pkg/g/g.go:Pointer.String result1 string",
		"pkg/g/g.go:Pointer.WriteString param1=s string",
		"pkg/g/g.go:Module.Save param1=pin string",
		"pkg/g/g.go:Wrapper.Save param1=pin string",
		"pkg/g/g.go:Slice param1=s []struct{*strings.Builder}",
		"pkg/g/g.go:Map result1 map[int]struct{*strings.Builder}",
		"pkg/g/g.go:Chan param1=c chan struct{*pkg/g.store}",
		"pkg/g/g.go:Field param1=p struct{Inner struct{*strings.Builder}}",
		"pkg/g/g.go:Result result1=r struct{*pkg/g.store}",
		"pkg/g/g.go:Arg param1=b pkg/g.Box[struct{*strings.Builder}]",
	} {
		if got[want] != 1 {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	for key := range got {
		if strings.Contains(key, ":Plain ") {
			t.Errorf("a struct that promotes no method is no entry: %q", key)
		}
	}
}

// TestStringCredentialScannerCallbackContainers holds that a named callback
// inside a container is followed: a string added to its signature changes the
// entries, although the text of the variable, parameter, result or field that
// holds it does not change.
func TestStringCredentialScannerCallbackContainers(t *testing.T) {
	const before, after = "func(user string)", "func(user, password string)"
	for _, tc := range []struct{ name, decl string }{
		{"variable of []Hook", "var Hooks []Hook"},
		{"variable of []hook", "var Hooks []hook"},
		{"variable of map[string]Hook", "var Hooks map[string]Hook"},
		{"variable of *[]Hook", "var Hooks *[]Hook"},
		{"variable of map[string]hook", "var Hooks map[string]hook"},
		{"variable of *[]hook", "var Hooks *[]hook"},
		{"parameter of []hook", "func Set(h []hook) {}"},
		{"result of map[string]hook", "func Get() map[string]hook { return nil }"},
		{"field of []hook", "var Config struct{ Hooks []hook }"},
		{"field of *[]hook in a parameter", "func Use(c struct{ Hooks *[]hook }) {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "Hook"
			if strings.Contains(tc.decl, "hook") {
				name = "hook"
			}
			scan := func(sig string) map[string]int {
				got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\ntype " + name + " " + sig + "\n\n" + tc.decl + "\n"}))
				if err != nil {
					t.Fatalf("scan fixture: %v", err)
				}
				return got
			}
			old, changed := scan(before), scan(after)
			if maps.Equal(old, changed) {
				t.Errorf("adding a string to the callback leaves the entries as they were: %v", old)
			}
			if name == "hook" {
				// The unexported callback has no entry of its own: its
				// definition is recorded where the container reaches it.
				want := "pkg/g/g.go:hook type func(user string, password string)"
				if changed[want] != 1 {
					t.Errorf("missing %q in %v", want, changed)
				}
			}
		})
	}
}

// TestStringCredentialScannerReachedThrough holds that an unexported type of
// this module is reached through every kind of exported declaration and every
// shape of its type, each declaration alone in its module: an alias, a defined
// type, a variable and a constant. An alias of a pointer to a dependency's
// type lists none of the dependency's methods.
func TestStringCredentialScannerReachedThrough(t *testing.T) {
	const client = "type client struct{}\n\nfunc (*client) Login(password string) {}\n\ntype level int\n\nfunc (level) Check(password string) {}\n\n"
	const login, check = "pkg/g/g.go:client.Login param1=password string", "pkg/g/g.go:level.Check param1=password string"
	for _, tc := range []struct{ decl, want string }{
		{"type C = *client", login},
		{"type C = []*client", login},
		{"type C = map[string]client", login},
		{"type C = func() *client", login},
		{"type C = chan [2]*client", login},
		{"type C []*client", login},
		{"type C map[string]client", login},
		{"type C *client", login},
		{"type C [1]level", check},
		{"var V *client", login},
		{"var V []*client", login},
		{"var V map[string]client", login},
		{"var V func() *client", login},
		{"const Admin level = 1", check},
		{"const Admins = level(2)", check},
	} {
		t.Run(tc.decl, func(t *testing.T) {
			got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\n" + client + tc.decl + "\n"}))
			if err != nil {
				t.Fatalf("scan fixture: %v", err)
			}
			if got[tc.want] != 1 {
				t.Errorf("missing %q in %v", tc.want, got)
			}
		})
	}
	t.Run("alias of a pointer to a dependency's type", func(t *testing.T) {
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\nimport \"strings\"\n\ntype B = *strings.Builder\n\ntype S = []*strings.Builder\n"}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("want no entry for a dependency's methods, got %v", got)
		}
	})
}

// TestStringCredentialScannerAliases holds that an alias in an entry's type is
// followed: a change of what it stands for, at any depth, changes the entries.
func TestStringCredentialScannerAliases(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const reviewed = "map[string]string"
	const changed = "map[string]func(password string) string"
	for _, tc := range []struct{ name, src string }{
		{"alias", "type Params = %s\n\nfunc BuildAuthURL(p Params) {}\n"},
		{"alias in a container", "type Params = %s\n\nfunc BuildAuthURL(p []map[int]Params) {}\n"},
		{"alias in a callback", "type Params = %s\n\nfunc BuildAuthURL(cb func(p Params)) {}\n"},
		{"alias in a type argument", "type Params = %s\n\ntype Holder[T any] []T\n\nfunc BuildAuthURL(h Holder[Params]) {}\n"},
		{"alias in a generic alias's type argument", "type Params = %s\n\ntype Box[T any] = map[string]T\n\nfunc BuildAuthURL(b Box[Params]) {}\n"},
		{"alias of an alias", "type Params = Inner\n\ntype Inner = %s\n\nfunc BuildAuthURL(p Params) {}\n"},
		{"generic alias", "type Box[T any] = %s\n\nfunc BuildAuthURL(b Box[int]) {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := scan("package g\n\n" + fmt.Sprintf(tc.src, reviewed))
			after := scan("package g\n\n" + fmt.Sprintf(tc.src, changed))
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the alias changed, the entries did not: %v", after)
			}
		})
	}

	got := scan("package g\n\ntype Params = Inner\n\ntype Inner = map[string]string\n\ntype Box[T any] = map[string]T\n\nfunc F(p Params, b Box[int]) {}\n")
	want := map[string]int{
		"pkg/g/g.go:F param1=p pkg/g.Params":      1,
		"pkg/g/g.go:F param2=b pkg/g.Box[int]":    1,
		"pkg/g/g.go:Params type pkg/g.Inner":      1,
		"pkg/g/g.go:Inner type map[string]string": 1,
		"pkg/g/g.go:Box type map[string]T":        1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("scanner found the wrong strings:\n%s", diff)
	}
}

// TestStringCredentialScannerAliasTargets holds that an exported alias of a
// named type of the module that holds a string is an entry of its own, when the
// alias is the package's only exported declaration. An alias of a struct
// without methods is not: fields are out of scope.
func TestStringCredentialScannerAliasTargets(t *testing.T) {
	for _, tc := range []struct{ name, src string }{
		{"unexported string type", "package g\n\ntype secret string\n\ntype Secret = secret\n"},
		{"unexported slice type", "package g\n\ntype secrets []string\n\ntype Secrets = secrets\n"},
		{"unexported map type", "package g\n\ntype secrets map[string]int\n\ntype Secrets = secrets\n"},
		{"unexported pointer type", "package g\n\ntype secret *string\n\ntype Secret = secret\n"},
		{"exported string type", "package g\n\ntype Inner string\n\ntype Secret = Inner\n"},
		{"internal string type", "package g\n\nimport \"example.com/m/pkg/g/internal/in\"\n\ntype Secret = in.Secret\n"},
		{"instantiated generic container", "package g\n\ntype box[T any] []T\n\ntype Secrets = box[string]\n"},
		{"alias of an alias", "package g\n\ntype secret string\n\ntype mid = secret\n\ntype Secret = mid\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectStringSignatures(writeModule(t, map[string]string{
				"g/g.go":              tc.src,
				"g/internal/in/in.go": "package in\n\ntype Secret string\n",
			}))
			if err != nil {
				t.Fatalf("scan fixture: %v", err)
			}
			found := false
			for key := range got {
				if strings.HasPrefix(key, "pkg/g/g.go:Secret") {
					found = true
				}
			}
			if !found {
				t.Errorf("no entry for the alias: %v", got)
			}
		})
	}

	got, err := collectStringSignatures(writeModule(t, map[string]string{
		"g/g.go": "package g\n\ntype secret struct{ value string }\n\ntype Secret = secret\n",
	}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("an alias of a struct without methods gave entries: %v", got)
	}
}

// TestStringCredentialScannerVariables holds that an exported variable that
// is or holds a string is an entry under its own name with its type, whatever
// the type: a changed type is a new entry.
func TestStringCredentialScannerVariables(t *testing.T) {
	got, err := collectStringSignatures(writeModule(t, map[string]string{
		"g/g.go": "package g\n\ntype secret string\n\nvar Password string\n\nvar Keys []string\n\nvar Named secret\n\nvar Count int\n",
	}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	want := map[string]int{
		"pkg/g/g.go:Password value string":    1,
		"pkg/g/g.go:Keys value []string":      1,
		"pkg/g/g.go:Named value pkg/g.secret": 1,
		"pkg/g/g.go:secret type string":       1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("scanner found the wrong strings:\n%s", diff)
	}
}

// TestStringCredentialScannerInterfaceAliases holds that an exported alias of
// an interface literal, alone in its package, gives an entry that changes with
// the type of its method's string parameter: the literal, one that embeds an
// unexported interface, and both through a pointer, a slice and a map.
func TestStringCredentialScannerInterfaceAliases(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const literal = "interface{ Authenticate(password %s) error }"
	for _, tc := range []struct{ name, src string }{
		{"literal", "type Login = " + literal + "\n"},
		{"embedded", "type Login = interface{ verifier }\n\ntype verifier " + literal + "\n"},
		{"pointer to a literal", "type Login = *" + literal + "\n"},
		{"slice of a literal", "type Login = []" + literal + "\n"},
		{"map of a literal", "type Login = map[int]" + literal + "\n"},
		{"pointer to an embedding literal", "type Login = *interface{ verifier }\n\ntype verifier " + literal + "\n"},
		{"slice of an embedding literal", "type Login = []interface{ verifier }\n\ntype verifier " + literal + "\n"},
		{"map of an embedding literal", "type Login = map[int]interface{ verifier }\n\ntype verifier " + literal + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := scan("package g\n\n" + strings.ReplaceAll(tc.src, "%s", "string"))
			after := scan("package g\n\n" + strings.ReplaceAll(tc.src, "%s", "[]string"))
			if len(before) == 0 {
				t.Fatalf("no entry for the alias")
			}
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the method's parameter changed, the entries did not: %v", after)
			}
		})
	}
}

// TestStringCredentialScannerInstanceKeys holds that a method reached through
// an instantiated type of root is keyed by its type arguments, with aliases
// resolved: a change of an argument that holds no string is a new entry when
// a method that takes a string is reachable through it, at any depth, through
// an alias of the instantiated type, an embedding struct or interface, a
// variable, an anonymous struct or a defined interface type.
func TestStringCredentialScannerInstanceKeys(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const types = "type client[T any] struct{}\n\nfunc (client[T]) Login(password string) {}\n\n" +
		"type iface[T any] interface{ Login(password string) }\n\ntype id = %s\n\n"
	for _, decl := range []string{
		"func New() client[%s] { return client[%s]{} }",
		"func New() *client[%s] { return nil }",
		"type Public = client[%s]",
		"type Public = *client[%s]",
		"type Public struct{ client[%s] }",
		"type Public struct{ *client[%s] }",
		"type Public interface{ iface[%s] }",
		"var Public client[%s]",
		"var Public struct{ client[%s] }",
		"type Public iface[%s]",
		"func New() iface[%s] { return nil }",
		"func New() client[id] { return client[id]{} }",
		"func New() client[[]id] { return client[[]id]{} }",
		"func New() client[map[int]func(id)] { return client[map[int]func(id)]{} }",
		"type Public = client[[]id]",
		"type Public struct{ client[id] }",
	} {
		src := types + decl + "\n"
		t.Run(decl, func(t *testing.T) {
			before := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "int"))
			after := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "bool"))
			if len(before) == 0 {
				t.Fatalf("no entry")
			}
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the type argument changed, the entries did not: %v", after)
			}
		})
	}
	t.Run("two spellings of one instance are one entry", func(t *testing.T) {
		got := scan("package g\n\n" + strings.ReplaceAll(types, "%s", "int") +
			"func A() client[int] { return client[int]{} }\n\nfunc B() client[id] { return client[id]{} }\n")
		if len(got) != 1 {
			t.Errorf("want one entry for client[int].Login: %v", got)
		}
	})
	t.Run("a type without type arguments keeps its key", func(t *testing.T) {
		got := scan("package g\n\ntype client struct{}\n\nfunc (client) Login(password string) {}\n\nfunc New() client { return client{} }\n")
		if _, ok := got["pkg/g/g.go:client.Login param1=password string"]; !ok || len(got) != 1 {
			t.Errorf("want only client.Login: %v", got)
		}
	})
}

// TestStringCredentialScannerInstantiatedArgs holds that the type arguments
// of an exported alias, defined type or variable of an instantiated struct,
// interface or function type are walked, as a parameter's are: a string
// reached only through them gives an entry that changes with its type.
func TestStringCredentialScannerInstantiatedArgs(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const types = "type client struct{}\n\nfunc (client) Login(password %s) {}\n\ntype login func(password %s)\n\n" +
		"type Box[T any] struct{ V T }\n\ntype Pair[A, B any] interface{ First(A) }\n\ntype Call[T any] func(T)\n\n"
	for _, decl := range []string{"type Public = %s", "type Public %s", "var Public %s"} {
		for _, arg := range []string{"Box[client]", "Box[login]", "Box[[]client]", "Pair[int, client]", "Call[client]", "Call[login]"} {
			src := types + fmt.Sprintf(decl, arg) + "\n"
			t.Run(fmt.Sprintf(decl, arg), func(t *testing.T) {
				before := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "string"))
				after := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "[]string"))
				if len(before) == 0 {
					t.Fatalf("no entry")
				}
				if diffSiteCounts(before, after) == "" {
					t.Errorf("the string's type changed, the entries did not: %v", after)
				}
			})
		}
	}
}

// TestStringCredentialScannerCallbackArgs holds that the type arguments of an
// instantiated callback type are walked wherever the callback is, as a
// parameter's are: the string is reached only through the instantiation.
func TestStringCredentialScannerCallbackArgs(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const types = "type client struct{}\n\nfunc (client) Login(password %s) {}\n\ntype login func(password %s)\n\n" +
		"type Hook[T any] func()\n\ntype Two[A, B any] func() A\n\ntype hooked = Hook[client]\n\n"
	for _, decl := range []string{
		"func Register(h Hook[client]) {}",
		"func Register(h Hook[login]) {}",
		"func Make() Hook[client] { return nil }",
		"func Outer(cb func(h Hook[client])) {}",
		"func Outer(cb func() Hook[client]) {}",
		"func Outer(cb Hook[Hook[client]]) {}",
		"func Slice(hs []Hook[client]) {}",
		"func Map(m map[string]Hook[client]) {}",
		"func Aliased(h hooked) {}",
		"type Public = Hook[client]",
		"type Public Hook[client]",
		"var Public Hook[client]",
		"func Nested(h Hook[[]client]) {}",
		"func Second(h Two[int, client]) {}",
	} {
		src := types + decl + "\n"
		t.Run(decl, func(t *testing.T) {
			before := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "string"))
			after := scan("package g\n\n" + strings.ReplaceAll(src, "%s", "[]string"))
			if len(before) == 0 {
				t.Fatalf("no entry")
			}
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the string's type changed, the entries did not: %v", after)
			}
		})
	}
}

// TestStringCredentialScannerSilentArgs holds that a string held only in the
// type arguments of an instantiated type, where no signature shows it, is an
// entry: Hook[int] changed to Hook[string] for type Hook[T any] func() is new.
func TestStringCredentialScannerSilentArgs(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const types = "type Hook[T any] func()\n\ntype Alias[T any] = func()\n\ntype Box[T any] struct{ V T }\n\n" +
		"type Iface[T any] interface{ Get() }\n\ntype Two[A, B any] func()\n\ntype gen[T any] string\n\n" +
		"type Getter[T any] struct{}\n\nfunc (Getter[T]) Get() (v T) { return }\n\n" +
		"type client[T any] struct{}\n\nfunc (*client[T]) Login() {}\n\n" +
		"type R[T any] struct{}\n\nfunc (R[T]) M() {}\n\ntype I[T any] interface{ M() }\n\n" +
		"type outer[T any] struct{ R[T] }\n\n"
	t.Run("the example: one entry for string, none for int", func(t *testing.T) {
		before := scan("package g\n\n" + types + "func Register(h Hook[int]) {}\n")
		after := scan("package g\n\n" + types + "func Register(h Hook[string]) {}\n")
		if len(before) != 0 || len(after) != 1 {
			t.Fatalf("want no entry, then one: %v, %v", before, after)
		}
		if _, ok := after["pkg/g/g.go:Register param1=h pkg/g.Hook[string]"]; !ok {
			t.Errorf("wrong entry: %v", after)
		}
	})
	for _, decl := range []string{
		"func Register(h Hook[[]%s]) {}",
		"func Register(h Hook[Box[%s]]) {}",
		"func Register(h Hook[Iface[%s]]) {}",
		"func Register(h Two[int, %s]) {}",
		"func Make() Hook[%s] { return nil }",
		"func Register(h Alias[%s]) {}",
		"func Outer(cb func(h Hook[%s])) {}",
		"func Outer(cb func() Hook[%s]) {}",
		"func Outer(cb Hook[Hook[%s]]) {}",
		"func Slice(hs []Hook[%s]) {}",
		"func Map(m map[int]Hook[%s]) {}",
		"func Pointer(h *Hook[%s]) {}",
		"func Chan(c chan Hook[%s]) {}",
		"var Public Hook[%s]",
		"var Public Alias[%s]",
		"var Public []Hook[%s]",
		"type Public Hook[%s]",
		"type Public = Hook[%s]",
		"type Public = Alias[%s]",
		"type Public Box[%s]",
		"type Public = Box[%s]",
		"type Public Iface[%s]",
		"type Public = []Hook[%s]",
		"type Public = func(h Hook[%s])",
		"type Inner = Hook[%s]\n\ntype Public Inner",
		"type Public struct{ Getter[%s] }",
		"func New() *client[%s] { return nil }",
		"const Public gen[%s] = \"x\"",
		"type Public []Hook[%s]",
		"type Public map[int]Hook[%s]",
		"type Public *Box[%s]",
		"type Public []%s",
		"type Public struct{ R[%s] }",
		"type Public struct{ *R[%s] }",
		"type Public interface{ I[%s] }",
		"type Public struct{ outer[%s] }",
		"type Public struct{ outer2 }\n\ntype outer2 struct{ R[%s] }",
		"type Public = struct{ R[%s] }",
		"var Public struct{ R[%s] }",
	} {
		t.Run(decl, func(t *testing.T) {
			before := scan("package g\n\n" + types + strings.ReplaceAll(decl, "%s", "int") + "\n")
			after := scan("package g\n\n" + types + strings.ReplaceAll(decl, "%s", "string") + "\n")
			if len(after) == 0 {
				t.Fatalf("no entry")
			}
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the type argument changed, the entries did not: %v", after)
			}
		})
	}
}

// TestStringCredentialScannerShownCallbackArgs holds that the type arguments
// of a callback type are walked also when its signature shows a string: the
// signature's keys name the instantiated type, and the definition of a type of
// root among the arguments is the entry that changes with it.
func TestStringCredentialScannerShownCallbackArgs(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	for _, decl := range []string{
		"type hook[T any] = func(user string)\n\nfunc Register(h hook[secret]) {}",
		"type hook[T any] = func(user string)\n\nvar Public hook[secret]",
		"type hook[T any] = func(user string)\n\ntype Public = hook[secret]",
		"type hook[T any] = func(user string)\n\ntype Public hook[secret]",
		"type hook[T any] = func(user string)\n\nfunc Make() hook[secret] { return nil }",
		"type hook0[T any] = func(user string)\n\ntype hook[T any] = hook0[T]\n\nfunc Register(h hook[secret]) {}",
		"type hook0[T any] = func(user string)\n\ntype hook = hook0[secret]\n\nfunc Register(h hook) {}",
		"type hook0[T any] = func(user string)\n\ntype hook = hook0[secret]\n\nvar Public hook",
		"type hook0[T any] = func()\n\ntype hook = hook0[secret]\n\nfunc Register(h hook) {}",
		"type Hook[T any] func(user string)\n\nfunc Register(h Hook[secret]) {}",
		"type Hook[T any] func(user string)\n\nvar Public Hook[secret]",
		"type Hook[T any] func(user string)\n\ntype Public = Hook[secret]",
	} {
		t.Run(decl, func(t *testing.T) {
			before := scan("package g\n\ntype secret int\n\n" + decl + "\n")
			after := scan("package g\n\ntype secret string\n\n" + decl + "\n")
			if diffSiteCounts(before, after) == "" {
				t.Errorf("secret became a string, the entries did not change: %v", after)
			}
		})
	}
	// The type argument is the builtin itself, behind an unexported alias,
	// so that no key shows it: the alias's definition is the entry.
	for _, chain := range []string{
		"type hook[T any] = func(user string)\n\ntype login = hook[%s]",
		"type hook[T any] = func(user string)\n\ntype login0 = hook[%s]\n\ntype login = login0",
		"type Hook[T any] func(user string)\n\ntype login = Hook[%s]",
		"type Hook[T any] func(user string)\n\ntype login Hook[%s]",
	} {
		for _, use := range []string{
			"func Register(h login) {}",
			"func Make() login { return nil }",
			"var Public login",
			"type Public = login",
			"type Public login",
		} {
			decl := chain + "\n\n" + use
			t.Run(decl, func(t *testing.T) {
				before := scan("package g\n\n" + strings.ReplaceAll(decl, "%s", "int") + "\n")
				after := scan("package g\n\n" + strings.ReplaceAll(decl, "%s", "string") + "\n")
				if diffSiteCounts(before, after) == "" {
					t.Errorf("the type argument became string, the entries did not change: %v", after)
				}
			})
		}
	}
}

// TestStringCredentialScannerWrappers composes wrappers around a leaf type, to
// depth two, in each kind of exported declaration, and holds that changing the
// leaf from int to string changes the entries of every one. Each declaration
// has its own leaf and helper types, named with its number, so an entry is
// its declaration's when it names that number. The leaf is a declared type, or
// the builtin itself, bare or behind an unexported alias or an alias of one. The rules that leave a
// combination out are those of Go: a map key must be comparable. No
// combination is out of scope by the scan's rules: none puts the leaf in a
// plain field of a named struct or inside a dependency's type.
func TestStringCredentialScannerWrappers(t *testing.T) {
	type wrapper struct {
		name string
		// wrap returns the type around inner, and a declaration it needs,
		// named with id.
		wrap func(inner, id string) (string, string)
		// key: the wrapper is a map key, valid only around a comparable type.
		key bool
		// comparable reports whether the wrapped type is comparable when
		// inner is.
		comparable func(inner bool) bool
	}
	same := func(c bool) bool { return c }
	never := func(bool) bool { return false }
	always := func(bool) bool { return true }
	plain := func(format string) func(string, string) (string, string) {
		return func(inner, _ string) (string, string) { return fmt.Sprintf(format, inner), "" }
	}
	wrappers := []wrapper{
		{"slice", plain("[]%s"), false, never},
		{"map key", plain("map[%s]int"), true, never},
		{"map value", plain("map[int]%s"), false, never},
		{"pointer", plain("*%s"), false, always},
		{"channel", plain("chan %s"), false, always},
		{"generic struct argument", plain("Box[%s]"), false, same},
		{"generic callback argument", plain("Hook[%s]"), false, never},
		{"generic callback argument, a string in its signature", plain("HookS[%s]"), false, never},
		{"generic alias of a callback", plain("AHook[%s]"), false, never},
		{"generic alias of a callback, a string in its signature", plain("AHookS[%s]"), false, never},
		{"alias", func(inner, id string) (string, string) { return "a" + id, "type a" + id + " = " + inner }, false, same},
		{"defined container", func(inner, id string) (string, string) { return "d" + id, "type d" + id + " []" + inner }, false, never},
		{"embedded generic type", plain("struct{ R[%s] }"), false, always},
		{"function parameter", plain("func(%s)"), false, never},
		{"function result", plain("func() %s"), false, never},
	}
	kinds := []struct {
		name string
		decl func(typ, n string) string
	}{
		{"function", func(typ, n string) string { return "func F_" + n + "(p " + typ + ") {}" }},
		{"method", func(typ, n string) string { return "func (Recv) M_" + n + "(p " + typ + ") {}" }},
		{"variable", func(typ, n string) string { return "var V_" + n + " " + typ }},
		{"type", func(typ, n string) string { return "type T_" + n + " " + typ }},
		{"alias", func(typ, n string) string { return "type A_" + n + " = " + typ }},
		{"constraint", func(typ, n string) string { return "func C_" + n + "[P interface{ " + typ + " }]() {}" }},
	}
	var chains [][]wrapper // innermost first
	for _, w := range wrappers {
		chains = append(chains, []wrapper{w})
		for _, outer := range wrappers {
			chains = append(chains, []wrapper{w, outer})
		}
	}
	// leaves are the leaf of a declaration and what stands around the
	// wrapped type: a declared leaf type, or the builtin itself, also behind
	// an unexported alias and an alias of one, where no key shows it.
	// A generic leaf, g_N[int] with a method that takes a string, changes
	// its type argument from int to bool, bare or behind an alias.
	leaves := []struct {
		name     string
		declared bool
		aliases  int
		generic  bool
		argAlias bool
	}{
		{"a declared leaf", true, 0, false, false},
		{"the builtin", false, 0, false, false},
		{"the builtin behind an alias", false, 1, false, false},
		{"the builtin behind an alias of an alias", false, 2, false, false},
		{"a generic leaf with a string method", false, 0, true, false},
		{"a generic leaf with a string method, its argument an alias", false, 0, true, true},
	}
	var body strings.Builder
	var names []string
	for _, chain := range chains {
		for _, leaf := range leaves {
			for _, kind := range kinds {
				n := fmt.Sprint(len(names))
				typ, comparable, valid := "%[1]s", true, true
				var helpers []string
				if leaf.declared {
					typ = "s_" + n
					helpers = append(helpers, "type s_"+n+" %[1]s")
				}
				if leaf.generic {
					arg := "%[2]s"
					if leaf.argAlias {
						arg = "b_" + n
						helpers = append(helpers, "type b_"+n+" = %[2]s")
					}
					typ = "g_" + n + "[" + arg + "]"
					helpers = append(helpers, "type g_"+n+"[T any] struct{}", "func (g_"+n+"[T]) Login(password string) {}")
				}
				for level, w := range chain {
					if w.key && !comparable {
						valid = false // not Go: a map key must be comparable
						break
					}
					var helper string
					typ, helper = w.wrap(typ, fmt.Sprintf("%d_%s", level+1, n))
					comparable = w.comparable(comparable)
					if helper != "" {
						helpers = append(helpers, helper)
					}
				}
				if !valid {
					continue
				}
				for i := range leaf.aliases {
					alias := fmt.Sprintf("u%d_%s", i+1, n)
					helpers = append(helpers, "type "+alias+" = "+typ)
					typ = alias
				}
				var label []string
				for _, w := range chain {
					label = append(label, w.name)
				}
				names = append(names, kind.name+" of "+strings.Join(label, " in ")+", "+leaf.name)
				for _, h := range helpers {
					body.WriteString(h + "\n\n")
				}
				body.WriteString(kind.decl(typ, n) + "\n\n")
			}
		}
	}
	const shared = "package g\n\ntype Box[T any] struct{ V T }\n\ntype Hook[T any] func()\n\n" +
		"type HookS[T any] func(user string)\n\ntype AHook[T any] = func()\n\n" +
		"type AHookS[T any] = func(user string)\n\ntype R[T any] struct{}\n\ntype Recv struct{}\n\n"
	scan := func(leaf, arg string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": shared + fmt.Sprintf(body.String(), leaf, arg)}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	// byDecl indexes the entries by the declarations they name: each number
	// that follows an underscore.
	byDecl := func(entries map[string]int) map[string]map[string]int {
		index := map[string]map[string]int{}
		for key, count := range entries {
			for rest := key; ; {
				i := strings.Index(rest, "_")
				if i < 0 {
					break
				}
				rest = rest[i+1:]
				end := 0
				for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
					end++
				}
				if end == 0 {
					continue
				}
				n := rest[:end]
				if index[n] == nil {
					index[n] = map[string]int{}
				}
				index[n][key] = count
				rest = rest[end:]
			}
		}
		return index
	}
	before, after := byDecl(scan("int", "int")), byDecl(scan("string", "bool"))
	for i, name := range names {
		n := fmt.Sprint(i)
		if diffSiteCounts(before[n], after[n]) == "" {
			t.Errorf("%s (#%s): the leaf changed, its entries did not", name, n)
		}
	}
}

// TestStringCredentialScannerPlainFields holds the boundary of the embedded
// types: the type of a plain field is out of scope, so a string in its type
// arguments gives no entry.
func TestStringCredentialScannerPlainFields(t *testing.T) {
	got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\n" +
		"type R[T any] struct{}\n\ntype Public struct{ F R[string] }\n"}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("a plain field's type is an entry: %v", got)
	}
}

// TestStringCredentialScannerNamedCallbacks holds that a callback's own type
// is in the key when it is a named type or an alias, at every depth: a callback
// that changes to another named type with the same signature is a new entry.
func TestStringCredentialScannerNamedCallbacks(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	const decls = "package g\n\ntype Login func(user string)\n\ntype Logout func(user string)\n\ntype Alias = func(user string)\n\n"
	for _, tc := range []struct{ name, src, before, after string }{
		{"named to named on a parameter", "func Register(cb %s) {}\n", "Login", "Logout"},
		{"named to named on a result", "func Make() %s { return nil }\n", "Login", "Logout"},
		{"literal to named", "func Register(cb %s) {}\n", "func(user string)", "Login"},
		{"literal to named on a result", "func Make() %s { return nil }\n", "func(user string)", "Login"},
		{"literal to alias", "func Register(cb %s) {}\n", "func(user string)", "Alias"},
		{"alias to named", "func Register(cb %s) {}\n", "Alias", "Login"},
		{"named in a callback", "func Register(cb func(inner %s)) {}\n", "Login", "Logout"},
		{"named in a callback's result", "func Register(cb func() %s) {}\n", "Login", "Logout"},
		{"named in a named callback", "type Outer func(inner %s)\n\nfunc Register(cb Outer) {}\n", "Login", "Logout"},
		{"named on a variable", "var Handler %s\n", "Login", "Logout"},
		{"literal to named on a variable", "var Handler %s\n", "func(user string)", "Login"},
		{"named on an alias", "type Handler = %s\n", "Login", "Logout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := scan(decls + fmt.Sprintf(tc.src, tc.before))
			after := scan(decls + fmt.Sprintf(tc.src, tc.after))
			if diffSiteCounts(before, after) == "" {
				t.Errorf("the callback's type changed, the entries did not: %v", after)
			}
		})
	}

	got := scan("package g\n\ntype Login func(user string)\n\ntype Rec func(user string, next Rec)\n\ntype None func(n int)\n\n" +
		"func Register(cb Login, r Rec, n None, f func(user string)) {}\n")
	want := map[string]int{
		"pkg/g/g.go:Login param1=user string":                           1,
		"pkg/g/g.go:Rec param1=user string":                             1,
		"pkg/g/g.go:Rec param2=next(pkg/g.Rec).param1=user string":      1,
		"pkg/g/g.go:Register param1=cb(pkg/g.Login).param1=user string": 1,
		"pkg/g/g.go:Register param2=r(pkg/g.Rec).param1=user string":    1,
		"pkg/g/g.go:Register param4=f.param1=user string":               1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("scanner found the wrong strings:\n%s", diff)
	}
}

// TestStringCredentialScannerDependencies holds the scan's boundary at a
// dependency: the methods of a dependency's interface and the signature of its
// named function type are its own API and are not listed, but the dependency
// type is named in the entry of the value that uses it, so a change of type is
// a new entry. A type of the module reached through a dependency's type is
// still listed.
func TestStringCredentialScannerDependencies(t *testing.T) {
	root := writeModule(t, map[string]string{
		"../dep/dep.go": `package dep

type Store interface{ Get(key string) string }

type Check func(user, password string) bool

type Handler[T any] func(T)
`,
		"g/g.go": `package g

import (
	"fmt"
	"path/filepath"

	"example.com/m/dep"
)

func Open() dep.Store { return nil }

func Name() fmt.Stringer { return nil }

func Opens() map[string]dep.Store { return nil }

func Register(c dep.Check) {}

func Walk(fn filepath.WalkFunc) {}

func Hook(h dep.Handler[*conn]) {}

type conn struct{}

func (*conn) Set(value string) {}

var Checker dep.Check

type Alias = dep.Check
`,
	})
	got, err := collectStringSignatures(root)
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	want := map[string]int{
		"pkg/g/g.go:Opens result1 map[string]dep.Store":    1,
		"pkg/g/g.go:Register param1=c dep.Check":           1,
		"pkg/g/g.go:Walk param1=fn path/filepath.WalkFunc": 1,
		"pkg/g/g.go:conn.Set param1=value string":          1,
		"pkg/g/g.go:Checker value dep.Check":               1,
		"pkg/g/g.go:Alias type dep.Check":                  1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("scanner crossed or missed the dependency boundary:\n%s", diff)
	}
}

// TestStringCredentialScannerShapes holds that a change of where a string sits
// is a new entry: a parameter that becomes a result, a string that moves to
// another position, at any depth of a callback, a slice that becomes variadic,
// and a type parameter whose constraint changes.
func TestStringCredentialScannerShapes(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\n" + src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	for _, tc := range []struct{ name, before, after string }{
		{"callback result to parameter", "func F(cb func() (value string)) {}", "func F(cb func(value string)) {}"},
		{"callback string moves", "func F(cb func(a int, value string)) {}", "func F(cb func(value string, a int)) {}"},
		{"nested callback result to parameter", "func F(cb func(inner func() (value string))) {}", "func F(cb func(inner func(value string))) {}"},
		{"nested callback string moves", "func F(cb func(inner func(a int, value string))) {}", "func F(cb func(inner func(value string, a int))) {}"},
		{"unnamed callback string moves", "func F(cb func(int, string)) {}", "func F(cb func(string, int)) {}"},
		{"parameter to result", "func F(value string) {}", "func F() (value string) { return \"\" }"},
		{"string moves", "func F(a int, value string) {}", "func F(value string, a int) {}"},
		{"slice to variadic", "func F(v []string) {}", "func F(v ...string) {}"},
		{"function type parameter", "func F[T ~string](v T) {}", "func F[T ~string | ~[]string](v T) {}"},
		{"type's type parameter", "type Box[T ~string] struct{}\n\nfunc (b *Box[T]) Put(v T) {}", "type Box[T ~string | ~[]string] struct{}\n\nfunc (b *Box[T]) Put(v T) {}"},
		{"named function type's type parameter", "type Hook[T ~string] func(T)", "type Hook[T ~[]string] func(T)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diffSiteCounts(scan(tc.before), scan(tc.after)) == "" {
				t.Errorf("the meaning changed, the entries did not: %v", scan(tc.after))
			}
		})
	}
}

// TestStringCredentialScannerConstraints holds that a named constraint is read
// through its type terms, also through a named interface it embeds, an alias
// and an interface of another package, while a named interface used as an
// ordinary parameter type keeps its methods to the method scan.
func TestStringCredentialScannerConstraints(t *testing.T) {
	root := writeModule(t, map[string]string{
		"../dep/dep.go": "package dep\n\ntype Text interface{ ~string }\n",
		"g/g.go": `package g

import "example.com/m/dep"

type credential interface{ ~string }

func Login[T credential](password T) {}

type base interface{ ~string | ~[]byte }

type wrapped interface{ base }

func Nested[T wrapped](pin T) {}

type named = credential

func Aliased[T named](code T) {}

func Foreign[T dep.Text](seed T) {}

type number interface{ ~int | ~float64 }

func Sum[T number](v T) {}

func Union[T credential | ~int](token T) {}

type Checker interface{ Check(password string) error }

func Use(c Checker) {}
`,
	})
	got, err := collectStringSignatures(root)
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	for _, want := range []string{
		"pkg/g/g.go:Login param1=password T",
		"pkg/g/g.go:Login typeparam1=T pkg/g.credential",
		"pkg/g/g.go:Nested param1=pin T",
		"pkg/g/g.go:Nested typeparam1=T pkg/g.wrapped",
		"pkg/g/g.go:Aliased param1=code T",
		"pkg/g/g.go:Aliased typeparam1=T pkg/g.named",
		"pkg/g/g.go:Foreign param1=seed T",
		"pkg/g/g.go:Foreign typeparam1=T dep.Text",
		"pkg/g/g.go:Union param1=token T",
		"pkg/g/g.go:Checker.Check param1=password string",
	} {
		if got[want] != 1 {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	for key := range got {
		if strings.HasPrefix(key, "pkg/g/g.go:Sum ") || strings.HasPrefix(key, "pkg/g/g.go:Use ") {
			t.Errorf("unexpected %q", key)
		}
	}
}

// TestStringCredentialScannerBuilds holds that the scan reads every build the
// module supports, and fails on a file under pkg/ that none of them compiles.
func TestStringCredentialScannerBuilds(t *testing.T) {
	got, err := collectStringSignatures(writeModule(t, map[string]string{
		"g/g.go":        "package g\n",
		"g/g_pkcs11.go": "//go:build pkcs11 && cgo\n\npackage g\n\nfunc Login(pin string) {}\n",
		"g/g_nocgo.go":  "//go:build !cgo\n\npackage g\n\nfunc Plain(host string) {}\n",
		"g/g_cgo.go":    "//go:build cgo\n\npackage g\n\nfunc Plain(host string) {}\n",
	}))
	if err != nil {
		t.Fatalf("scan fixture: %v", err)
	}
	want := map[string]int{
		"pkg/g/g_pkcs11.go:Login param1=pin string": 1,
		"pkg/g/g_cgo.go:Plain param1=host string":   1,
		"pkg/g/g_nocgo.go:Plain param1=host string": 1,
	}
	if diff := diffSiteCounts(want, got); diff != "" {
		t.Errorf("scanner missed a build:\n%s", diff)
	}

	_, err = collectStringSignatures(writeModule(t, map[string]string{
		"g/g.go":       "package g\n",
		"g/g_plan9.go": "package g\n\nfunc Other(host string) {}\n",
		"g/g_never.go": "//go:build never\n\npackage g\n",
	}))
	for _, name := range []string{"pkg/g/g_plan9.go", "pkg/g/g_never.go"} {
		if err == nil || !strings.Contains(err.Error(), name+": no scanned build compiles it") {
			t.Errorf("want a problem naming %s, got %v", name, err)
		}
	}
}

// TestStringCredentialScannerConstraintDefinitions holds that a change of a
// named constraint's type terms, or of a constraint it embeds, changes the
// entries.
func TestStringCredentialScannerConstraintDefinitions(t *testing.T) {
	scan := func(src string) map[string]int {
		t.Helper()
		got, err := collectStringSignatures(writeModule(t, map[string]string{"g/g.go": "package g\n\n" + src}))
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		return got
	}
	for _, tc := range []struct{ name, before, after string }{
		{"the constraint", "type Input interface{ ~string }\n\nfunc F[T Input](v T) {}\n",
			"type Input interface{ ~string | ~[]string }\n\nfunc F[T Input](v T) {}\n"},
		{"an embedded constraint", "type base interface{ ~string }\n\ntype Input interface{ base }\n\nfunc F[T Input](v T) {}\n",
			"type base interface{ ~string | ~[]string }\n\ntype Input interface{ base }\n\nfunc F[T Input](v T) {}\n"},
		{"an alias in the constraint", "type text = string\n\ntype Input interface{ ~text }\n\nfunc F[T Input](v T) {}\n",
			"type text = []string\n\ntype Input interface{ ~text }\n\nfunc F[T Input](v T) {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diffSiteCounts(scan(tc.before), scan(tc.after)) == "" {
				t.Errorf("the constraint changed, the entries did not: %v", scan(tc.after))
			}
		})
	}
}

// TestStringCredentialScannerExpansion holds that a generic type whose methods
// instantiate it deeper each time ends the scan with an error, whatever kind
// of type carries the type argument.
func TestStringCredentialScannerExpansion(t *testing.T) {
	for _, carrier := range []string{
		"func(T)", "func() T", "func() (int, T)", "*T", "[]T", "[1]T", "map[string]T", "map[T]int",
		"chan T", "struct{ v T }", "interface{ M(T) }", "interface{ M() (int, T) }", "Alias[T]", "List[T]",
	} {
		t.Run(carrier, func(t *testing.T) {
			src := "package h\n\ntype Alias[T any] = []T\n\ntype List[T any] struct{}\n\n" +
				"func (l *List[T]) Next() *List[" + carrier + "] { return nil }\n\n" +
				"func Start() *List[string] { return nil }\n"
			root := writeModule(t, map[string]string{"h/h.go": src})
			done := make(chan error, 1)
			go func() {
				_, err := collectStringSignatures(root)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "nest deeper") {
					t.Errorf("want an error naming the nesting, got %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the scan did not end")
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

	// Each build is scanned on its own, in parallel; an entry that several
	// builds have counts once.
	type result struct {
		found    map[string]int
		files    map[string]bool
		problems []string
		err      error
	}
	results := make([]result, len(scanBuilds))
	var wg sync.WaitGroup
	for i, build := range scanBuilds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			r.found, r.files, r.problems, r.err = scanBuildSignatures(root, build)
		}()
	}
	wg.Wait()

	found, compiled, problems := map[string]int{}, map[string]bool{}, map[string][]string{}
	for i, r := range results {
		if r.err != nil {
			return nil, fmt.Errorf("build %s: %w", scanBuilds[i].name, r.err)
		}
		for key, n := range r.found {
			found[key] = max(found[key], n)
		}
		for file := range r.files {
			compiled[file] = true
		}
		for _, p := range r.problems {
			problems[p] = append(problems[p], scanBuilds[i].name)
		}
	}
	var list []string
	for p, builds := range problems {
		list = append(list, fmt.Sprintf("%s (build %s)", p, strings.Join(builds, ", ")))
	}
	// So that the list of builds cannot go stale: every file under root is
	// compiled by one of them.
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || (strings.HasPrefix(name, ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") && !compiled[path] {
			list = append(list, relTo(module, path)+": no scanned build compiles it")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		sort.Strings(list)
		return nil, fmt.Errorf("cannot resolve the exported API:\n%s", strings.Join(list, "\n"))
	}
	return found, nil
}

// scanBuild is one build of the module: whether cgo is on, and its tags.
type scanBuild struct {
	name, tags string
	cgo        bool
}

// scanBuilds are the builds this module supports. A file under pkg/ that none
// of them compiles fails the scan, so a new build cannot go unscanned.
var scanBuilds = []scanBuild{
	{name: "cgo", cgo: true},
	{name: "cgo+pkcs11", tags: "pkcs11", cgo: true},
	{name: "nocgo"},
}

// scanBuildSignatures scans one build: its entries, the files under root it
// compiles, and its problems.
func scanBuildSignatures(root string, build scanBuild) (map[string]int, map[string]bool, []string, error) {
	module := filepath.Dir(root)
	listed, err := listPackages(module, "./"+filepath.Base(root)+"/...", build)
	if err != nil {
		return nil, nil, nil, err
	}
	loader := &typeLoader{root: root, module: module, build: build, listed: listed, byDir: map[string]*listedPackage{}, checked: map[string]*types.Package{}, rhs: map[*types.TypeName]types.Type{}}
	var paths []string
	files := map[string]bool{}
	for p, lp := range listed {
		loader.byDir[lp.Dir] = lp
		if !within(root, lp.Dir) {
			continue
		}
		for _, name := range append(append([]string{}, lp.GoFiles...), lp.CgoFiles...) {
			files[filepath.Join(lp.Dir, name)] = true
		}
		// A package this build compiles no file of is another build's.
		if len(lp.GoFiles)+len(lp.CgoFiles) > 0 || lp.Error == nil {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	scan := &signatureScan{
		root: root, module: module, dirs: map[string]string{}, found: map[string]int{},
		reached: map[string]*types.Named{}, defined: map[string]bool{}, problems: map[string]bool{},
		rhs: loader.rhs,
	}
	for p, lp := range listed {
		scan.dirs[p] = lp.Dir
	}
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
	// The exported methods of the types an exported signature takes or hands
	// out whose methods are not listed under their own name: unexported or
	// internal types, and instantiated generic types, until no new type is
	// reached. reach bounds the nesting of type arguments, so this ends.
	for done := map[string]bool{}; ; {
		var next []string
		for key := range scan.reached {
			if !done[key] {
				done[key] = true
				next = append(next, key)
			}
		}
		if len(next) == 0 {
			break
		}
		sort.Strings(next)
		for _, key := range next {
			n := scan.reached[key]
			// An instantiated type is named with its type arguments.
			scan.methods(scan.rel(n.Obj().Pos()), n.Obj().Name()+scan.canonArgs(n), n)
		}
	}

	problems := make([]string, 0, len(scan.problems))
	for p := range scan.problems {
		problems = append(problems, p)
	}
	return scan.found, files, problems, nil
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
// package they import, with the files build compiles. Listing compiles
// nothing, so no C toolchain or header is needed.
func listPackages(module, pattern string, build scanBuild) (map[string]*listedPackage, error) {
	cmd := exec.Command("go", "list", "-e", "-deps", "-tags="+build.tags,
		"-json=ImportPath,Dir,GoFiles,CgoFiles,ImportMap,Standard,Module,Error", pattern)
	cmd.Dir = module
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if build.cgo {
		cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	}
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
// packages outside the module, which are the same in every scan of one build:
// they are cached by build and directory, so builds do not mix their files.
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
	build        scanBuild
	listed       map[string]*listedPackage
	byDir        map[string]*listedPackage
	checked      map[string]*types.Package
	problems     []string
	rhs          map[*types.TypeName]types.Type // see signatureScan.rhs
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
		pkg := depCache.pkgs[l.build.name+"\x00"+lp.Dir]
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
	var info *types.Info
	if scanned {
		info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}}
	}
	pkg, _ := conf.Check(path, typesFset, files, info)
	if info != nil {
		for _, file := range files {
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.TYPE {
					continue
				}
				for _, spec := range gen.Specs {
					spec := spec.(*ast.TypeSpec)
					if obj, ok := info.Defs[spec.Name].(*types.TypeName); ok && !spec.Assign.IsValid() {
						l.rhs[obj] = info.Types[spec.Type].Type
					}
				}
			}
		}
	}
	l.checked[path] = pkg
	if shared {
		depCache.Lock()
		depCache.pkgs[l.build.name+"\x00"+lp.Dir] = pkg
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
	dirs         map[string]string // import path to directory
	found        map[string]int
	reached      map[string]*types.Named // by type string, so recursive generics end
	defined      map[string]bool
	problems     map[string]bool
	at           string // what is being recorded, for a problem
	// rhs is what each defined type of root is declared as, such as
	// Box[client] for type Public Box[client]: its type arguments are not
	// in the underlying type's methods.
	rhs map[*types.TypeName]types.Type
	// quiet: hasString only answers, and defines and reaches nothing.
	quiet bool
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
			if s.foreign(obj.Type()) {
				s.recordForeign(s.at+" value", obj.Type())
			} else if sig, ok := obj.Type().Underlying().(*types.Signature); ok {
				s.reach(obj.Type())
				if s.silentString(obj.Type(), sig) {
					s.found[s.at+" value "+types.TypeString(obj.Type(), s.qualifier)]++
				}
				s.record(s.at+s.callbackName(obj.Type()), sig)
			} else {
				// A variable that is or holds a string: its own entry, with
				// its type, so a changed type is a new entry.
				if s.hasString(obj.Type(), map[types.Type]bool{}) {
					s.found[s.at+" value "+types.TypeString(obj.Type(), s.qualifier)]++
				}
				if anonymousStruct(obj.Type()) {
					// The methods its embedded types promote, under its name.
					s.methods(rel, name, obj.Type())
					s.embeds(s.at, obj.Type(), "", map[string]bool{})
				}
			}
		case *types.Const:
			// A constant of a type of root: its methods are callable on it.
			// A constant's own string is a value, not an API: it has no
			// entry, except a string in its type's type arguments, which the
			// type's basic underlying type does not show. The string its type
			// is built from is the type's entry, which define makes here.
			s.hasString(obj.Type(), map[types.Type]bool{})
			if s.typeArgs(obj.Type()) {
				s.found[s.at+" value "+types.TypeString(obj.Type(), s.qualifier)]++
			}
		case *types.TypeName:
			switch t := obj.Type().(type) {
			case *types.Named:
				s.addTypeParams(s.at+" ", t.TypeParams())
			case *types.Alias:
				s.addTypeParams(s.at+" ", t.TypeParams())
			}
			if s.foreign(obj.Type()) {
				// An alias of a dependency's type: its own entry names it,
				// which defineAlias makes.
				s.hasString(obj.Type(), map[types.Type]bool{})
			} else if sig, ok := obj.Type().Underlying().(*types.Signature); ok {
				s.reach(obj.Type())
				// An alias's type arguments, along its chain: what its
				// signature cannot show. A defined type's are walked below.
				s.typeArgs(obj.Type())
				at := s.at
				if a, ok := obj.Type().(*types.Alias); ok {
					// An alias names what it stands for, as a callback does.
					at += s.callbackName(a.Rhs())
				}
				s.record(at, sig)
			}
			t := types.Unalias(obj.Type())
			n, ok := t.(*types.Named)
			switch {
			case !ok:
				// An alias of a type that is not named: walked as a variable
				// of that type is, so the types of root inside it are reached
				// and a dependency's methods are not listed. Only an anonymous
				// struct has methods to list under the alias's name.
				// An alias of a function literal type is listed above by
				// its parameters and results; an alias of an instantiated
				// generic alias of one, as Hook[string] for type Hook[T any]
				// = func(), has its own entry when only its type arguments
				// hold the string.
				if sig, _ := t.Underlying().(*types.Signature); sig == nil || !s.asks(sig) {
					// The alias's own entry, which defineAlias makes. The
					// answer gates only the entry: the type arguments along
					// the alias's chain are walked above whatever it is, and
					// the signature by its record.
					s.hasString(obj.Type(), map[types.Type]bool{})
				}
				if anonymousStruct(t) {
					s.methods(rel, name, t)
					s.embeds(s.at, t, "", map[string]bool{})
				}
			case !obj.IsAlias():
				s.methods(rel, name, t)
				switch n.Underlying().(type) {
				case *types.Struct, *types.Interface, *types.Signature:
					// Fields are out of scope; methods and signatures are
					// listed above. The type arguments it is declared with
					// are walked, as a parameter's are, and when one is built
					// from string, what it is declared as is an entry, since
					// neither the methods nor the signature name it.
					if s.typeArgs(s.rhs[obj]) {
						s.hasString(s.rhs[obj], map[types.Type]bool{}) // an alias's entry
						s.found[s.at+" type "+types.TypeString(s.rhs[obj], s.qualifier)] = 1
					}
					s.embeds(s.at, n, "", map[string]bool{})
				default:
					// A container, pointer or basic type: its definition is
					// its entry, the one define makes when a signature uses
					// it, made once.
					s.define(n)
				}
			case s.inRoot(n.Obj()):
				if !s.listed(n) {
					// An alias of a type whose methods, with these type
					// arguments, are not listed under its own name.
					s.methods(rel, name, t)
				}
				switch u := n.Underlying().(type) {
				case *types.Signature:
					// The signature is listed above under a key that names
					// the instantiated type; when it shows no string, the
					// alias's own entry names what it stands for.
					if s.silentString(n, u) {
						s.hasString(obj.Type(), map[types.Type]bool{})
					}
				case *types.Struct, *types.Interface:
					// As for a defined type above: the alias's own entry
					// names the instantiated type.
					s.hasString(obj.Type(), map[types.Type]bool{})
					s.embeds(s.at, n, "", map[string]bool{})
				default:
					// A container, pointer or basic type: the alias's own
					// entry names what it stands for.
					s.hasString(obj.Type(), map[types.Type]bool{})
				}
			}
		}
	}
}

// embeds records each type embedded in t, a struct or interface or a pointer
// to a struct, whose type arguments hold a string, as "key embeds R[string]",
// also below an embedded type of root, as "key embeds Outer > R[string]". An
// embedded type is part of the API, unlike the type of a plain field, and its
// type arguments may show in none of the methods it promotes; when they do,
// the promoted methods' keys list the string too, under their own names. Plain
// fields stay out of scope, and a dependency's type is not entered.
func (s *signatureScan) embeds(key string, t types.Type, path string, seen map[string]bool) {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	var embedded []types.Type
	switch u := t.Underlying().(type) {
	case *types.Struct:
		for i := range u.NumFields() {
			if f := u.Field(i); f.Embedded() {
				embedded = append(embedded, f.Type())
			}
		}
	case *types.Interface:
		for i := range u.NumEmbeddeds() {
			embedded = append(embedded, u.EmbeddedType(i))
		}
	}
	for _, e := range embedded {
		x := e
		if p, ok := types.Unalias(x).(*types.Pointer); ok {
			x = p.Elem()
		}
		step := path + types.TypeString(e, s.qualifier)
		if s.typeArgs(x) {
			s.found[key+" embeds "+step] = 1
		}
		n, ok := types.Unalias(x).(*types.Named)
		if !ok || !s.inRoot(n.Obj()) || seen[types.TypeString(n, nil)] {
			continue
		}
		seen[types.TypeString(n, nil)] = true
		s.embeds(key, n, step+" > ", seen)
	}
}

// typeArgs walks the type arguments of t, as hasString walks a parameter's:
// those of each alias in a chain of aliases and of the named type it ends at.
// It reports whether one is built from string. It is the one place that walks
// a type's arguments for the callers that do not walk the whole type, and it
// walks them whatever the answer of the caller is.
func (s *signatureScan) typeArgs(t types.Type) bool {
	found := false
	walk := func(args *types.TypeList) {
		for i := range args.Len() {
			if s.hasString(args.At(i), map[types.Type]bool{}) {
				found = true
			}
		}
	}
	for {
		switch x := t.(type) {
		case *types.Alias:
			// A key prints the alias's name, not what it stands for:
			// its definition is recorded, once.
			s.defineAlias(x)
			walk(x.TypeArgs())
			t = x.Rhs()
			continue
		case *types.Named:
			walk(x.TypeArgs())
			switch x.Underlying().(type) {
			case *types.Struct, *types.Interface:
				// Its fields are out of scope, its methods reached.
			default:
				if !s.listed(x) {
					// A key prints its name; a listed type's own
					// declaration is scanned under that name.
					s.define(x)
				}
			}
		}
		return found
	}
}

// silentString reports whether a callback type t is built from string only
// where its signature does not show it: in its type arguments, as Hook[string]
// for type Hook[T any] func(). Its instantiated type is then the entry. When
// the signature shows a string, its keys name the instantiated type already,
// so a changed type argument is a new entry without a second listing: the
// definition of a type of root among the arguments, which the walk makes.
func (s *signatureScan) silentString(t types.Type, sig *types.Signature) bool {
	// The type arguments are walked first and always; the signature is only
	// asked, quietly: walking it would define the named callbacks in it,
	// which the signature's own keys name already.
	held := s.typeArgs(t)
	return held && !s.asks(sig)
}

// asks is hasString without its entries: it defines and reaches nothing. Its
// answer decides only whether an entry is made, never whether a type is
// walked.
func (s *signatureScan) asks(t types.Type) bool {
	quiet := s.quiet
	s.quiet = true
	defer func() { s.quiet = quiet }()
	return s.hasString(t, map[types.Type]bool{})
}

// anonymousStruct reports whether t is a struct literal type or a pointer to
// one.
func anonymousStruct(t types.Type) bool {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	_, ok := t.(*types.Struct)
	return ok
}

// inRoot reports whether a type is declared under root.
func (s *signatureScan) inRoot(obj *types.TypeName) bool {
	return obj.Pkg() != nil && within(s.root, typesFset.Position(obj.Pos()).Filename)
}

// listed reports whether the methods of n are listed under its own name: an
// exported type, not instantiated, of a package under root that a consumer can
// import.
func (s *signatureScan) listed(n *types.Named) bool {
	obj := n.Obj()
	return s.inRoot(obj) && obj.Exported() && !isInternal(obj.Pkg().Path()) && n.TypeArgs().Len() == 0
}

// reach notes a named type of root an exported signature uses: when its
// methods, with these type arguments, are not listed under its own name, a
// consumer can still call them. It is kept as a type, with its type arguments,
// and those are walked.
func (s *signatureScan) reach(t types.Type) {
	if s.quiet {
		return
	}
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || !s.inRoot(n.Obj()) || s.listed(n) {
		return
	}
	key := s.canon(n) // two spellings of one instance are one
	if s.reached[key] != nil {
		return
	}
	if argDepth(n, 0) > maxArgDepth {
		// A generic type whose methods instantiate it deeper each time.
		s.problems[fmt.Sprintf("%s: type arguments nest deeper than %d: %s", s.at, maxArgDepth, types.TypeString(n.Origin(), s.qualifier))] = true
		return
	}
	s.reached[key] = n
	// Its type arguments are walked here, in the one place every branch that
	// stops at a type passes, so the types of root among them are reached.
	// Whether one holds a string is the caller's entry, which names the
	// instantiated type: hasString returns it with its own walk of the type
	// arguments, so the parameter, result, variable or definition that holds
	// the type is the entry; a callback, a variable of callback type and an
	// alias of one put the instantiated type in their keys (callbackName) or,
	// when the signature shows no string, are an entry of their own
	// (silentString); a defined callback type is "Name type <declared as>".
	s.typeArgs(n)
}

// maxArgDepth bounds how deeply a reached type's type arguments nest, so that a
// generic type that expands itself ends the scan.
const maxArgDepth = 8

// argDepth returns how deeply the types inside t nest below depth: every type
// argument and every composite level counts, a function's parameters and
// results, a pointer, slice, array, map, channel, struct, interface, union and
// what an alias stands for, so a generic type that instantiates itself deeper
// in any of them each time is bounded. The underlying type of a named type is
// not entered: it is finite, and may refer to itself.
func argDepth(t types.Type, depth int) int {
	if depth > maxArgDepth {
		return depth
	}
	deepest := depth
	in := func(ts ...types.Type) {
		for _, x := range ts {
			deepest = max(deepest, argDepth(x, depth+1))
		}
	}
	tuple := func(vars *types.Tuple) {
		for i := range vars.Len() {
			in(vars.At(i).Type())
		}
	}
	switch t := t.(type) {
	case *types.Alias:
		return argDepth(types.Unalias(t), depth)
	case *types.Named:
		for i := range t.TypeArgs().Len() {
			in(t.TypeArgs().At(i))
		}
	case *types.Pointer:
		in(t.Elem())
	case *types.Slice:
		in(t.Elem())
	case *types.Array:
		in(t.Elem())
	case *types.Chan:
		in(t.Elem())
	case *types.Map:
		in(t.Key(), t.Elem())
	case *types.Signature:
		tuple(t.Params())
		tuple(t.Results())
	case *types.Struct:
		for i := range t.NumFields() {
			in(t.Field(i).Type())
		}
	case *types.Interface:
		for i := range t.NumExplicitMethods() {
			in(t.ExplicitMethod(i).Type())
		}
		for i := range t.NumEmbeddeds() {
			in(t.EmbeddedType(i))
		}
	case *types.Union:
		for i := range t.Len() {
			in(t.Term(i).Type())
		}
	}
	return deepest
}

// methods records, under name, the exported methods a consumer can call on a
// value of t or a pointer to it, from its method set: so with the type's type
// arguments substituted, and with the methods promoted from embedded types,
// also those of another package. A promoted method is listed under the
// embedding type too, even when the embedded type is listed under its own
// name: the embedding type's API changes with what it embeds.
func (s *signatureScan) methods(rel, name string, t types.Type) {
	t = types.Unalias(t)
	var set *types.MethodSet
	_, isPointer := t.(*types.Pointer)
	if types.IsInterface(t) || isPointer {
		set = types.NewMethodSet(t)
	} else {
		set = types.NewMethodSet(types.NewPointer(t))
	}
	n, _ := t.(*types.Named)
	own := n != nil && name == n.Obj().Name()+s.canonArgs(n) && rel == s.rel(n.Obj().Pos())
	for i := range set.Len() {
		sel := set.At(i)
		m, ok := sel.Obj().(*types.Func)
		if !ok || !m.Exported() {
			continue
		}
		key := rel + ":" + name + "." + m.Name()
		from := receiver(m)
		switch {
		case n != nil && from != nil && from.Origin() == n.Origin() && own:
			// The type's own method, under its name, which carries its
			// type arguments.
			key = s.rel(m.Pos()) + ":" + name + "." + m.Name()
		case from != nil && from.TypeArgs().Len() > 0:
			// A method of an instantiated type listed under another
			// name, an alias, an embedding type or a variable: the
			// instance it comes from, so that a changed type argument
			// is a new entry.
			key += "(" + s.canon(from) + ")"
		}
		sig, ok := sel.Type().(*types.Signature)
		if !ok {
			s.problems[fmt.Sprintf("%s: a method the scan cannot classify: %v", key, sel)] = true
			continue
		}
		s.at = rel + ":" + name
		s.record(key, sig)
	}
}

// canon prints t as types.TypeString does, with every alias resolved at any
// depth. A method of an instantiated type is keyed by its type arguments
// printed so, and so is the reached type: two spellings of one type, as
// client[int] and client[id] for type id = int, are one entry, and a changed
// alias, type id = bool, is a new one. An alias's definition would not do:
// it is an entry only when what it stands for holds a string.
func (s *signatureScan) canon(t types.Type) string {
	list := func(ts []types.Type, sep string) string {
		var parts []string
		for _, x := range ts {
			parts = append(parts, s.canon(x))
		}
		return strings.Join(parts, sep)
	}
	switch t := t.(type) {
	case *types.Alias:
		return s.canon(types.Unalias(t))
	case *types.Named:
		name := t.Obj().Name()
		if pkg := t.Obj().Pkg(); pkg != nil {
			name = s.qualifier(pkg) + "." + name
		}
		return name + s.canonArgs(t)
	case *types.Pointer:
		return "*" + s.canon(t.Elem())
	case *types.Slice:
		return "[]" + s.canon(t.Elem())
	case *types.Array:
		return fmt.Sprintf("[%d]%s", t.Len(), s.canon(t.Elem()))
	case *types.Map:
		return "map[" + s.canon(t.Key()) + "]" + s.canon(t.Elem())
	case *types.Chan:
		prefix := map[types.ChanDir]string{types.SendRecv: "chan ", types.SendOnly: "chan<- ", types.RecvOnly: "<-chan "}[t.Dir()]
		return prefix + "(" + s.canon(t.Elem()) + ")"
	case *types.Signature:
		return "func" + s.canonSignature(t)
	case *types.Struct:
		var fields []string
		for i := range t.NumFields() {
			f := t.Field(i)
			field := s.canon(f.Type())
			if !f.Embedded() {
				field = f.Name() + " " + field
			}
			if tag := t.Tag(i); tag != "" {
				field += " " + strconv.Quote(tag)
			}
			fields = append(fields, field)
		}
		return "struct{" + strings.Join(fields, "; ") + "}"
	case *types.Interface:
		var elems []string
		for i := range t.NumExplicitMethods() {
			m := t.ExplicitMethod(i)
			elems = append(elems, m.Name()+s.canonSignature(m.Signature()))
		}
		for i := range t.NumEmbeddeds() {
			elems = append(elems, s.canon(t.EmbeddedType(i)))
		}
		return "interface{" + strings.Join(elems, "; ") + "}"
	case *types.Union:
		var terms []string
		for i := range t.Len() {
			term := s.canon(t.Term(i).Type())
			if t.Term(i).Tilde() {
				term = "~" + term
			}
			terms = append(terms, term)
		}
		return strings.Join(terms, " | ")
	case *types.Tuple:
		var ts []types.Type
		for i := range t.Len() {
			ts = append(ts, t.At(i).Type())
		}
		return "(" + list(ts, ", ") + ")"
	}
	return types.TypeString(t, s.qualifier)
}

// canonArgs prints the type arguments of n, resolved as canon does, or
// nothing for a type without them.
func (s *signatureScan) canonArgs(n *types.Named) string {
	if n.TypeArgs().Len() == 0 {
		return ""
	}
	var args []string
	for i := range n.TypeArgs().Len() {
		args = append(args, s.canon(n.TypeArgs().At(i)))
	}
	return "[" + strings.Join(args, ", ") + "]"
}

// canonSignature prints a signature's parameters and results as canon
// prints types, without names: a name is not part of the type.
func (s *signatureScan) canonSignature(sig *types.Signature) string {
	params := s.canon(sig.Params())
	if sig.Variadic() {
		last := sig.Params().At(sig.Params().Len() - 1).Type().(*types.Slice)
		params = strings.TrimSuffix(params, "[]"+s.canon(last.Elem())+")") + "..." + s.canon(last.Elem()) + ")"
	}
	switch sig.Results().Len() {
	case 0:
		return params
	case 1:
		return params + " " + s.canon(sig.Results().At(0).Type())
	}
	return params + " " + s.canon(sig.Results())
}

// receiver returns the named type that declares m, with its type arguments, or
// nil for a method of an interface literal.
func receiver(m *types.Func) *types.Named {
	recv := m.Signature().Recv()
	if recv == nil {
		return nil
	}
	t := types.Unalias(recv.Type())
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, _ := t.(*types.Named)
	return n
}

// record records the strings in sig's parameters and results under function.
// callbackName is what a callback of type t adds to its key: its own type in
// parentheses when that is a named type or an alias, so a change to another
// type with the same signature is a new entry, and nothing for a literal
// function type, which is its parameters and results.
func (s *signatureScan) callbackName(t types.Type) string {
	if _, literal := t.(*types.Signature); literal {
		return ""
	}
	return "(" + types.TypeString(t, s.qualifier) + ")"
}

func (s *signatureScan) record(function string, sig *types.Signature) {
	s.addSignature(function, "", sig, map[*types.Signature]bool{})
}

// foreign reports whether t names a type declared outside root, such as a
// dependency's named function type. Its methods and its signature are that
// dependency's API, not this module's.
func (s *signatureScan) foreign(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && !s.inRoot(n.Obj())
}

// recordForeign records a value of a type declared outside root as a whole,
// under the type's name, when the type is built from string: a change of type
// is then a new entry. hasString still reaches the types of root among its
// type arguments.
func (s *signatureScan) recordForeign(key string, t types.Type) {
	if s.hasString(t, map[types.Type]bool{}) {
		s.found[key+" "+types.TypeString(t, s.qualifier)]++
	}
}

func (s *signatureScan) addSignature(function, prefix string, sig *types.Signature, seen map[*types.Signature]bool) {
	s.addTypeParams(function+" "+prefix, sig.TypeParams())
	s.addVars(function, prefix, "param", sig.Params(), sig.Variadic(), seen)
	s.addVars(function, prefix, "result", sig.Results(), false, seen)
}

// addTypeParams records each type parameter whose constraint is built from
// string, as "typeparam<n>=Name constraint", so that a changed constraint is a
// new entry.
func (s *signatureScan) addTypeParams(key string, list *types.TypeParamList) {
	for i := range list.Len() {
		tp := list.At(i)
		if s.constraintHasString(tp.Constraint(), map[types.Type]bool{}) {
			s.found[fmt.Sprintf("%stypeparam%d=%s %s", key, i+1, tp.Obj().Name(), types.TypeString(tp.Constraint(), s.qualifier))]++
		}
	}
}

// addVars records each string in vars under its kind and position, with its
// name when it has one: "param<n>=name" or "result<n>", and a variadic one's
// type as "...elem", so that a string that moves, or turns from a parameter
// into a result, is new. A callback is not recorded as a whole: each string it
// takes or returns is, as "param<n>=callback.param<m>=name" at every depth, so
// that a string added to a reviewed callback, or moved in it, is new.
func (s *signatureScan) addVars(function, prefix, kind string, vars *types.Tuple, variadic bool, seen map[*types.Signature]bool) {
	for i := range vars.Len() {
		v := vars.At(i)
		value := fmt.Sprintf("%s%d", kind, i+1)
		if name := v.Name(); name != "" && name != "_" {
			value += "=" + name
		}
		typ := types.TypeString(v.Type(), s.qualifier)
		if slice, ok := v.Type().(*types.Slice); ok && variadic && i == vars.Len()-1 {
			typ = "..." + types.TypeString(slice.Elem(), s.qualifier)
		}
		if argDepth(v.Type(), 0) > maxArgDepth {
			s.problems[fmt.Sprintf("%s: type arguments nest deeper than %d: %s", s.at, maxArgDepth, typ)] = true
			continue
		}
		if s.foreign(v.Type()) {
			if s.hasString(v.Type(), map[types.Type]bool{}) {
				s.found[function+" "+prefix+value+" "+typ]++
			}
			continue
		}
		if cb, ok := v.Type().Underlying().(*types.Signature); ok {
			s.reach(v.Type())
			if s.silentString(v.Type(), cb) {
				s.found[function+" "+prefix+value+" "+typ]++
			}
			value += s.callbackName(v.Type())
			if !seen[cb] { // a recursive function type
				seen[cb] = true
				s.addSignature(function, prefix+value+".", cb, seen)
				delete(seen, cb)
			}
			continue
		}
		if s.hasString(v.Type(), map[types.Type]bool{}) {
			s.found[function+" "+prefix+value+" "+typ]++
		}
	}
}

// hasString reports whether t is or is built from string. It follows named
// types, except into structs and interfaces, and every type argument. An
// anonymous struct is built from string also when a method it promotes takes or
// returns one. A type it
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
		// The key prints the alias's name: what it stands for has an entry
		// of its own, and so do the aliases in its type arguments and on its
		// right-hand side.
		s.defineAlias(t)
		var args []types.Type
		for i := range t.TypeArgs().Len() {
			args = append(args, t.TypeArgs().At(i))
		}
		found := some(args...)
		if rhs, ok := t.Rhs().(*types.Alias); ok {
			// The type arguments of the next alias in the chain, which
			// what the chain ends at does not show.
			found = some(rhs) || found
		}
		return some(types.Unalias(t)) || found
	case *types.Named:
		if seen[t] {
			return false
		}
		seen[t] = true
		if argDepth(t, 0) > maxArgDepth {
			s.problems[fmt.Sprintf("%s: type arguments nest deeper than %d: %s", s.at, maxArgDepth, types.TypeString(t.Origin(), s.qualifier))] = true
			return false
		}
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
		s.define(t)
		return some(t.Underlying()) || found
	case *types.TypeParam:
		if seen[t] {
			return false
		}
		seen[t] = true
		return s.constraintHasString(t.Constraint(), seen)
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
		found := false
		for i := range t.TypeParams().Len() {
			if s.constraintHasString(t.TypeParams().At(i).Constraint(), seen) {
				found = true
			}
		}
		return some(append(vars(t.Params()), vars(t.Results())...)...) || found
	case *types.Struct:
		if seen[t] {
			return false
		}
		seen[t] = true
		var ts []types.Type
		for i := range t.NumFields() {
			ts = append(ts, t.Field(i).Type())
		}
		// An anonymous struct has no name to list its promoted methods
		// under: one built from string makes the whole struct an entry.
		set := types.NewMethodSet(types.NewPointer(t))
		for i := range set.Len() {
			if m := set.At(i).Obj(); m.Exported() {
				ts = append(ts, set.At(i).Type())
			}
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

// constraintHasString reports whether a constraint's type set can hold a
// string. A named interface, which hasString leaves to the method scan, is
// read here through its embedded type terms, also through a named interface
// it embeds, an alias, or an interface of another package. Interfaces cannot
// embed themselves, so the walk ends.
func (s *signatureScan) constraintHasString(t types.Type, seen map[types.Type]bool) bool {
	found := s.hasString(t, seen)
	if union, ok := t.(*types.Union); ok {
		for i := range union.Len() {
			if s.constraintHasString(union.Term(i).Type(), seen) {
				found = true
			}
		}
		return found
	}
	iface, ok := types.Unalias(t).Underlying().(*types.Interface)
	if !ok {
		return found
	}
	for i := range iface.NumEmbeddeds() {
		if s.constraintHasString(iface.EmbeddedType(i), seen) {
			found = true
		}
	}
	// A named constraint of the module has its definition as an entry, as a
	// named type has, so a change of its type terms is a new entry. A
	// dependency's constraint stays named only.
	if n, ok := types.Unalias(t).(*types.Named); ok && found && !s.quiet && s.inRoot(n.Origin().Obj()) {
		o := n.Origin()
		key := s.rel(o.Obj().Pos()) + ":" + o.Obj().Name() + " type " + types.TypeString(o.Underlying(), s.qualifier)
		s.found[key] = 1
	}
	return found
}

// define records the definition of a named type of root that a signature uses,
// when it is built from string: "path:Name type underlying". An entry names
// its type, so a change behind the name is a new entry too.
func (s *signatureScan) define(n *types.Named) {
	o := n.Origin()
	if s.quiet || !s.inRoot(o.Obj()) {
		return
	}
	key := s.rel(o.Obj().Pos()) + ":" + o.Obj().Name() + " type " + types.TypeString(o.Underlying(), s.qualifier)
	if s.defined[key] {
		return
	}
	s.defined[key] = true
	if s.hasString(o.Underlying(), map[types.Type]bool{o: true}) {
		s.found[key] = 1
	}
	// What it is declared as, when a string is in its type arguments, which
	// the underlying type need not show: type login Hook[string] for type
	// Hook[T any] func(user string).
	if rhs := s.rhs[o.Obj()]; rhs != nil && s.typeArgs(rhs) {
		s.found[s.rel(o.Obj().Pos())+":"+o.Obj().Name()+" type "+types.TypeString(rhs, s.qualifier)] = 1
	}
}

// defineAlias records an alias of root that a signature uses, when what it
// stands for is built from string: "path:Name type right-hand side". The
// right-hand side may name another alias, which is followed in turn.
func (s *signatureScan) defineAlias(a *types.Alias) {
	o := a.Origin()
	if s.quiet || !s.inRoot(o.Obj()) {
		return
	}
	key := s.rel(o.Obj().Pos()) + ":" + o.Obj().Name() + " type " + types.TypeString(o.Rhs(), s.qualifier)
	if s.defined[key] {
		return
	}
	s.defined[key] = true
	if s.hasString(o.Rhs(), map[types.Type]bool{}) {
		s.found[key] = 1
	}
}

// qualifier names a package in a type: by its path in the module, or by its
// import path outside it.
func (s *signatureScan) qualifier(p *types.Package) string {
	if dir, ok := s.dirs[p.Path()]; ok && within(s.module, dir) {
		return relTo(s.module, dir)
	}
	return p.Path()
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
		if len(fields) < 3 || !strings.Contains(fields[0], ":") {
			t.Errorf("%s:%d: want \"path:function value type\", got %q", stringSignatures, line, scanner.Text())
			continue
		}
		list[strings.Join(fields, " ")]++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read the string list: %v", err)
	}
	return list
}
