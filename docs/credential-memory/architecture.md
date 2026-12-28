# Credential memory architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

go-auth holds the credentials it works with in locked memory. Passwords, PINs,
one-time passwords, shared secrets, service-account passwords, API keys, OTP
seeds, OAuth client secrets and OAuth tokens are each a
[go-enclave](https://github.com/jeremyhahn/go-enclave) `enclave.ByteAccess`.
No authenticator takes a password as a `string`, and no secret configuration
field is a `string`.

A few values cross the exported API as strings. Most of them start or end as
text:

- OAuth authorization codes, which arrive in a redirect URL.
- The base32 seed given to `otp.DecodeSeed`.
- The output of `otp.EncodeSecret`, and of the OTP authenticator's `Generate`
  and `ProvisioningURI`.
- The password given to `Bind` on the connection that `ldap.WithDialContext`
  supplies. That option is a test seam. The string is lent for the call: go-auth
  zeroes its buffer when `Bind` returns.

The reviewed list is `stringCredentials` in
[string_credentials_test.go](../../test/ci/string_credentials_test.go), with the
residue ID and the reason for each entry.

TLS client private keys are also outside this rule. A backend takes them in a
`*tls.Config`, such as the RADIUS EAP-TLS client certificate, and they stay in
ordinary Go memory.

Identifiers are not credentials and stay `string`: usernames, bind DNs, OAuth
client IDs, Yubico client IDs and token labels.

See [engineering.md](engineering.md) for the ownership contract and
[user.md](user.md) for how to build an enclave and size the memory limit.

## What a memory enclave is

A memory enclave is an `enclave.ByteAccess` interface value with the methods
`Size`, `IsAlive`, `Destroy`, `WithBytes`, `EqualTo` and `Backend`. `enclave.NewMemory`,
`enclave.NewMemoryCopy` and `enclave.NewMemorySized` build one. It holds
plaintext in a page-aligned region that is:

- locked with `mlock(2)`, so it is not swapped;
- left out of core dumps, where the kernel allows it;
- fenced by inaccessible guard pages, with a canary in the unused space in front
  of the data. Data that fills its pages exactly leaves no space for one;
- read-only once frozen.

`Destroy` zeroes the region and unmaps it. It returns an error when it cannot
finish, so check the result. An enclave prints as a redacted placeholder, not
as its contents.

A nil `enclave.ByteAccess` is not a destroyed enclave: calling a method on it
panics. Check for nil before you call a method on a credential that may be
absent.

The enclave is **locked-only**: it performs no cryptography. It has no sealing
key, no cipher and no hash, so the protected-memory layer sits outside the
FIPS 140-3 boundary question. What a FIPS deployment restricts is the primitive
a backend keys with the borrowed credential; see [FIPS 140-3](../fips/engineering.md#refusals-by-component).

When the kernel refuses to lock memory, every constructor fails **closed** with
an error matching `enclave.ErrLockedMemoryUnavailable`. go-auth never falls back
to ordinary memory. It returns that error to the caller, with one exception:
`GetIdentityClaims` in `pkg/oauth` ignores a failed UserInfo step, whatever the
cause, and returns the claims it has.

## Data flow

```text
 caller                        go-auth                       dependency
 ------                        -------                       ----------
 []byte -- NewMemory --> enclave
                            |
        long-lived secret   |--> constructor owns it --> Close destroys it
                            |
        per-call credential '--> Authenticate borrows it
                                     |
                                     |-- WithBytes: []byte ----> primitive
                                     '-- transient string -----> string-only API
                                         (wiped on return)
```

1. The caller moves the credential into an enclave.
2. A long-lived secret goes to a constructor, which takes ownership. A per-call
   credential is lent for the length of the call.
3. The backend reads the plaintext inside `WithBytes`. The slice it gets
   aliases the locked pages and is valid only inside that callback.
4. If a dependency accepts only a `string`, or keeps its own copy, that site is
   registered as a residue.
5. The owner destroys the enclave: the caller for a borrowed credential, the
   authenticator's `Close` for one it owns, and `Service.Login` for the
   credentials in its request.

## Boundaries

go-auth deliberately does not:

- fall back to ordinary memory when locking fails;
- raise `RLIMIT_MEMLOCK` or change any other process limit;
- wipe every enclave in the process. go-enclave's `WipeAll` also reaches
  enclaves go-auth did not create, so calling it is the program's decision;
- wipe a Go string the caller already holds;
- fork a dependency to remove the copies it makes.

## Where plaintext still leaves locked memory

Some dependencies accept a credential only as a `string`, or keep their own
copy. Those places are finite. The
[credential residue register](../security/credential-residues.md) describes
each one: its cause, how long the plaintext lives and what would remove it. CI
tests compare each use of `WithBytes` and `credential.WithTransientString` in
`pkg/` with a checked-in allow list, which gives it a residue ID or marks it
`internal`. They also check the strings in the exported API and the rows of the
register; see [the residue gate](engineering.md#the-residue-gate).

For LDAP binds, the TACACS+ password reply, PAM conversations, PKCS #11 logins
and YubiCloud requests, go-auth lends the dependency a `string` backed by a heap
buffer. It zeroes that buffer as soon as the dependency returns
(`credential.WithTransientString` in `pkg/internal/credential`). Copies the
dependency made are its own, and the register bounds them.

A YubiCloud request carries the OTP in its URL, so copies of the OTP stay on the
heap until they are collected. See R5 in the register.

OAuth differs. JWT parsing and `Authorization` headers need ordinary strings,
which stay on the heap until they are collected. The register lists them
under R5.

## Trust boundaries

**The caller's heap.** A credential is protected from the moment it enters an
enclave. A `[]byte` passed to `enclave.NewMemory` is wiped; a string it was
converted from is not.

**Dependencies.** Protocol libraries, PAM modules and PKCS #11 modules see
plaintext. Once they have it, its lifetime is theirs.

**Injected collaborators.** A session or validator the program supplies
receives a borrowed enclave. An LDAP connection supplied through
`ldap.WithDialContext` receives a transient string instead. go-auth relies on
each of them to keep nothing after it returns.

## What it does not defend against

An attacker who can execute code in the process, or attach a debugger, can read
a credential while it is borrowed. Locked memory defends a value's *residency*:
swap, core dumps, crash reporters, heap snapshots and the copies a
garbage-collected runtime leaves behind. It does not defend against a live
adversary in the address space.

Values derived from a credential inside a primitive, such as the ipad/opad
blocks `crypto/hmac` keeps or an MD5 state, are covered by the register, not by
the enclave.

## Decisions

**One credential type for every backend.** Each backend takes
`enclave.ByteAccess`. A parallel `string` API would be easier to call, but it
would leave a copy nobody can wipe, so there is none.

**Borrowing through a callback.** Plaintext is reached only inside `WithBytes`.
An accessor that returned the slice would let it outlive the lock.

**Constructors own, calls borrow.** An authenticator uses its secret for its
whole life, so it must control when that secret is destroyed. A per-call
credential may be needed again by the caller, for example to try another
backend.

**Fail closed.** A fallback to ordinary memory would hide the loss of
protection. An error makes the operator fix the limit.

**Accept, document, gate.** Copies that a third-party API forces are registered
and checked in CI. Forking each library would trade a bounded exposure for a
maintenance burden.
