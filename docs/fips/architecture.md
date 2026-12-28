# FIPS 140-3 architecture

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Some authentication protocols require MD5 or SHA-1, which FIPS 140-3 does not
approve for these uses. When the Go runtime enforces FIPS 140-3, it panics as
soon as such code runs. go-auth turns that panic into a typed error, returned
when the component is created. It refuses a SHA-1 PCR bank in the same way,
although the TPM and not the Go runtime computes that digest.

This document covers how go-auth behaves under the Go runtime's FIPS modes. It
makes no claim that go-auth is FIPS validated or certified. Validation applies
to a cryptographic module, which here is the
[Go Cryptographic Module](https://go.dev/doc/security/fips140), and not to this
library.

See [engineering](engineering.md) for the rules each package follows and
[user](user.md) for how to deploy.

## `on` and `only`

The `GODEBUG` setting `fips140` has two modes that matter here:

| Mode | Non-approved algorithms | go-auth |
|---|---|---|
| `fips140=on` | Still permitted, except in `crypto/tls` | Refuses nothing |
| `fips140=only` | Panic or return an error | Refuses the components listed in [engineering](engineering.md#refusals-by-component) |

In both modes, Go's `crypto/tls` negotiates only approved protocol versions,
cipher suites, signature algorithms and key exchanges. This applies to every
TLS connection that go-auth opens. A server that offers nothing approved fails
the handshake, and the error is not `ErrFIPSUnsupported`.

In this folder, "FIPS is activated" means that the runtime refuses non-approved
algorithms, as it does under `fips140=only`.

CI tests with `GOFIPS140=latest` and `GODEBUG=fips140=only`. Under `on`, a test
that uses MD5 or SHA-1 passes, so the job would be green while a protected path
used a prohibited algorithm. Under `only`, the same test fails.

Go describes `only` as a best-effort mode for testing, assessment and
debugging, and does not intend it for production. Read
[Go's guidance](https://go.dev/doc/security/fips140) before choosing a mode for
a deployment. go-auth does not choose one for you.

## One artifact, activated at deployment

go-auth has one build shape for FIPS and non-FIPS deployments. There is no FIPS
build tag, and no package is left out of a FIPS build. Whether FIPS is
activated depends on how the binary runs, not on which source files it
contains.

This follows two company rulings. FIPS boundary ruling 1 asks for one artifact
for both markets. FIPS product ruling 7 asks that a component with no approved
option is disabled with a clear typed error.

`GOFIPS140` selects the version of the Go Cryptographic Module at build time
and turns `fips140=on` on by default. It does not activate the refusals. A
plain build run under `fips140=only` refuses the same components.

```text
package initialization
    |
    v
run the component's primitive once, over a fixed input,
and keep the answer
    |
constructor
    |
    +-- the runtime allowed it  --> continue with normal construction
    |
    +-- the runtime refused it  --> destroy any credential,
                                    return ErrFIPSUnsupported
```

The refusal comes from the constructor, so a service that creates its backends
at startup fails there and not on the first login. An OTP authenticator holds
one user's seed, so its refusal appears when it is created for that user.
go-auth never falls back to the non-approved primitive silently.

## Detecting activation

Each refusing package runs the one primitive it would refuse, over a fixed
input that is not secret, once, when the package is initialized. If the runtime
refuses, FIPS is activated. This measures the condition itself, however it was
set.

The answer is the process's setting. Package initialization runs before any
caller can enter `crypto/fips140.WithoutEnforcement`, and the gate does not
follow a goroutine's enforcement state afterwards. A caller inside
`WithoutEnforcement` is therefore refused as well. A probe on first use would
instead take its answer from whichever goroutine called first, and a first call
inside `WithoutEnforcement` would switch the refusal off for the whole process.

`crypto/fips140.Enabled()` answers a different question. Measured on Go 1.27.5:

| Build | `GODEBUG` | `fips140.Enabled()` | HMAC-MD5 |
|---|---|---|---|
| plain | *(none)* | false | works |
| plain | `fips140=on` | true | works |
| plain | `fips140=only` | true | panics |
| `GOFIPS140=latest` | *(none)* | **true** | **works** |
| `GOFIPS140=latest` | `fips140=on` | true | works |
| `GOFIPS140=latest` | `fips140=only` | true | panics |

The alternatives were rejected for these reasons:

| Alternative | Why not |
|---|---|
| `fips140.Enabled()` | It reports that FIPS mode is in use, which is true by default in every `GOFIPS140=latest` binary. It would disable these backends in deployments that are entitled to use them |
| Reading `GODEBUG` from the environment | It misses a `//go:debug fips140=only` directive compiled into the main package, and a `godebug` line in `go.mod` |
| `fips140.Enforced()` | It does tell `only` from `on`, but it reports per-goroutine state that `fips140.WithoutEnforcement` switches off, and it does not say which primitives the runtime refuses |

## Exemptions

An exemption means that an external format or protocol requires a non-approved
primitive. go-auth does not treat that use as a defect, because it cannot
choose another primitive and still speak the protocol. The primitive is still
kept out of the path that runs when FIPS is activated.

An exemption is a statement about this library's design. Whether a deployment
may use an exempt component is for that deployment's own compliance assessment.

Four components have one: RADIUS, TACACS+, YubiCloud and OTP with SHA-1.
[Engineering](engineering.md#refusals-by-component) lists the primitive, the
specification that requires it and the exact scope of each refusal.

The SHA-1 PCR bank in `pkg/tpm2` is refused too, but it is not an exemption:
TPM 2.0 also has SHA-2 banks, so nothing requires SHA-1.

## Credentials in locked memory

go-auth holds credentials as `enclave.ByteAccess` values from go-enclave; see
[credentials](../credential-memory/architecture.md). A private key inside a `tls.Config` that the
application supplies is not held this way. A memory enclave relies on locked
pages, guard pages, a random canary and a wipe. It uses no cipher, no hash and
no key, so this layer has nothing for FIPS activation to refuse.
Activation restricts only the primitives listed in
[engineering](engineering.md#refusals-by-component).

If the kernel refuses to lock the memory, construction fails with
`enclave.ErrLockedMemoryUnavailable`. There is no fallback to ordinary memory.

## Trust boundaries

- **The runtime decides.** go-auth observes whether the runtime refuses a
  primitive. It does not turn FIPS on or off.
- **The cryptography is Go's.** Whether a module version is validated, and
  for which platforms, is outside this library.
- **Injected code is the caller's.** go-auth does not inspect the algorithms
  used by a validator, dialer or handler that the application supplies.
