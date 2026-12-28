# TPM 2.0 user guide

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Accept a login only if this machine's TPM releases a sealed object.

## Prerequisites

- A TPM 2.0 device. Use `/dev/tpmrm0`, the kernel resource manager, rather than
  `/dev/tpm0`, which allows one user at a time. A software TPM works for tests.
- Permission to open it. Many distributions grant this to the `tss` group.
- `tpm2-tools`, to seal the object.
- Enough lockable memory for the credentials. See
  [operational requirements](../credential-memory/user.md#operational-requirements).
- A TPM provider in your application. go-auth does not include one. The
  [integration test](../../test/integration/tpm2/tpm2_integration_test.go) shows
  the TPM calls, but do not copy it unchanged. It does not use the context, and it
  maps errors by their text, so it can report another failure, such as a TPM
  lockout, as a wrong password. Follow
  [the provider contract](engineering.md#provider-contract).

## Seal an object

First create a parent key and store it. These commands write to persistent
handles, so pick ones that are free (`tpm2_getcap handles-persistent`).

```bash
tpm2_createprimary -C o -g sha256 -G rsa -c primary.ctx
tpm2_evictcontrol -C o -c primary.ctx 0x81000000
```

Then seal random data to the current value of PCR 7:

```bash
tpm2_pcrread sha256:7 -o pcr.dat
tpm2_createpolicy --policy-pcr -l sha256:7 -f pcr.dat -L pcr.policy
head -c 32 /dev/urandom | tpm2_create -C 0x81000000 -g sha256 -i- \
    -L pcr.policy -a "fixedtpm|fixedparent" -u sealed.pub -r sealed.priv
tpm2_load -C 0x81000000 -u sealed.pub -r sealed.priv -c sealed.ctx
tpm2_evictcontrol -C o -c sealed.ctx 0x81000001
```

The `-a` list leaves out `userwithauth`, so the policy is the only way to unseal
the object. With `userwithauth` set, the object's password alone unseals it and
the PCRs are not checked. Inspect the result with `tpm2_readpublic -c
0x81000001`.

This object needs no password. For a password alone, replace the `-L` and `-a`
options with `-p <password>`. To require both, the policy itself must include
the password (`tpm2_policypassword` or `tpm2_policyauthvalue`), and your
provider must satisfy that policy.

## Choose PCRs

| PCRs | Typically measure |
|---|---|
| 0–7 | Firmware, its configuration, and secure boot state (7) |
| 8–15 | Boot loader and operating system |
| 16–23 | Debug, dynamic launch and application use |

More PCRs detect more changes and need resealing more often. Start with 7, or
with 0, 1 and 7. PCRs 0 to 7 do not cover the whole boot chain: 8 and 9 commonly
cover what the boot loader loads, such as the kernel. Avoid PCRs that change often.

Use the SHA-256 bank unless you have a reason not to; avoid SHA-1. With
`GODEBUG=fips140=only`, `NewAuthenticator` refuses `HashAlgorithm: "SHA1"` with
`tpm2.ErrFIPSUnsupported`. Before you turn that mode on,
[seal the object](#seal-an-object) again to a SHA-256, SHA-384 or SHA-512 bank.

## Log in

`newProvider` stands for your own provider's constructor.

```go
auth, err := tpm2.NewAuthenticator(tpm2.Config{
	DevicePath:    "/dev/tpmrm0",
	SealedHandle:  0x81000001,
	PCRSelection:  []int{7}, // the PCRs used when sealing
	HashAlgorithm: "SHA256",
}, newProvider())
if err != nil {
	return err
}

// raw holds the password bytes you read; NewMemory wipes them.
password, err := enclave.NewMemory(raw)
if err != nil {
	return err
}
defer password.Destroy()

ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
defer cancel()
err = auth.Authenticate(ctx, password)
```

A password is required even when the object does not use one. It cannot be
empty: `enclave.NewMemory` refuses empty data. Whether a deadline stops a slow
TPM depends on your provider. [Credentials](../credential-memory/user.md) explains how to
hold the password.

Create the authenticator once and reuse it. Each login opens its own session.

To avoid passing the provider each time, install it once at start-up with
`tpm2.SetSystemTPMProvider`, then pass `nil` to `NewAuthenticator`.

## Handle failures

The three `tpm2` errors below come from your provider, if it follows the
contract:

```go
switch {
case err == nil:
	// logged in
case errors.Is(err, tpm2.ErrPCRMismatch):
	// the platform changed since the object was sealed
case errors.Is(err, tpm2.ErrInvalidPassword):
	// wrong password
case errors.Is(err, tpm2.ErrTPMUnavailable):
	// no TPM, or no permission
case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
	// cancelled, or out of time
default:
	// anything else
}
```

`examples/tpm2` is a runnable program with a simulated TPM. It shows a login, a
wrong password and a changed platform, and needs no device.

## Use it with the login service

The login service in `pkg/api` runs one or more backends. The
[login service guide](../service-api/user.md) shows it with several backends.

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendTPM2, Handler: api.TPM2(auth)},
	},
})
if err != nil {
	// Login was not reached, so the password is still yours to destroy.
	return errors.Join(err, password.Destroy())
}

err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendTPM2,
	Username: "alice",  // required, but not checked against the TPM
	Password: password, // Login takes ownership and destroys it
})
```

## Reseal after an update

Firmware, boot loader or secure boot changes alter PCR values, and the old
object stops unsealing. After an update you trust:

1. Boot into the new state.
2. Remove the old object: `tpm2_evictcontrol -C o -c 0x81000001`.
3. Seal a new object as above. The parent key is still stored, so start at
   `tpm2_pcrread`.

Keep another way to log in for the time in between.

## Protect the object

- Set a TPM owner password, so that others cannot replace persistent objects.
- Use a strong password for objects that rely on one.
- Treat an unexpected PCR mismatch as a possible compromise until you can
  explain it.

## Troubleshooting

| Message | What to do |
|---|---|
| `tpm2: system provider unavailable; …` | Pass your provider, or install it with `tpm2.SetSystemTPMProvider`. |
| `tpm2: unavailable under FIPS 140-only mode: …` | `HashAlgorithm` is `SHA1`. Seal the object to a SHA-256, SHA-384 or SHA-512 bank and configure that one. See [FIPS 140-3](../fips/user.md). |
| `tpm2: device unavailable` | Check `ls -l /dev/tpm*`, your group membership, and that firmware enables the TPM. With `/dev/tpm0`, check that no other process holds it. |
| `tpm2: pcr policy validation failed` | Find out what changed: firmware (PCRs 0–7), boot configuration (1 and 7) or the operating system (8 and 9). Check that `PCRSelection` and `HashAlgorithm` match the ones used for sealing. Reseal if the change is legitimate. |
| `tpm2: invalid authorization` | Check the password, and that the object was sealed with it. |
| `tpm2: invalid sealed object handle` | List the handles with `tpm2_getcap handles-persistent`. |

## References

- [TPM 2.0 library specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [go-tpm](https://github.com/google/go-tpm)
- [tpm2-tools](https://github.com/tpm2-software/tpm2-tools)
- [PCR allocation](https://trustedcomputinggroup.org/wp-content/uploads/TCG_PCClient_PFP_r1p05_v23_pub.pdf)
