# Using PAM

> **Status: NORMATIVE** · Scope: go-auth · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Use this backend to check logins against the accounts and rules the host
already uses, such as local users or a directory configured through PAM.

## Before you start

You need:

- a host with PAM, and its development headers on the build machine:

  ```bash
  sudo apt-get install libpam0g-dev   # Debian, Ubuntu
  sudo dnf install pam-devel          # Fedora, RHEL
  ```

- a build with cgo enabled:

  ```bash
  CGO_ENABLED=1 go build ./...
  ```

- a PAM service file, normally in `/etc/pam.d/`;
- a process with the privileges the service's modules need. Some modules need
  root or group membership to check other users' passwords.

## Create a PAM service

Give the application its own service instead of borrowing `login` or `sshd`,
whose rules can change for unrelated reasons. For example, `/etc/pam.d/myapp`:

```
auth     required  pam_unix.so
account  required  pam_unix.so
```

Only `auth` and `account` rules are used; `password` and `session` rules have no
effect. When choosing modules:

- keep an `account` rule, so expired accounts are refused;
- avoid the `nullok` option, which is meant to allow empty passwords;
- consider a lockout module such as `pam_faillock.so` to slow password
  guessing;
- do not add a module that asks for a separate one-time code. Every hidden
  prompt is answered with the password. For a second factor, use
  [OTP](../otp/user.md) alongside PAM.

## Check a login

```go
package main

import (
	"context"
	"log"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/pam"
)

func main() {
	auth, err := pam.NewAuthenticator("myapp", nil) // nil selects the host's PAM
	if err != nil {
		log.Fatal(err)
	}

	password, err := enclave.NewMemory([]byte("password"))
	if err != nil {
		log.Fatal(err)
	}
	defer password.Destroy() // the password stays yours

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := auth.Authenticate(ctx, "alice", password); err != nil {
		log.Printf("login refused: %v", err)
		return
	}
	log.Println("accepted")
}
```

Any error means the login must be refused. Log the detail, but show the user a
generic message: the error can reveal whether an account exists.

The context is checked before and after the PAM transaction opens, not once
authentication starts. A deadline cannot interrupt a PAM module, so set timeouts for slow directories in the module's own
configuration.

[Credentials](../credential-memory/architecture.md) explains how to load passwords safely.

## Use it as a service backend

```go
service, err := api.NewService(api.Config{
	Backends: []api.Backend{
		{Name: api.BackendPAM, Handler: api.PAM(auth)},
	},
})
if err != nil {
	// Login was not reached, so the password is still yours to destroy.
	return errors.Join(err, password.Destroy())
}

// Login takes ownership of the password and destroys it.
err = service.Login(ctx, api.LoginRequest{
	Backend:  api.BackendPAM,
	Username: "alice",
	Password: password,
})
```

## Troubleshooting

| Symptom | What to check |
|---|---|
| `pam: system session opener unavailable` | The program was built without cgo. Rebuild with `CGO_ENABLED=1` |
| The build cannot find `security/pam_appl.h` | Install the PAM development headers |
| Every login fails | That the service file exists and is readable, and that the service works outside your program: `pamtester myapp alice authenticate acct_mgmt` |
| Logins work as root but not as the service user | The privileges the modules need. Prefer group membership or a module that needs no root over running as root |
| The password is right but the login fails | The account may be expired or its password due for a change. Change it outside the application |
| A conversation error | A module asked for visible input, which is not supported |

The host's system log, for example `journalctl`, usually names the module that
refused the login.
