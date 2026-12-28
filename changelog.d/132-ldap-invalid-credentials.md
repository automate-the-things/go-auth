### Added

- `pkg/ldap`: `ErrInvalidCredentials` tells a user bind that the directory
  refused with result code 49 from every other failure. A refused
  service-account bind does not match it, and neither does a code 49 that
  arrives after the context ended or once `Close` has begun ([#132]).

### Changed

- `pkg/ldap`: the error text of a refused user bind gains
  `ldap: invalid credentials: ` after its `ldap: user bind failed: ` prefix. The
  error still wraps the go-ldap error ([#132]).

[#132]: https://github.com/jeremyhahn/go-auth/issues/132
