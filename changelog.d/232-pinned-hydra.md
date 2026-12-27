### Security

- The OAuth integration image installs the ORY Hydra release that
  `scripts/tool-pins.sh` names, checked by its SHA-256. It no longer runs an
  installer script downloaded from another repository's `master` branch
  ([#232]).

[#232]: https://github.com/jeremyhahn/go-auth/issues/232
