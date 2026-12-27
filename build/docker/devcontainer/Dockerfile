# go-auth devcontainer: one Dockerfile, the shipped stages built FROM base
# (handbook software/conventions/devcontainer.md §1; reference go-enclave
# build/docker/devcontainer/).
#
#   tools        build-only: the pinned dev tools, downloaded and checked, or
#                built from a release tag, into /out
#   it-tools     build-only: what the integration suites run with that Debian
#                does not package (ORY Hydra), downloaded and checked
#   base         Go by digest, the C compiler and libpam headers cgo needs, a
#                non-root user and the verified module cache; GOPROXY=off
#   toolchain    base + every pinned tool (scripts/tool-pins.sh) and make,
#                bash, git, jq
#   integration  base + what test/integration and the pkg/*/Dockerfile images
#                run with, the test accounts and certificates, and the source
#                baked in; its entrypoint, run-suite.sh, starts the daemons a
#                suite needs and runs it. No dev tool.
#
# Build one stage from the repository root:
#
#   DOCKER_BUILDKIT=1 docker build -f build/docker/devcontainer/Dockerfile \
#     --target toolchain --secret id=goproxy,src=<file> \
#     --secret id=gomodauth,src=<file> .
#
# Both secrets are optional. `goproxy` holds the module proxy (empty or absent:
# the public proxy, no `direct`); `gomodauth` holds the private-module
# variables scripts/docker-build-integration.sh stages. No ARG or ENV carries
# a proxy or a credential (devcontainer.md §4): a build argument a RUN reads is
# recorded in the image history and an ENV in the image config.
#
# Go is the official Debian bookworm image the pkg/*/Dockerfile suites use,
# pinned by its multi-arch index digest, so amd64 and arm64 resolve the same
# release. Raise the tag AND the digest together, in the change that moves
# go.mod and GO_VERSION in scripts/tool-pins.sh; test/ci/devcontainer_test.go
# holds the three equal.
#
# There is deliberately no `# syntax=` directive: it would pull a frontend
# image by a floating tag.

# ---------------------------------------------------------------------------
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS tools

ENV GOTOOLCHAIN=local \
    CGO_ENABLED=0 \
    GOFLAGS=-mod=mod

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends xz-utils; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY scripts/tool-pins.sh scripts/

# Each artifact is trusted only once its bytes match the SHA-256 in the pin
# file; nothing downloaded runs before that check.
RUN set -eu; \
    . scripts/tool-pins.sh; \
    case "$(dpkg --print-architecture)" in \
        amd64) A=AMD64 ;; arm64) A=ARM64 ;; \
        *) echo "unsupported architecture: add its pins to scripts/tool-pins.sh" >&2; exit 1 ;; \
    esac; \
    fetch() { \
        eval "url=\${${1}_URL_${A}} sum=\${${1}_SHA256_${A}}"; \
        [ -n "$url" ] && [ -n "$sum" ] || { echo "no pin for $1/$A" >&2; exit 1; }; \
        curl -sSfL --proto '=https' --tlsv1.2 -o "$2" "$url"; \
        printf '%s  %s\n' "$sum" "$2" | sha256sum -c -; \
    }; \
    mkdir -p /out x; \
    fetch GOLANGCI_LINT golangci-lint.tgz; \
    tar -xzf golangci-lint.tgz -C x --strip-components=1; \
    install -m 0755 x/golangci-lint /out/golangci-lint; \
    fetch ACTIONLINT actionlint.tgz; \
    tar -xzf actionlint.tgz -C x actionlint; \
    install -m 0755 x/actionlint /out/actionlint; \
    fetch SHELLCHECK shellcheck.txz; \
    tar -xJf shellcheck.txz -C x --strip-components=1 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"; \
    install -m 0755 x/shellcheck /out/shellcheck; \
    fetch TRIVY trivy.tgz; \
    tar -xzf trivy.tgz -C x trivy; \
    install -m 0755 x/trivy /out/trivy; \
    rm -rf x ./*.tgz ./*.txz

# gosec and govulncheck build from their release tags with the pinned Go, in a
# throwaway module (devcontainer.md §2); go.sum and the checksum database
# verify every module. The module proxy is read from the secret for this RUN
# alone.
RUN --mount=type=secret,id=goproxy,required=false \
    set -eu; \
    . /build/scripts/tool-pins.sh; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    mkdir /tmp/gosec && cd /tmp/gosec; \
    go mod init tools.local/gosec; \
    go get "github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION}"; \
    GOBIN=/out go install -trimpath github.com/securego/gosec/v2/cmd/gosec; \
    GOBIN=/out go install -trimpath "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"; \
    printf 'golangci-lint %s\nactionlint %s\nshellcheck %s\ntrivy %s\ngosec %s\ngovulncheck %s\n' \
        "$GOLANGCI_LINT_VERSION" "$ACTIONLINT_VERSION" "$SHELLCHECK_VERSION" \
        "$TRIVY_VERSION" "$GOSEC_VERSION" "$GOVULNCHECK_VERSION" > /out/ci-runner-tools.txt

# ---------------------------------------------------------------------------
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS it-tools

WORKDIR /build
COPY scripts/tool-pins.sh scripts/
RUN set -eu; \
    . scripts/tool-pins.sh; \
    case "$(dpkg --print-architecture)" in \
        amd64) url=$HYDRA_URL_AMD64 sum=$HYDRA_SHA256_AMD64 ;; \
        arm64) url=$HYDRA_URL_ARM64 sum=$HYDRA_SHA256_ARM64 ;; \
        *) echo "unsupported architecture: add its pins to scripts/tool-pins.sh" >&2; exit 1 ;; \
    esac; \
    curl -sSfL --proto '=https' --tlsv1.2 -o hydra.tgz "$url"; \
    printf '%s  %s\n' "$sum" hydra.tgz | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf hydra.tgz -C /out hydra; \
    chmod 0755 /out/hydra

# ---------------------------------------------------------------------------
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS base

# GOTOOLCHAIN=local: a go.mod asking for a newer Go fails instead of
# downloading one. The caches sit at fixed paths outside any home, so a mounted
# cache replaces the baked one. CGO stays as the Makefile sets it per target.
ENV GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly \
    GOWORK=off \
    GOMODCACHE=/gomodcache \
    GOCACHE=/gocache \
    GOTMPDIR=/tmp

# The base digest freezes its OS packages; the upgrade takes Debian's security
# fixes while Go stays pinned. gcc is in the image already; libpam0g-dev is
# what pkg/pam's cgo file and `make test-race` compile against.
RUN set -eu; \
    apt-get update; \
    apt-get upgrade -y --no-install-recommends; \
    apt-get install -y --no-install-recommends libpam0g-dev; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10001 dev; \
    useradd -u 10001 -g dev -d /home/dev -M -s /usr/sbin/nologin dev; \
    install -d -o root -g root -m 0755 /gomodcache; \
    install -d -o root -g root -m 0777 /gocache; \
    install -d -o 10001 -g 10001 -m 0755 /src

# Dependencies, verified against go.sum. go.mod requires the private
# github.com/jeremyhahn/go-enclave: its variables arrive as the optional
# `gomodauth` secret, sourced for this RUN only.
WORKDIR /build
COPY go.mod go.sum ./
RUN --mount=type=secret,id=goproxy,required=false \
    --mount=type=secret,id=gomodauth,required=false \
    set -eu; \
    if [ -s /run/secrets/gomodauth ]; then . /run/secrets/gomodauth; fi; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    n=0; until go mod download; do n=$((n + 1)); [ "$n" -lt 3 ] || exit 1; sleep $((n * 10)); done; \
    go mod verify; \
    chmod -R a+rX /gomodcache; \
    find /gomodcache/cache -type d -exec chmod a+w {} +

WORKDIR /src
RUN rm -rf /build

# The last fetch is above: from here on, in every image, nothing downloads a
# module.
ENV GOPROXY=off

# ---------------------------------------------------------------------------
FROM base AS toolchain

ENV HOME=/tmp

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends bash make git jq xz-utils; \
    rm -rf /var/lib/apt/lists/*; \
    git config --system --add safe.directory '*'

COPY --from=tools /out/ci-runner-tools.txt /etc/ci-runner-tools.txt
COPY --from=tools /out/golangci-lint /out/actionlint /out/shellcheck /out/trivy /out/gosec /out/govulncheck /usr/local/bin/

USER dev:dev
WORKDIR /src
CMD ["go", "version"]

# ---------------------------------------------------------------------------
FROM base AS integration

# The system packages the pkg/*/Dockerfile suites install: SoftHSM (pkcs11),
# PAM (pam), swtpm and tpm2-tools (tpm2), FreeRADIUS (radius), and the shell
# helpers their start scripts call.
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        softhsm2 \
        libpam-modules libpam-modules-bin libpam-runtime passwd \
        swtpm swtpm-tools tpm2-tools socat \
        freeradius openssl \
        netcat-openbsd sqlite3 jq curl; \
    rm -rf /var/lib/apt/lists/*; \
    install -d -o dev -g dev -m 0700 /home/dev

COPY --from=it-tools /out/hydra /usr/local/bin/hydra

# PAM (pkg/pam/Dockerfile): the service go-auth-test and the accounts the
# suite logs in with: pamuser, expireduser (expired), otheruser, lockeduser
# (locked) and changeuser (password change required). The service runs as dev, and pam_unix run by a user other
# than root reads /etc/shadow itself or not at all: its setgid helper gains no
# group under no-new-privileges. dev is therefore in the shadow group; the only
# passwords in this image are the test accounts'.
RUN set -eu; \
    useradd -M -s /usr/sbin/nologin pamuser; \
    echo 'pamuser:secretpw' | chpasswd; \
    useradd -M -s /usr/sbin/nologin expireduser; \
    echo 'expireduser:secretpw' | chpasswd; \
    chage -E 0 expireduser; \
    useradd -M -s /usr/sbin/nologin otheruser; \
    echo 'otheruser:otherpw' | chpasswd; \
    useradd -M -s /usr/sbin/nologin lockeduser; \
    echo 'lockeduser:secretpw' | chpasswd; \
    usermod -L lockeduser; \
    useradd -M -s /usr/sbin/nologin changeuser; \
    echo 'changeuser:secretpw' | chpasswd; \
    chage -d 0 changeuser; \
    printf 'auth    required    pam_unix.so\naccount required    pam_unix.so\n' > /etc/pam.d/go-auth-test; \
    usermod -a -G shadow,freerad dev

# FreeRADIUS (pkg/radius/Dockerfile): the test CA, server and client
# certificates are issued here, so no key is tracked in the repository; the CA
# key is dropped once both leaves are signed. dev reads the configuration and
# the keys through the freerad group. The server runs as dev without switching
# users, and its run and log directories are links into the tmpfs that
# run-suite.sh fills.
COPY pkg/radius/testdata/server/certs.cnf /tmp/certs.cnf
RUN set -eu; \
    umask 077; \
    mkdir -p /etc/freeradius/3.0/certs; \
    cd /etc/freeradius/3.0/certs; \
    openssl req -x509 -config /tmp/certs.cnf -extensions ca -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -subj "/CN=Test RADIUS CA" -keyout ca.key -out ca.pem; \
    openssl req -new -config /tmp/certs.cnf -newkey rsa:2048 -nodes -sha256 \
        -subj "/CN=127.0.0.1" -keyout server.key -out server.csr; \
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 2 -sha256 -days 3650 \
        -extfile /tmp/certs.cnf -extensions server -out server.pem; \
    openssl req -new -config /tmp/certs.cnf -newkey rsa:2048 -nodes -sha256 \
        -subj "/CN=radius-client" -keyout client.key -out client.csr; \
    openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -set_serial 3 -sha256 -days 3650 \
        -extfile /tmp/certs.cnf -extensions client -out client.pem; \
    rm ca.key server.csr client.csr /tmp/certs.cnf; \
    openssl verify -CAfile ca.pem -purpose sslserver -verify_ip 127.0.0.1 server.pem; \
    openssl verify -CAfile ca.pem -purpose sslclient client.pem
COPY pkg/radius/testdata/server/dh.pem /etc/freeradius/3.0/certs/dh.pem
COPY pkg/radius/testdata/server/radsec.conf /etc/freeradius/3.0/sites-enabled/radsec
COPY pkg/radius/testdata/server/mods-available/eap /etc/freeradius/3.0/mods-available/eap
COPY pkg/radius/testdata/server/mods-available/eap /etc/freeradius/3.0/mods-enabled/eap
RUN set -eu; \
    printf 'radiususer Cleartext-Password := "radiuspass"\n' > /etc/freeradius/3.0/users; \
    printf '"radius-client" Auth-Type := EAP\n' >> /etc/freeradius/3.0/users; \
    sed -i -E 's/^([[:space:]]*)(user|group) = freerad/\1#\2 = freerad/' /etc/freeradius/3.0/radiusd.conf; \
    if grep -Eq '^[[:space:]]*(user|group) = ' /etc/freeradius/3.0/radiusd.conf; then \
        echo "radiusd.conf still switches users" >&2; exit 1; \
    fi; \
    chgrp -R freerad /etc/freeradius/3.0; \
    chmod -R g+rX /etc/freeradius/3.0; \
    rm -rf /run/freeradius /var/log/freeradius; \
    ln -s /tmp/go-auth-suite/freeradius/run /run/freeradius; \
    ln -s /tmp/go-auth-suite/freeradius/log /var/log/freeradius

ENV HOME=/home/dev

# The tree under test is baked in, never bind-mounted (devcontainer.md §1).
COPY --chown=root:root . /src

# The RADIUS suite reads the CA and the client pair from the source tree.
RUN set -eu; \
    install -d -o root -g dev -m 0750 /src/pkg/radius/testdata/certs; \
    install -o root -g dev -m 0644 /etc/freeradius/3.0/certs/ca.pem /etc/freeradius/3.0/certs/client.pem \
        /src/pkg/radius/testdata/certs/; \
    install -o root -g dev -m 0640 /etc/freeradius/3.0/certs/client.key /src/pkg/radius/testdata/certs/

# Fail the build, not the run, when the tree cannot compile for the suites.
RUN go vet -tags=integration ./test/integration/...

# USER without a group, so that the runtime adds dev's supplementary groups
# (shadow, freerad); `dev:dev` would drop them.
USER dev
WORKDIR /src
ENTRYPOINT ["/src/build/docker/devcontainer/run-suite.sh"]
CMD ["list"]
