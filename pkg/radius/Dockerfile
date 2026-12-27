FROM golang:1.27.5-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        freeradius \
        netcat-openbsd \
        openssl \
    && rm -rf /var/lib/apt/lists/*

# The test CA, server and client certificates are issued here, so no key is
# tracked in the repository. They live long because a cached layer can be reused
# long after it was built. The CA key is dropped once both leaves are signed.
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
RUN chown -R freerad:freerad /etc/freeradius/3.0/certs \
    && mkdir -p /etc/freeradius/3.0/tmp \
    && chown freerad:freerad /etc/freeradius/3.0/tmp
RUN printf 'radiususer Cleartext-Password := "radiuspass"\n' > /etc/freeradius/3.0/users \
    && printf '"radius-client" Auth-Type := EAP\n' >> /etc/freeradius/3.0/users

WORKDIR /workspace
COPY go.mod go.sum ./
# go.mod requires the private github.com/jeremyhahn/go-enclave. Its credentials
# arrive as the optional BuildKit secret `gomodauth`, staged by
# scripts/docker-build-integration.sh (go-auth#42): mounted on tmpfs for this
# RUN only and sourced, never exported into a layer, ARG or ENV. Absent, the
# modules resolve from the public proxy.
RUN --mount=type=secret,id=gomodauth,required=false \
    set -eu; \
    if [ -s /run/secrets/gomodauth ]; then . /run/secrets/gomodauth; fi; \
    go mod download
COPY . .
# The integration tests read the CA and the client pair from the source tree.
RUN mkdir -p pkg/radius/testdata/certs \
    && cp /etc/freeradius/3.0/certs/ca.pem /etc/freeradius/3.0/certs/client.pem \
        /etc/freeradius/3.0/certs/client.key pkg/radius/testdata/certs/

ENV CGO_ENABLED=0
# GO_BUILD_TAGS: extra build tags, comma separated, set by `make integration-test`.
CMD ["bash", "-lc", "freeradius -f -l stdout -x & PID=$!; sleep 5; /usr/local/go/bin/go test -v -tags \"integration${GO_BUILD_TAGS:+,$GO_BUILD_TAGS}\" ./test/integration/radius; STATUS=$?; kill $PID; exit $STATUS"]
