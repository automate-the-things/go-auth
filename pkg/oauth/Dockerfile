FROM golang:1.27.5-bookworm

# Install dependencies
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        sqlite3 \
        netcat-openbsd \
        jq \
    && rm -rf /var/lib/apt/lists/*

# Install the ORY Hydra release scripts/tool-pins.sh names. The archive is
# trusted only once its bytes match the SHA-256 pinned there; nothing downloaded
# runs before that check. --retry-all-errors makes --retry cover connection
# errors as well as 5xx replies.
WORKDIR /build
COPY scripts/tool-pins.sh scripts/
RUN set -eu; \
    . scripts/tool-pins.sh; \
    case "$(dpkg --print-architecture)" in \
        amd64) url=$HYDRA_URL_AMD64 sum=$HYDRA_SHA256_AMD64 ;; \
        arm64) url=$HYDRA_URL_ARM64 sum=$HYDRA_SHA256_ARM64 ;; \
        *) echo "unsupported architecture: add its pins to scripts/tool-pins.sh" >&2; exit 1 ;; \
    esac; \
    curl -sSfL --proto '=https' --tlsv1.2 --connect-timeout 30 \
        --retry 5 --retry-all-errors -o hydra.tgz "$url"; \
    printf '%s  %s\n' "$sum" hydra.tgz | sha256sum -c -; \
    tar -xzf hydra.tgz --no-same-owner -C /usr/local/bin hydra; \
    chmod 0755 /usr/local/bin/hydra; \
    rm -f hydra.tgz

# Setup workspace
WORKDIR /workspace

# Copy Go module files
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

# Copy source code
COPY . .

# Copy test setup script
COPY pkg/oauth/testdata/setup-hydra.sh /setup-hydra.sh
RUN chmod +x /setup-hydra.sh

# Environment variables for Hydra
ENV SECRETS_SYSTEM=youReallyNeedToChangeThis \
    DSN=memory \
    URLS_SELF_ISSUER=http://127.0.0.1:4444/ \
    URLS_CONSENT=http://127.0.0.1:3000/consent \
    URLS_LOGIN=http://127.0.0.1:3000/login \
    SERVE_PUBLIC_PORT=4444 \
    SERVE_ADMIN_PORT=4445 \
    SERVE_PUBLIC_CORS_ENABLED=true \
    SERVE_ADMIN_CORS_ENABLED=true \
    LOG_LEVEL=error \
    CGO_ENABLED=0

# Start Hydra, set up test clients, and run integration tests
CMD ["bash", "-c", "\
    hydra serve all --dev & HYDRA_PID=$!; \
    echo 'Waiting for Hydra to start...'; \
    for i in {1..30}; do \
        if curl -s http://127.0.0.1:4444/health/ready > /dev/null 2>&1; then \
            echo 'Hydra is ready'; \
            break; \
        fi; \
        if [ $i -eq 30 ]; then \
            echo 'Hydra failed to start'; \
            kill $HYDRA_PID 2>/dev/null || true; \
            exit 1; \
        fi; \
        sleep 1; \
    done; \
    /setup-hydra.sh; \
    SETUP_STATUS=$?; \
    if [ $SETUP_STATUS -ne 0 ]; then \
        echo 'Hydra setup failed'; \
        kill $HYDRA_PID 2>/dev/null || true; \
        exit $SETUP_STATUS; \
    fi; \
    source /tmp/oauth-test-env.sh; \
    /usr/local/go/bin/go test -v -tags integration ./test/integration/oauth; \
    TEST_STATUS=$?; \
    kill $HYDRA_PID 2>/dev/null || true; \
    exit $TEST_STATUS"]
