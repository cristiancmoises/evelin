# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# Multi-stage build for Evelin v1.1.0.
#
# Build:
#   docker build -t evelin:1.1.0 .
#
# Inspect:
#   docker run --rm evelin:1.1.0 --version
#
# Run server (with config + identity mounted in):
#   docker run --rm -p 7222:7222 \
#     -v /etc/evelin:/etc/evelin:ro \
#     evelin:1.1.0 \
#     --identity /etc/evelin/identity.key --listen 0.0.0.0:7222
#
# Validate config without binding the network:
#   docker run --rm \
#     -v /etc/evelin:/etc/evelin:ro \
#     evelin:1.1.0 \
#     --config /etc/evelin/server.toml --check
#
# The runtime image runs as nonroot. Identity keys must be mounted
# in; the binary refuses to load identity files with mode broader
# than 0o600, so adjust permissions on the host.

# ---------- builder ----------
FROM rust:1.93.0-slim-bookworm@sha256:776861219cd851131c1cec3bbd7cbeb16b99a794048097eb69ad9682a8ed0d57 AS builder

WORKDIR /src

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        pkg-config \
 && rm -rf /var/lib/apt/lists/*

# Copy the full source tree directly. (Stub-then-rebuild caching is
# brittle once the crate count grows; for v1.1.0 we just copy.)
COPY . .

RUN cargo build --release --workspace \
        --bin evelin-server \
        --bin evelin-client \
        --bin evelin-keygen \
        --bin evelin-agent \
 && strip target/release/evelin-server \
          target/release/evelin-client \
          target/release/evelin-keygen \
          target/release/evelin-agent

# ---------- runtime ----------
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="Evelin"
LABEL org.opencontainers.image.version="1.1.0"
LABEL org.opencontainers.image.description="Post-quantum secure tunnel (NIST level 5)"
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial"
LABEL org.opencontainers.image.source="https://forgejo.securityops.co/evelin/evelin"
LABEL org.opencontainers.image.authors="Cristian Cezar Moises <sac@securityops.co>"

COPY --from=builder /src/target/release/evelin-server /usr/local/bin/evelin-server
COPY --from=builder /src/target/release/evelin-client /usr/local/bin/evelin-client
COPY --from=builder /src/target/release/evelin-keygen /usr/local/bin/evelin-keygen
COPY --from=builder /src/target/release/evelin-agent  /usr/local/bin/evelin-agent

USER nonroot:nonroot

EXPOSE 7222

ENTRYPOINT ["/usr/local/bin/evelin-server"]
CMD ["--config", "/etc/evelin/server.toml"]
