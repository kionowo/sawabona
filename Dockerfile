# Sawabona Production Dockerfile — Multi-stage build
# Stage 1: Build the Rust binary
# One compiler and one Debian release, both spelled out. Two separate things
# went wrong here before. The floating `nightly-slim` moved to a newer glibc
# and the binary stopped starting on bookworm, which is why the Debian release
# is named. And `nightly` is a different compiler every night, so this build
# could break with nobody having touched the code.
#
# The version is the one in `rust-toolchain.toml`, which rustup reads inside
# this image too: on any other channel the first cargo command downloads that
# toolchain before it can build, so the image's own compiler was never the one
# compiling. `sawabona-core/tests/dockerfile_build_context.rs` checks the two
# still agree.
FROM rust:1.100-slim-bookworm AS builder

# A C toolchain for aws-lc, the cryptography under rustls. No OpenSSL headers:
# TLS is rustls everywhere (`sawabona-core/src/tls.rs`), so nothing links it.
RUN apt-get update && apt-get install -y \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy manifests first for dependency caching.
#
# EVERY workspace member, not the three that happen to be named in the final
# build. Cargo resolves the whole workspace or none of it: with seven manifests
# missing, the caching build below failed instantly — and because it ends in
# `|| true`, it failed silently. The layer looked like it was caching
# dependencies and cached nothing; every image build recompiled all of them from
# scratch, and the only symptom was a slow build.
#
# `sawabona-core/tests/dockerfile_build_context.rs` fails when a member is added
# to Cargo.toml and not to this list.
COPY Cargo.toml Cargo.lock ./
COPY sawabona-proof/Cargo.toml sawabona-proof/Cargo.toml
COPY sawabona-proof-ffi/Cargo.toml sawabona-proof-ffi/Cargo.toml
COPY sawabona-core/Cargo.toml sawabona-core/Cargo.toml
COPY sawabona-api/Cargo.toml sawabona-api/Cargo.toml
COPY sawabona-cli/Cargo.toml sawabona-cli/Cargo.toml
COPY sawabona-payments/payment-stripe/Cargo.toml sawabona-payments/payment-stripe/Cargo.toml
COPY sawabona-payments/payment-flutterwave/Cargo.toml sawabona-payments/payment-flutterwave/Cargo.toml
COPY sawabona-payments/payment-paypal/Cargo.toml sawabona-payments/payment-paypal/Cargo.toml
COPY sawabona-payments/payment-mollie/Cargo.toml sawabona-payments/payment-mollie/Cargo.toml
COPY sawabona-payments/payment-pawapay/Cargo.toml sawabona-payments/payment-pawapay/Cargo.toml
COPY sawabona-payments/payment-paddle/Cargo.toml sawabona-payments/payment-paddle/Cargo.toml

# Build the dependencies against a placeholder source tree, then remove it.
#
# The placeholders are derived from the manifests just copied, so this does not
# carry a second list to keep in step with the first. At this point in the build
# the only files present ARE those manifests, so the find matches exactly the
# workspace members.
#
# Removed in the same layer: `COPY . .` overwrites files but never deletes them,
# so a placeholder left behind would survive into the real build and add an
# empty binary target to a library crate.
#
# `|| true` stays — a partial dependency graph is still a useful cache — but
# stderr is no longer sent to /dev/null. A failure here is not fatal and must
# still be readable, which is the whole reason this went unnoticed.
RUN set -eux; \
    manifests="$(find . -mindepth 2 -name Cargo.toml)"; \
    for manifest in $manifests; do \
      dir="$(dirname "$manifest")"; \
      mkdir -p "$dir/src"; \
      printf 'fn main() {}\n' > "$dir/src/main.rs"; \
      : > "$dir/src/lib.rs"; \
    done; \
    cargo build --release --bin sawabona-api || true; \
    for manifest in $manifests; do rm -rf "$(dirname "$manifest")/src"; done

# Copy actual source code
COPY . .

# Touch src files to ensure rebuild with real source
RUN touch sawabona-core/src/lib.rs sawabona-api/src/lib.rs sawabona-api/src/main.rs

# Which payment providers are compiled in.
#
# They are cargo features on purpose: a provider that is not built is not
# linked, so its crate and its credentials-handling code are absent from the
# image rather than dormant in it.
#
# The cost of that design is this line. `default` carries stripe only, so a
# provider configured in the database but not named here answers "Provider not
# registered" at a checkout — the credentials are stored, the admin console
# shows it enabled, and the binary has no idea it exists. Found exactly that
# way on 2026-08-03.
#
# **All five, and the choice is made at runtime.** This said "flutterwave"
# (plus stripe, from `default`) until 2026-08-13, which meant PayStack, Paddle
# and Mollie were written, tested and absent from every image we ship — an ISV
# selling in Nigeria or taking SEPA had no provider to pick, and nothing said
# why. Which providers a deployment OFFERS is commercial policy and belongs in
# `SAWABONA_PAYMENT_PROVIDERS`, where it can change without a rebuild. A build
# flag is the wrong place to decide who we can sell to.
ARG PAYMENT_PROVIDERS="all-providers"

# Build the release binary
# `-p` is required, not tidiness: this is a VIRTUAL workspace root, so cargo
# cannot tell which package a feature belongs to from `--bin` alone and fails
# the build outright. Found by shipping it without.
RUN cargo build --release -p sawabona-api --bin sawabona-api --features "${PAYMENT_PROVIDERS}"

# The CLI ships beside the server for one job: `sawabona db migrate`, run by the
# schema owner before the API starts. Outside development the API refuses to
# migrate on boot, because the role that migrates can DROP and ALTER and would
# then serve every request; without the CLI in the image a container deployment
# had no way to migrate at all.
RUN cargo build --release -p sawabona-cli --bin sawabona

# Stage 2: Minimal runtime image
#
# **No package is added, and OpenSSL is absent from the image.** The binaries
# link no OpenSSL: their TLS is rustls with the Mozilla roots compiled in, so
# they need neither `libssl3` nor the `ca-certificates` bundle (which depends
# on the `openssl` package). `curl` was here only for the HEALTHCHECK, and it
# brought libssl3 back; the server checks itself instead
# (`sawabona-api --healthcheck`).
FROM debian:bookworm-slim

# Create non-root user. The ids are fixed, not left to `useradd -r`, because
# deploy/kubernetes runs the image as `runAsUser: 999` and must name the same
# account on every build.
RUN groupadd -r -g 999 sawabona && useradd -r -u 999 -g 999 -s /sbin/nologin sawabona

WORKDIR /app

# Copy the compiled binary
COPY --from=builder /app/target/release/sawabona-api /app/sawabona-api
COPY --from=builder /app/target/release/sawabona /app/sawabona

# Set ownership
RUN chown -R sawabona:sawabona /app

USER sawabona

# Default environment
#
# **`SAWABONA_SERVER__ENVIRONMENT=production` is set here, not left to the
# operator.** No `config/` directory is copied into this stage, so with the
# variable unset the field has no source at all and the server stops on a
# deserialisation error naming a field nobody has heard of. Every guard that
# matters — the JWT secret, the edge secret, the refusal to migrate on boot —
# reads this field, and an image built for production should have them on by
# default. Override it on the container for a staging deployment.
ENV RUST_LOG=info
ENV SAWABONA_SERVER__ENVIRONMENT=production
ENV SAWABONA_SERVER__HOST=0.0.0.0
ENV SAWABONA_SERVER__PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/sawabona-api", "--healthcheck"]

ENTRYPOINT ["/app/sawabona-api"]
