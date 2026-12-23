# VS Code Dev Container

This directory configures a Docker container for working on Sawabona with the
VS Code Dev Containers extension.

## Quick start

1. Install Docker and, in VS Code, the **Dev Containers** extension (Microsoft).
2. Open the `sawabona` folder and run **Dev Containers: Reopen in Container**
   from the command palette (`Ctrl+Shift+P`).
3. VS Code builds the image and then downloads the dependencies once
   (`cargo fetch`, the `postCreateCommand`).
4. Open a terminal in VS Code: you are inside the Linux container, and
   `cargo build`, `cargo test --workspace --lib` and the rest work as usual.

To start over, run **Dev Containers: Rebuild Container**.

## Files

- `devcontainer.json` — the container configuration: extensions
  (rust-analyzer, CodeLLDB, crates, Even Better TOML), forwarded ports
  (8000 is the API server)
- `Dockerfile` — the image
- `README.md` — this file

## The image

It starts from `rust:1.100-slim-bookworm`, the toolchain pinned in
`rust-toolchain.toml`, with clippy and rustfmt.

The container has no PostgreSQL. For the server and the integration tests, run
one beside it (see [Getting started](../docs/GETTING-STARTED.md)) and export
`SAWABONA_DATABASE__URL`, plus the encryption key the integration tests need
(see [CONTRIBUTING.md](../CONTRIBUTING.md#integration-tests-requires-postgresql)).

## Troubleshooting

- **The container will not start:** check that Docker is running and has a few
  gigabytes of free disk space.
- **The first build is slow:** it compiles every crate; later builds are
  incremental.
