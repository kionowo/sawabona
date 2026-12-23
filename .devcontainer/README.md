# VS Code Dev Container Setup

This directory contains the configuration for developing Sawabona Rust in a Docker container using VS Code Dev Containers.

## Quick Start

1. **Install VS Code Extension**
   - Open VS Code
   - Go to Extensions (Ctrl+Shift+X)
   - Search for "Dev Containers"
   - Install the official Microsoft extension

2. **Reopen in Container**
   - Open the sawabona folder in VS Code
   - Press `Ctrl+Shift+P` and search for "Dev Containers: Reopen in Container"
   - VS Code will build the container and reconnect (takes ~2-3 minutes first time)

3. **Start Developing**
   - Open a terminal in VS Code (Ctrl+`)
   - You're now inside the Linux container!
   - Run `cargo build`, `cargo test`, etc. as normal
   - Changes are instant - no 10-minute rebuilds!

## Benefits

- **Instant Compilation**: Incremental builds are cached in the container
- **Linux Environment**: Compile for Linux without WSL2 overhead
- **Consistent Environment**: Same setup for all developers
- **VS Code Integration**: Full IntelliSense, debugging, and Rust-Analyzer support
- **No Local Rust Installation**: Keep your Windows clean

## File Structure

- `devcontainer.json` - VS Code Dev Container configuration
- `Dockerfile` - Container image definition with all dependencies
- `README.md` - This file

## Troubleshooting

**Container won't start?**
- Make sure Docker Desktop is running
- Check that you have enough disk space (~5GB for first build)

**Slow first build?**
- First build takes 2-3 minutes as it installs dependencies
- Subsequent builds are much faster due to caching

**Want to rebuild the container?**
- Press `Ctrl+Shift+P` and search for "Dev Containers: Rebuild Container"

## Mounts

The container mounts your local Cargo cache for faster builds:
`%USERPROFILE%\.cargo\registry`, `git` and `bin` go to `/root/.cargo/…` in the
container, which preserves downloaded crates between rebuilds. The paths are
read from `USERPROFILE`, so as written they work on a Windows host; on Linux or
macOS, change them in `devcontainer.json` to `${localEnv:HOME}`.

The container has no PostgreSQL. For the server and the integration tests, run
one beside it (see [Getting started](../docs/GETTING-STARTED.md)).

The image starts from `rust:1.93-slim`; the first `cargo` command installs the
toolchain pinned in `rust-toolchain.toml`.

