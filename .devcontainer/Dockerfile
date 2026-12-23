# syntax=docker/dockerfile:1.4
# The toolchain itself comes from rust-toolchain.toml, which rustup reads.
FROM rust:1.100-slim-bookworm

# Install system dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    git \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user for development (optional but recommended)
RUN useradd -m -s /bin/bash devuser

# Set working directory
WORKDIR /workspace

# Install Rust tools
RUN rustup component add rustfmt clippy

# Set environment variables
ENV RUST_BACKTRACE=1
ENV CARGO_INCREMENTAL=1

CMD ["/bin/bash"]

