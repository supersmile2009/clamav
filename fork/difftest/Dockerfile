# Build environment for fork/difftest/difftest.sh: ClamAV's build dependencies on Debian, Rust from rustup.
FROM rust:1-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake ninja-build pkg-config python3 time netcat-openbsd \
        libssl-dev libjson-c-dev libpcre2-dev libbz2-dev zlib1g-dev libxml2-dev libcurl4-openssl-dev \
        libncurses-dev check \
    && rm -rf /var/lib/apt/lists/*
