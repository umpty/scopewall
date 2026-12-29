FROM rust:1.100-trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 nftables tcpdump netcat-openbsd python3 curl nmap dnsutils socat ca-certificates procps psmisc iputils-ping hping3 conntrack jq libcap2-bin sudo \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add clippy rustfmt llvm-tools-preview \
    && rustup target add "$(uname -m)-unknown-linux-musl" \
    && useradd --create-home --uid 1000 tester \
    && echo 'tester ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/tester
