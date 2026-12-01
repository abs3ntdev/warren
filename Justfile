# splitdns task runner. Cross builds use cargo-zigbuild (`cargo install cargo-zigbuild`, needs zig).

targets := "x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

default: check

check:
    cargo build
    cargo clippy --all-targets -- -D warnings
    cargo test
    just lint-scripts

lint-scripts:
    shellcheck deploy/sync.sh deploy/keepalived/*.sh

# Static musl binaries for Tower (x86_64) and DietPi (aarch64) into dist/.
cross:
    mkdir -p dist
    for t in {{targets}}; do \
      rustup target add $t; \
      cargo zigbuild --release --locked --target $t; \
      cp target/$t/release/splitdns dist/splitdns-$t; \
    done

docker tag="splitdns:dev":
    docker buildx build --platform linux/amd64,linux/arm64 -t {{tag}} .

# Install binary, scripts and units on the local machine (run on the node itself).
install target="aarch64-unknown-linux-musl":
    install -Dm755 dist/splitdns-{{target}} /usr/local/bin/splitdns
    install -Dm755 deploy/sync.sh /usr/local/libexec/splitdns/sync.sh
    install -Dm755 deploy/keepalived/check_dns.sh /usr/local/libexec/splitdns/check_dns.sh
    install -Dm755 deploy/keepalived/notify.sh /usr/local/libexec/splitdns/notify.sh
    install -Dm644 deploy/systemd/splitdns.service /etc/systemd/system/splitdns.service
    install -Dm644 deploy/systemd/splitdns-sync.service /etc/systemd/system/splitdns-sync.service
    install -Dm644 deploy/systemd/splitdns-sync.timer /etc/systemd/system/splitdns-sync.timer
    systemctl daemon-reload
