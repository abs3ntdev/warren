# Plugin inventory/build tooling requires Python 3.11+ (stdlib only).
# warren task runner. Cross builds use cargo-zigbuild (`cargo install cargo-zigbuild`, needs zig).

targets := "x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

default: check

check:
    just check-build
    cargo fmt --all -- --check
    cargo build
    cargo clippy --all-targets -- -D warnings
    cargo test
    just lint-scripts

lint-scripts:
    shellcheck deploy/sync.sh deploy/keepalived/*.sh

# Static musl binaries for Tower (x86_64) and DietPi (aarch64) into dist/.
# Web UI (embedded into the binary by build.rs). Same commit as the server for the drift banner.
ui:
    cd ui && pnpm install --frozen-lockfile && pnpm check && WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD) pnpm build

cross: ui
    mkdir -p dist
    for t in {{targets}}; do \
      rustup target add $t; \
      cargo zigbuild --release --locked --target $t; \
      cp target/$t/release/warren dist/warren-$t; \
    done

docker tag="warren:dev":
    docker buildx build --platform linux/amd64,linux/arm64 --build-arg WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD) -t {{tag}} .

# Install binary, scripts and units on the local machine (run on the node itself).
install target="aarch64-unknown-linux-musl":
    install -Dm755 dist/warren-{{target}} /usr/local/bin/warren
    install -Dm755 deploy/sync.sh /usr/local/libexec/warren/sync.sh
    install -Dm755 deploy/keepalived/check_dns.sh /usr/local/libexec/warren/check_dns.sh
    install -Dm755 deploy/keepalived/notify.sh /usr/local/libexec/warren/notify.sh
    install -Dm644 deploy/systemd/warren.service /etc/systemd/system/warren.service
    install -Dm644 deploy/systemd/warren-sync.service /etc/systemd/system/warren-sync.service
    install -Dm644 deploy/systemd/warren-sync.timer /etc/systemd/system/warren-sync.timer
    systemctl daemon-reload

# Build WASM plugins (wasm32-wasip2 components) into plugins/dist/.
plugins:
    rustup target add wasm32-wasip2
    python3 scripts/plugins.py build
    sha256sum plugins/dist/*.wasm

# Build the TinyGo SDK example (needs tinygo >= 0.34; `mise x tinygo@0.44.0 -- just go-example`).
go-example:
    python3 scripts/plugins.py go-build --output plugins/dist/go-blocklist.wasm
    sha256sum plugins/dist/go-blocklist.wasm

# Regenerate the Go SDK bindings after a WIT change (needs wit-bindgen-go; copies wit/v0.2 into sdk/go/wit/deps).
go-bindings:
    cp wit/v0.2/warren-plugin.wit sdk/go/wit/deps/warren-plugin/
    cd sdk/go && rm -rf gen && wit-bindgen-go generate --world plugin --out gen --package-root github.com/abs3ntdev/warren/sdk/go/gen ./wit

# Validate recipe parsing and the explicit plugin inventory without compiling.
check-build:
    just --list
    python3 scripts/plugins.py check
    python3 -m unittest discover -s scripts -p 'test_*.py'
