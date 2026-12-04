# warren task runner. Cross builds use cargo-zigbuild (`cargo install cargo-zigbuild`, needs zig).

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
# Web UI (embedded into the binary by build.rs). Same commit as the server for the drift banner.
ui:
    cd ui && pnpm install --frozen-lockfile && WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD) pnpm build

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
    mkdir -p plugins/dist
    for p in pangolin rebinding failover-a pg-querylog blocklist-http tailscale devices config-history insights example-leases; do \
      (cd plugins/$p && cargo build --release --locked --target wasm32-wasip2) && \
      cp plugins/$p/target/wasm32-wasip2/release/warren_plugin_$(echo $p | tr - _).wasm plugins/dist/$p.wasm; \
    done
    sha256sum plugins/dist/*.wasm

# Build the TinyGo SDK example (needs tinygo >= 0.34; `mise x tinygo@0.44.0 -- just go-example`).
go-example:
    mkdir -p plugins/dist
    cd sdk/go/examples/blocklist && tinygo build -target=wasip2 -no-debug --wit-package ../../wit --wit-world plugin -o ../../../../plugins/dist/go-blocklist.wasm .
    sha256sum plugins/dist/go-blocklist.wasm

# Regenerate the Go SDK bindings after a WIT change (needs wit-bindgen-go; copies wit/v0.2 into sdk/go/wit/deps).
go-bindings:
    cp wit/v0.2/warren-plugin.wit sdk/go/wit/deps/warren-plugin/
    cd sdk/go && rm -rf gen && wit-bindgen-go generate --world plugin --out gen --package-root github.com/abs3ntdev/warren/sdk/go/gen ./wit

# Web UI (ui/): install, type-check and build static files into ui/build (needs node + pnpm).
ui:
    cd ui && pnpm install --frozen-lockfile && pnpm check && pnpm build
