# Multi-arch static musl build. Cross-compiles on the build platform with
# cargo-zigbuild (no QEMU), then copies the static binary into distroless.
#   docker buildx build --platform linux/amd64,linux/arm64 -t warren .
# Web UI (SvelteKit static SPA) first: build.rs embeds ui/build into the binary. Arch independent,
# so it runs once on the build platform.
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS ui
ARG WARREN_GIT_SHA=unknown
ENV WARREN_GIT_SHA=$WARREN_GIT_SHA
RUN corepack enable && corepack prepare pnpm@10 --activate
WORKDIR /src/ui
COPY ui/package.json ui/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY ui/ ./
# vite.config.ts reads ../Cargo.toml for the version shown in the UI.
COPY Cargo.toml /src/Cargo.toml
RUN pnpm build

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
ARG TARGETARCH
# Git commit baked into the binary (`.git` is not in the build context):
#   docker buildx build --build-arg WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD) ...
ARG WARREN_GIT_SHA=unknown
ENV WARREN_GIT_SHA=$WARREN_GIT_SHA
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang python3-pip \
 && pip3 install --break-system-packages ziglang \
 && cargo install --locked cargo-zigbuild \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl wasm32-wasip2
WORKDIR /src
COPY . .
COPY --from=ui /src/ui/build ui/build
RUN case "$TARGETARCH" in \
      amd64) T=x86_64-unknown-linux-musl ;; \
      arm64) T=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && cargo zigbuild --release --locked --target "$T" \
 && cp "target/$T/release/warren" /warren \
 && mkdir -p /plugins \
 && for p in pangolin rebinding failover-a pg-querylog blocklist-http tailscale devices config-history insights; do \
      (cd plugins/$p && cargo build --release --locked --target wasm32-wasip2) \
      && cp plugins/$p/target/wasm32-wasip2/release/warren_plugin_$(echo $p | tr - _).wasm /plugins/$p.wasm || exit 1; \
    done

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /warren /usr/local/bin/warren
# Directories need +x so the nonroot user can open files inside them.
COPY --chmod=0755 --from=build /plugins/ /usr/share/warren/plugins/
# Config (*.jsonc / *.json git checkout) is mounted at /etc/warren, state at /var/lib/warren.
# Print the editor schema with: docker run --rm warren schema
ENV WARREN_CONFIG=/etc/warren
EXPOSE 53/udp 53/tcp 8053/tcp
ENTRYPOINT ["/usr/local/bin/warren"]
CMD ["serve"]
