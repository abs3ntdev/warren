# Multi-arch static musl build. Cross-compiles on the build platform with
# cargo-zigbuild (no QEMU), then copies the static binary into distroless.
#   docker buildx build --platform linux/amd64,linux/arm64 -t splitdns .
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang python3-pip \
 && pip3 install --break-system-packages ziglang \
 && cargo install --locked cargo-zigbuild \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
WORKDIR /src
COPY . .
RUN case "$TARGETARCH" in \
      amd64) T=x86_64-unknown-linux-musl ;; \
      arm64) T=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && cargo zigbuild --release --locked --target "$T" \
 && cp "target/$T/release/splitdns" /splitdns

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /splitdns /usr/local/bin/splitdns
# Config (*.jsonc / *.json git checkout) is mounted at /etc/splitdns, state at /var/lib/splitdns.
# Print the editor schema with: docker run --rm splitdns schema
ENV SPLITDNS_CONFIG=/etc/splitdns
EXPOSE 53/udp 53/tcp 8053/tcp
ENTRYPOINT ["/usr/local/bin/splitdns"]
CMD ["serve"]
