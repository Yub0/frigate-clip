# Build stage: cargo on rust:1-bookworm. Runtime: Debian slim with ffmpeg (x264, libopus, aac) and VAAPI.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
ARG TARGETARCH
# VAAPI drivers are Intel-only, so they exist for amd64 only: i965-va-driver covers Sandy Bridge,
# intel-media-va-driver covers Gen8+, and vainfo helps diagnose VAAPI. arm64 images run with hwaccel = "none".
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg ca-certificates libssl3 \
 && if [ "$TARGETARCH" = "amd64" ]; then \
      apt-get install -y --no-install-recommends vainfo i965-va-driver intel-media-va-driver; \
    fi \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/frigate-clip /usr/local/bin/frigate-clip
COPY LICENSE NOTICE /usr/share/doc/frigate-clip/

# Non-root runtime user matching the Kubernetes securityContext (UID/GID 10001).
RUN groupadd --system --gid 10001 frigate-clip \
 && useradd --system --uid 10001 --gid frigate-clip --no-create-home --home-dir /var/lib/frigate-clip --shell /usr/sbin/nologin frigate-clip \
 && install -d -m 0700 -o 10001 -g 10001 /var/lib/frigate-clip \
 && install -d -m 0750 -o root -g 10001 /etc/frigate-clip
USER 10001:10001

ENTRYPOINT ["frigate-clip"]
CMD ["--config", "/etc/frigate-clip/config.toml"]
