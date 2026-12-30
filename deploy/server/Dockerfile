# syntax=docker/dockerfile:1
#
# pasu-server: receives events over HTTP and stores them in /data.
#
#   docker build -f deploy/server/Dockerfile -t pasu-server .
#
# Mount a directory writable by user 65532 at /data and the configuration at
# /etc/pasu-server. The process needs no privileges and no other writable path.
# /healthz answers while it runs and /readyz while the database can be written.

FROM docker.io/library/rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p pasu-server

FROM docker.io/library/debian:bookworm-slim
COPY --from=builder /src/target/release/pasu-server /usr/local/bin/pasu-server
COPY --from=builder /src/crates/pasu-server/connectors /usr/share/pasu-server/connectors
USER 65532:65532
VOLUME /data
EXPOSE 8787
ENTRYPOINT ["pasu-server"]
CMD ["serve", "--config", "/etc/pasu-server/server.yaml"]
