FROM rust:1.97-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --locked --release --bins

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home authodom

WORKDIR /app
COPY --from=builder /build/target/release/authodom_backend /usr/local/bin/authodom_backend
COPY --from=builder /build/target/release/migrate /usr/local/bin/authodom-migrate
COPY config/production.toml /app/config/production.toml

ENV AUTHODOM_CONFIG_FILE=/app/config/production.toml
EXPOSE 3000
USER 10001

ENTRYPOINT ["/usr/local/bin/authodom_backend"]
