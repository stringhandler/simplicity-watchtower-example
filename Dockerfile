# The generic watchtower daemon. examples/*/docker-compose.yml run it with an example's
# config; it reads ./watchtower.toml from its working directory, /watch.
#
#   docker build -t watchtower:dev .
FROM rust:1.92-slim-bookworm AS build
WORKDIR /src/watchtower
COPY . .
RUN cargo build --release --locked -p watchtower

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --home-dir /watch watchtower
COPY --from=build /src/watchtower/target/release/watchtower /usr/local/bin/watchtower
USER watchtower
WORKDIR /watch
ENTRYPOINT ["watchtower"]
CMD ["check"]
