FROM rust:1.98-alpine AS build

WORKDIR /build
COPY . .
ENV RUSTFLAGS='-C target-feature=+crt-static'

RUN apk add --no-cache build-base ca-certificates
RUN target="$(rustc -vV | sed -n 's/^host: //p')" && \
    cargo build --locked --release --target "$target" && \
    cp "target/$target/release/simple-traefik-forwardauth" /build/simple-traefik-forwardauth

FROM scratch
COPY --from=build \
    /etc/ssl/certs/ca-certificates.crt \
    /etc/ssl/certs/ca-certificates.crt
COPY --from=build /build/simple-traefik-forwardauth /simple-traefik-forwardauth
EXPOSE 3759
ENTRYPOINT ["/simple-traefik-forwardauth"]
