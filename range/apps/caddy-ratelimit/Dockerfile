# Caddy chinh thuc khong co directive rate_limit -> xcaddy them module mholt/caddy-ratelimit (commit ghim).
FROM caddy@sha256:cda07fe9d82728c7ac44d844306d435e98131423dc7b114f05a8a8ecfff94707 AS build
RUN xcaddy build --with github.com/mholt/caddy-ratelimit@5625512f24f6f59d6f64fb3aafe5eecff0b286db

FROM caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/mholt/caddy-ratelimit"
COPY --from=build /usr/bin/caddy /usr/bin/caddy
