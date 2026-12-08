# MinIO Community: Docker Hub minio/minio khong con phat hanh (repo bi go) -> build tu ma nguon tai tag release da ghim.
# Context = range/gen/build/_src/minio (scripts/build_apps.py clone + kiem SHA).
FROM golang@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS build
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -ldflags "-s -w" -o /out/minio .

FROM alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
ARG RELEASE=RELEASE.2025-10-15T17-29-55Z
LABEL org.opencontainers.image.version="${RELEASE}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/minio/minio" \
      org.opencontainers.image.revision="9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a"
COPY --from=build /out/minio /usr/bin/minio
COPY LICENSE CREDITS /licenses/
EXPOSE 9000 9001
VOLUME ["/data"]
ENTRYPOINT ["/usr/bin/minio"]
CMD ["server", "/data", "--console-address", ":9001"]
