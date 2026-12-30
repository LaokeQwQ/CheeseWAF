ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
ARG NODE_IMAGE=node:24.24.0-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS backend
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party ./third_party
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.4.8
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
ARG CHANNEL=container
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath \
  -ldflags="-s -w \
  -X github.com/LaokeQwQ/CheeseWAF/internal/version.Version=${VERSION} \
  -X github.com/LaokeQwQ/CheeseWAF/internal/version.Commit=${COMMIT} \
  -X github.com/LaokeQwQ/CheeseWAF/internal/version.BuildTime=${BUILD_TIME} \
  -X github.com/LaokeQwQ/CheeseWAF/internal/version.Channel=${CHANNEL}" \
  -o /out/cheesewaf ./cmd/cheesewaf

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/index.html web/tsconfig.json web/tsconfig.app.json web/tsconfig.node.json web/vite.config.ts web/vite.proxy.ts ./
COPY web/public ./public
COPY web/scripts ./scripts
COPY web/src ./src
RUN npm run build

FROM ${RUNTIME_IMAGE}
# Pin UID/GID so CI tmpfs mounts and compose can match the non-root runtime user.
ARG CHEESEWAF_UID=10001
ARG CHEESEWAF_GID=10001
# Install the distro CA bundle before dropping to the runtime user. Go verifies
# outbound HTTPS with x509.SystemCertPool, which reads /etc/ssl/certs.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system --gid "${CHEESEWAF_GID}" cheesewaf \
  && useradd --system --uid "${CHEESEWAF_UID}" --gid cheesewaf --home /var/lib/cheesewaf --shell /usr/sbin/nologin cheesewaf \
  && mkdir -p \
    /var/lib/cheesewaf/config \
    /var/lib/cheesewaf/run \
    /var/lib/cheesewaf/certs \
    /var/log/cheesewaf \
    /usr/share/cheesewaf/config \
    /usr/share/cheesewaf/web \
  && chown -R cheesewaf:cheesewaf /var/lib/cheesewaf /var/log/cheesewaf
COPY LICENSE /usr/share/doc/cheesewaf/LICENSE
COPY --from=backend /out/cheesewaf /usr/local/bin/cheesewaf
COPY --from=web /src/web/dist/ /usr/share/cheesewaf/web/
COPY configs/cheesewaf.yaml /usr/share/cheesewaf/config/cheesewaf.yaml
COPY deploy/docker/entrypoint.sh /usr/local/bin/cheesewaf-entrypoint
RUN chmod 0644 /usr/share/cheesewaf/config/cheesewaf.yaml
RUN sed -i \
  -e 's#listen: "127.0.0.1:8080"#listen: "0.0.0.0:8080"#' \
  -e 's#admin_listen: "127.0.0.1:9443"#admin_listen: "0.0.0.0:9443"#' \
  -e 's#admin_public: false#admin_public: true#' \
  -e '/^[[:space:]]*admin_tls:[[:space:]]*$/,/^[[:space:]]*read_timeout:/ s#^\([[:space:]]*enabled:[[:space:]]*\)false$#\1true#' \
  -e 's#cert_file: "./data/certs/admin.crt"#cert_file: "/var/lib/cheesewaf/certs/admin.crt"#' \
  -e 's#key_file: "./data/certs/admin.key"#key_file: "/var/lib/cheesewaf/certs/admin.key"#' \
  -e 's#data_dir: "./data"#data_dir: "/var/lib/cheesewaf"#' \
  -e 's#runtime_dir: "./data/run"#runtime_dir: "/var/lib/cheesewaf/run"#' \
  -e 's#path: "./data/cheesewaf.db"#path: "/var/lib/cheesewaf/cheesewaf.db"#' \
  -e 's#path: "./logs/access.log"#path: "/var/log/cheesewaf/access.log"#' \
  -e 's#target: "./logs"#target: "/var/log/cheesewaf"#' \
  -e 's#path: "./logs/audit.log"#path: "/var/log/cheesewaf/audit.log"#' \
  /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'listen: "0.0.0.0:8080"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'admin_listen: "0.0.0.0:9443"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'admin_public: true' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && sed -n '/^[[:space:]]*admin_tls:[[:space:]]*$/,/^[[:space:]]*read_timeout:/p' /usr/share/cheesewaf/config/cheesewaf.yaml | grep -Eq '^[[:space:]]+enabled:[[:space:]]+true[[:space:]]*$' \
  && [ "$(grep -Fc 'cert_file: "/var/lib/cheesewaf/certs/admin.crt"' /usr/share/cheesewaf/config/cheesewaf.yaml)" -eq 2 ] \
  && [ "$(grep -Fc 'key_file: "/var/lib/cheesewaf/certs/admin.key"' /usr/share/cheesewaf/config/cheesewaf.yaml)" -eq 2 ] \
  && grep -Fq 'data_dir: "/var/lib/cheesewaf"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'runtime_dir: "/var/lib/cheesewaf/run"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'path: "/var/lib/cheesewaf/cheesewaf.db"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'path: "/var/log/cheesewaf/access.log"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'target: "/var/log/cheesewaf"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && grep -Fq 'path: "/var/log/cheesewaf/audit.log"' /usr/share/cheesewaf/config/cheesewaf.yaml \
  && chmod 0644 /usr/share/cheesewaf/config/cheesewaf.yaml \
  && chmod 0555 /usr/local/bin/cheesewaf-entrypoint
ENV CHEESEWAF_WEB_DIR=/usr/share/cheesewaf/web
ENV CHEESEWAF_CONFIG=/var/lib/cheesewaf/config/cheesewaf.yaml
WORKDIR /var/lib/cheesewaf
USER cheesewaf
EXPOSE 8080 9443
ENTRYPOINT ["/usr/local/bin/cheesewaf-entrypoint"]
CMD ["serve"]
