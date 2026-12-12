# syntax=docker/dockerfile:1.7
# Container image with out-of-tree plugins compiled in. Build from the ronfire
# source root and pass each plugin checkout as a named build context:
#
#   docker build -f docker/plugins.Dockerfile \
#     --build-context plugins=/path/to/plugin-repo \
#     --build-arg RONFIRE_PLUGIN_DIRS=/src/plugins \
#     -t ronfire:with-plugins .
#
# RONFIRE_PLUGIN_DIRS paths are relative to the plugin context root.

FROM alpine:3.22 AS builder

RUN apk add --no-cache build-base cmake openssl-dev

COPY . /src/ronfire
COPY --from=plugins / /src/plugins

ARG RONFIRE_PLUGIN_DIRS=""
RUN test -n "$RONFIRE_PLUGIN_DIRS"

WORKDIR /src/ronfire
RUN cmake -S . -B /build \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_TESTING=OFF \
      -DRONFIRE_PLUGIN_DIRS="$RONFIRE_PLUGIN_DIRS" && \
    cmake --build /build --parallel

FROM alpine:3.22

RUN apk add --no-cache libstdc++ libssl3 libcrypto3

COPY --from=builder /build/ronfire /usr/local/bin/ronfire

ARG RONFIRE_VERSION=unknown
ARG RONFIRE_REVISION=unknown
ARG PLUGIN_VERSION=unknown
ARG PLUGIN_REVISION=unknown
LABEL org.opencontainers.image.title="ronfire" \
      org.opencontainers.image.version="${RONFIRE_VERSION}" \
      org.opencontainers.image.revision="${RONFIRE_REVISION}" \
      com.ronfire.plugin.version="${PLUGIN_VERSION}" \
      com.ronfire.plugin.revision="${PLUGIN_REVISION}"

ENTRYPOINT ["ronfire"]
