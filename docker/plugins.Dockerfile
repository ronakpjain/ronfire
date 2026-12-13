# syntax=docker/dockerfile:1.7
# Container image with out-of-tree plugins compiled in.
#
# The build context must contain both checkouts:
#   context/ronfire/   ronfire source root
#   context/plugins/   one directory per plugin, each with a CMakeLists.txt
#
#   docker build -f context/ronfire/docker/plugins.Dockerfile \
#     --build-arg RONFIRE_PLUGIN_DIRS=/src/plugins/hello \
#     -t ronfire:with-plugins context

FROM alpine:3.22 AS builder

RUN apk add --no-cache build-base cmake openssl-dev

COPY ronfire /src/ronfire
COPY plugins /src/plugins

ARG RONFIRE_PLUGIN_DIRS=""
ARG BUILD_JOBS="1"
RUN test -n "$RONFIRE_PLUGIN_DIRS"

WORKDIR /src/ronfire
RUN cmake -S . -B /build \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_TESTING=OFF \
      -DRONFIRE_PLUGIN_DIRS="$RONFIRE_PLUGIN_DIRS" && \
    cmake --build /build --parallel "$BUILD_JOBS"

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
