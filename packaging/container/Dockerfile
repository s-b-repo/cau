# Multi-stage OCI image for the CAU EDR Linux sensor (Debian Trixie + libyara).
# Build: docker build -f packaging/container/Dockerfile -t cau-sensor:0.10.0 .
# (or: podman build -f packaging/container/Dockerfile -t cau-sensor:0.10.0 .)
# NOTE: Image build requires network access or pre-populated apt mirror for libyara;
# Go dependencies build completely offline via vendored vendor/.

FROM golang:1.24-trixie AS build
WORKDIR /src
COPY . .
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends libyara-dev pkg-config gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
ARG VERSION=0.10.0
ENV CGO_ENABLED=1 GOPROXY=off GOFLAGS=-mod=vendor
RUN make build build-mcp VERSION="${VERSION}"

FROM debian:trixie-slim AS runtime
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends libyara10 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --no-create-home --shell /usr/sbin/nologin cau \
    && install -d -m 0750 -o cau -g cau /var/lib/cau /var/log/cau
COPY --from=build /src/cau /usr/bin/cau
COPY --from=build /src/cau-mcp /usr/bin/cau-mcp
COPY --from=build /src/rules /usr/share/cau/rules
COPY --from=build /src/signatures /usr/share/cau/signatures
COPY --from=build /src/LICENSE /usr/share/licenses/cau/LICENSE

USER cau:cau
ENTRYPOINT ["/usr/bin/cau"]
CMD ["scan", "--dir", "/host", "--format", "json", "--interval", "1h", "--fail-on", "none", "--quiet"]
