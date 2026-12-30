ARG BUILDER_IMAGE=golang:1.26-alpine
ARG RUNTIME_IMAGE=alpine:3.21

FROM ${BUILDER_IMAGE} AS builder

WORKDIR /src
COPY go.mod go.sum ./
COPY . .

ARG VERSION=0.4.0
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG TARGETVARIANT=""
ARG GOPROXY=""

RUN if [ -n "${GOPROXY}" ]; then export GOPROXY="${GOPROXY}"; fi && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    GOARM=$(echo "${TARGETVARIANT}" | sed 's/^v//') \
    go build -trimpath \
      -ldflags "-s -w -X github.com/thingslinkio/thingslink-edge/internal/app.Version=${VERSION} -X github.com/thingslinkio/thingslink-edge/internal/app.Commit=${COMMIT} -X github.com/thingslinkio/thingslink-edge/internal/app.BuildTime=${BUILD_TIME}" \
      -o /out/thingslink-edge ./cmd/thingslink-edge

FROM ${RUNTIME_IMAGE}

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S thingslink && adduser -S -G thingslink thingslink \
    && mkdir -p /var/lib/thingslink-edge /etc/thingslink-edge/secrets \
    && chown -R thingslink:thingslink /var/lib/thingslink-edge /etc/thingslink-edge

COPY --from=builder /out/thingslink-edge /usr/local/bin/thingslink-edge

USER thingslink
WORKDIR /var/lib/thingslink-edge

ENTRYPOINT ["/usr/local/bin/thingslink-edge"]
CMD ["run", "--config", "/etc/thingslink-edge/edge.yaml"]
