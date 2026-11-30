# Build the azure cluster credential plugin (placeholder).
# Build context: the repository root, because this module takes the contract
# package from the parent module:
#   docker build -f providers/azure/Dockerfile -t provider-azure .
FROM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS builder
ARG OS
ARG ARCH

WORKDIR /workspace
# Copy the Go Modules manifests of the parent module and of this one
COPY go.mod go.mod
COPY go.sum go.sum
COPY providers/azure/go.mod providers/azure/go.mod
COPY providers/azure/go.sum providers/azure/go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN cd providers/azure && go mod download

# Copy the go source
COPY pkg/ pkg/
COPY providers/azure/ providers/azure/

ARG API_GROUP_NAME=cluster.core.oam.dev

# Build
RUN cd providers/azure && \
    CGO_ENABLED=0 \
    GOOS=${OS} \
    GOARCH=${ARCH} \
    go build \
        -ldflags="-X 'github.com/oam-dev/cluster-gateway/pkg/config.MetaApiGroupName=${API_GROUP_NAME}'" \
        -o /workspace/provider-azure \
        ./cmd/provider-azure

# Pinned by digest: the runtime's CA bundle is what the provider trusts when it calls the cloud.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

WORKDIR /
COPY --from=builder /workspace/provider-azure /

USER 65532:65532
ENTRYPOINT ["/provider-azure"]
