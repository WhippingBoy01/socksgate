# syntax=docker/dockerfile:1
#
# Multi-stage build producing a scratch image: the binary is static
# (CGO_ENABLED=0), so no base image is needed at runtime.
#
# Run it with host networking and the capabilities it needs:
#   docker run --rm --network host \
#     --cap-add BPF --cap-add NET_ADMIN --cap-add NET_RAW --cap-add PERFMON \
#     --ulimit memlock=-1 --ulimit nofile=1048576 \
#     -v /etc/socksgate:/etc/socksgate socksgate

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/socksgate ./cmd/socksgate

FROM scratch
COPY --from=build /out/socksgate /socksgate
ENTRYPOINT ["/socksgate", "-config", "/etc/socksgate/config.yaml"]
