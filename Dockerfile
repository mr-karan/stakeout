FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/stakeout ./cmd/stakeout

FROM alpine:3.22
RUN apk add --no-cache ca-certificates mtr
COPY --from=build /out/stakeout /usr/local/bin/stakeout
ENTRYPOINT ["/usr/local/bin/stakeout"]
CMD ["-config", "/etc/stakeout/config.yaml"]
