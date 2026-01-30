FROM golang:1.27 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.work ./
COPY vendor ./vendor
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /tip ./cmd/tip

FROM gcr.io/distroless/static:nonroot
COPY --from=build /tip /tip
EXPOSE 8080 9090
STOPSIGNAL SIGTERM
ENTRYPOINT ["/tip", "--config", "/etc/tip/tip.yaml"]
