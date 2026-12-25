FROM golang:1.27.4 AS build
ARG VERSION=dev
ARG COMMIT=
ARG ARK_VERSION=v0.1.0
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X github.com/Vasant18/haven/internal/buildinfo.Version=${VERSION} -X github.com/Vasant18/haven/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/ ./cmd/haven ./cmd/haven-server ./cmd/haven-agent ./cmd/haven-mcp ./cmd/haven-sim
# Haven stores everything in ARK. The image carries ARK's two programs so one
# image can run the whole demo; a real deployment runs ARK from its own image.
RUN CGO_ENABLED=0 GOBIN=/out go install -trimpath \
    -ldflags="-s -w -X github.com/Vasant18/ark/internal/buildinfo.Version=${ARK_VERSION}" \
    github.com/Vasant18/ark/cmd/ark@${ARK_VERSION} github.com/Vasant18/ark/cmd/arknode@${ARK_VERSION}

FROM alpine:3.22
RUN adduser -D -u 10001 haven && mkdir -p /var/lib/haven /var/lib/haven-agent /var/lib/ark && chown haven /var/lib/haven /var/lib/haven-agent /var/lib/ark
COPY --from=build /out/ /usr/local/bin/
USER haven
VOLUME /var/lib/haven
EXPOSE 17800
ENTRYPOINT ["haven-server"]
CMD ["run", "-dir", "/var/lib/haven", "-listen", "0.0.0.0:17800"]
