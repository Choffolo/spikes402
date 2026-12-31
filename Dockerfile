# Spikes402 proxy image. Config is mounted at runtime; secrets come from
# the environment. Do not bake passwords, seeds, or a live config.json in.
#
# Base images are pinned by digest (distroless recorded 2026-11-21, Go
# refreshed 2026-12-10). Refresh the digests when you bump Go or the
# runtime. The digests are multi-arch indexes (linux/amd64 and
# linux/arm64, among others).
#
# The build stage runs on the builder's platform and cross-compiles Go
# (GOARCH=$TARGETARCH). QEMU is not required to *build* linux/arm64 on
# an amd64 host. The runtime stage is the target platform's distroless
# image (no RUN, so no emulation there either).
#
#   docker build -t spikes402:local .
#   docker buildx build --platform linux/amd64,linux/arm64 -t spikes402:local .

# Go 1.27.5 on Debian bookworm (matches the module toolchain).
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src

# Set automatically by BuildKit. Empty TARGETARCH means "the host" so a
# plain `docker build` still works (used by scripts/sbom.sh).
ARG TARGETOS=linux
ARG TARGETARCH
# The release workflow passes the tag (for example v0.6.0); local builds stay "dev".
ARG VERSION=dev

COPY go.mod go.sum ./
RUN go mod download

COPY LICENSE ./
COPY cmd/spikes402 ./cmd/spikes402
COPY client ./client
COPY internal ./internal
COPY pow ./pow
COPY webbotauth ./webbotauth

RUN case "$VERSION" in ""|*[!A-Za-z0-9._-]*) echo "VERSION must be like v0.6.0, got: $VERSION" >&2; exit 1 ;; esac
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/Choffolo/spikes402/internal/version.Version=${VERSION}" -o /out/spikes402 ./cmd/spikes402
RUN mkdir -p /out/state && chmod 0700 /out/state

# Static, non-root, no shell. Includes CA certificates (needed to fetch
# crawler IP lists). The default user is 65532:65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build --chown=nonroot:nonroot /out/spikes402 /spikes402
COPY --from=build /src/LICENSE /LICENSE
# Empty state dir, owned by the process user, so a named volume starts writable.
COPY --from=build --chown=nonroot:nonroot /out/state /var/lib/spikes402
USER nonroot:nonroot
# Soft heap target for the Go runtime. Override at run time if the host
# has more (or less) memory, e.g. docker compose environment GOMEMLIMIT=512MiB.
# See docs/deploy.md.
ENV GOMEMLIMIT=256MiB
EXPOSE 8402
ENTRYPOINT ["/spikes402"]
CMD ["-config", "/etc/spikes402/config.json"]
