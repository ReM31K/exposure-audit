# Image for exposure-audit (Group 09 specification).
#
# The final image contains only two things:
#   - the program, compiled as a single static binary;
#   - its own set of trusted root certificates (used by TLS-01),
# so the rules and the output are identical for everyone who runs it.
# It contains no shell and no dig, openssl or curl.
#
# Build:   docker build -t exposure-audit .
# Run:     docker run --rm -v "$PWD":/data <image>@sha256:<digest> \
#              exposure-audit -v -c tls -f /data/domains.txt example.org

# Stage 1: compile. The base image is pinned by digest, not only by tag, so
# every build uses the same compiler and the same root certificates.
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build

WORKDIR /src

# Download dependencies first so this layer is cached between builds.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# CGO_ENABLED=0: static binary, no dependency on the system C library.
# -trimpath and -buildvcs=false: no local paths or git data in the binary,
# so the same sources give the same binary on any machine.
# -s -w: drop debug information to make the binary smaller.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" \
        -o /out/exposure-audit ./cmd/exposure-audit

# Stage 2: the distributed image, starting from an empty image.
FROM scratch

# Root certificates from the pinned build image. Go reads this file on Linux.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/exposure-audit /usr/local/bin/exposure-audit

# scratch defines no PATH; it is needed to run "exposure-audit" by name, as in
# the specification's example. The program itself reads no environment variable.
ENV PATH=/usr/local/bin

# Run as an unprivileged user (no account file is needed for a numeric ID).
USER 65534:65534

# Domain files are mounted here (docker run -v "$PWD":/data ...).
WORKDIR /data

# Without arguments the image prints the help text.
CMD ["exposure-audit", "-help"]
