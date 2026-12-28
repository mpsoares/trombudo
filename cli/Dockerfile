# syntax=docker/dockerfile:1
# check=skip=FromPlatformFlagConstDisallowed
# (the sysroot stages pin linux/amd64 on purpose: files are only copied out of them, never executed)
# Tromba container image: NativeAOT binary (same build as the release archives) on a chiseled (distroless) Ubuntu base.
# Non-root (UID 1654), no shell, no package manager; CA certificates included for osv/ghsa/kev/epss.
#   docker run --rm -v "$PWD:/src:ro" ghcr.io/mpsoares/tromba scan /src --format json
# Build: docker buildx build --platform linux/amd64,linux/arm64 -t tromba:dev .
# The build stage always runs on the build platform and cross-compiles: NativeAOT links with clang/lld against the
# glibc 2.27 sysroots from the .NET build-tools images (same digests as ci/aot-sysroot.sh), so no QEMU emulation is needed.

# Only files are copied out of these (never run), so their own platform is irrelevant; only the target's is pulled.
FROM --platform=linux/amd64 mcr.microsoft.com/dotnet-buildtools/prereqs@sha256:c919cc2b6229e52951407e404c7e371473ae0f99214641b0e9312c950dadf4d6 AS sysroot-amd64
FROM --platform=linux/amd64 mcr.microsoft.com/dotnet-buildtools/prereqs@sha256:d177ceef473879e961ca9b33bc797f012941cade934146b0f19f682b2013794d AS sysroot-arm64
FROM sysroot-${TARGETARCH} AS sysroot

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG TARGETARCH
ARG VERSION=0.0.0-local
RUN apt-get update && apt-get install -y --no-install-recommends clang lld llvm && rm -rf /var/lib/apt/lists/*
# /crossrootfs/<x64|arm64> for the target; its absolute symlinks need it to keep that path.
COPY --from=sysroot /crossrootfs /crossrootfs
WORKDIR /build
COPY global.json Directory.Build.props .editorconfig ./
COPY src/ src/
COPY README.md LICENSES.md ./
RUN arch=$([ "$TARGETARCH" = "amd64" ] && echo x64 || echo "$TARGETARCH") && \
    dotnet publish src/Tromba.Cli -c Release -r "linux-$arch" -p:PublishAot=true -p:SysRoot="/crossrootfs/$arch" \
      -p:LinkerFlavor=lld -p:Version="$VERSION" -p:DebugType=none -o /out -warnaserror

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled
ARG VERSION=0.0.0-local
LABEL org.opencontainers.image.title="tromba" \
      org.opencontainers.image.description="NuGet and npm dependency vulnerability scanner (CLI)" \
      org.opencontainers.image.source="https://github.com/mpsoares/trombudo" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION"
COPY --from=build /out/tromba /usr/local/bin/tromba
# Lets `tromba update` print the image upgrade command.
ENV TROMBA_CONTAINER=1
USER $APP_UID
WORKDIR /src
# Never the interactive UI in a container; a TTY (-t) would otherwise open it for `scan`.
ENTRYPOINT ["/usr/local/bin/tromba"]
CMD ["scan", "/src", "--no-tui"]
