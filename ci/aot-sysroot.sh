#!/usr/bin/env bash
# Prepares a NativeAOT Linux cross-build sysroot (Ubuntu 18.04 rootfs, glibc 2.27) from the .NET build-tools image,
# so release binaries do not inherit the build host's glibc floor (an ubuntu-24.04 host links GLIBC_2.34 symbols).
#
#   ci/aot-sysroot.sh x64|arm64        -> /crossrootfs/<arch>
#   dotnet publish src/Tromba.Cli -c Release -r linux-<arch> -p:PublishAot=true -p:SysRoot=/crossrootfs/<arch> -p:LinkerFlavor=lld
#
# Needs docker, clang and lld on the host. The rootfs has absolute symlinks, so it must live at /crossrootfs/<arch>.
set -euo pipefail
arch=${1:?usage: $0 x64|arm64}
case "$arch" in
  # azurelinux-3.0-net10.0-cross-{amd64,arm64}; pinned by digest so a rebuilt image cannot change release binaries unseen.
  x64)   image="mcr.microsoft.com/dotnet-buildtools/prereqs@sha256:c919cc2b6229e52951407e404c7e371473ae0f99214641b0e9312c950dadf4d6" ;;
  arm64) image="mcr.microsoft.com/dotnet-buildtools/prereqs@sha256:d177ceef473879e961ca9b33bc797f012941cade934146b0f19f682b2013794d" ;;
  *) echo "unsupported arch: $arch" >&2; exit 2 ;;
esac
if [ -d "/crossrootfs/$arch/usr/lib" ]; then
  echo "/crossrootfs/$arch already present"
  exit 0
fi
docker pull -q "$image" >/dev/null
cid=$(docker create "$image")
trap 'docker rm "$cid" >/dev/null' EXIT
sudo mkdir -p /crossrootfs
sudo docker cp -q "$cid:/crossrootfs/$arch" /crossrootfs/
test -d "/crossrootfs/$arch/usr/lib" || { echo "rootfs for $arch not found in $image" >&2; exit 1; }
echo "/crossrootfs/$arch ready"
