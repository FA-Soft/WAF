#!/usr/bin/env bash
# Builds the container image from the Linux packages (step 77).
#
#   deploy/docker/build-image.sh                                   linux/amd64, loaded into the local Docker as wafgateway:dev
#   deploy/docker/build-image.sh linux/arm64                       for a Raspberry Pi (needs QEMU emulation to run here)
#   TAG=wafgateway:1.2.0 VERSION=1.2.0 deploy/docker/build-image.sh
#
# The release workflow builds both architectures at once, with an SBOM and a provenance attestation, and pushes them.
set -euo pipefail

PLATFORM="${1:-linux/amd64}"
TAG="${TAG:-wafgateway:dev}"
VERSION="${VERSION:-}"   # empty: a development build
REPOSITORY="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

case "$PLATFORM" in
    linux/amd64) runtime=linux-x64 ;;
    linux/arm64) runtime=linux-arm64 ;;
    *) echo "Unsupported platform: $PLATFORM (linux/amd64 or linux/arm64)" >&2; exit 2 ;;
esac

if [ "${SKIP_PACKAGE:-}" != 1 ]; then
    VERSION="$VERSION" bash "$REPOSITORY/deploy/linux/build-package.sh" "$runtime"
fi

docker buildx build --platform "$PLATFORM" --file "$REPOSITORY/deploy/docker/Dockerfile" \
    --build-arg "VERSION=${VERSION:-dev}" --tag "$TAG" --load "$REPOSITORY"
echo "==> Image: $TAG ($PLATFORM)"
