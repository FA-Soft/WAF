# syntax=docker/dockerfile:1
#
# The WAF Gateway as a container image (step 77): the same self-contained Linux package as the installer, on a chiseled
# (distroless) Ubuntu image with only the libraries .NET needs, ICU and time zones. No shell, no package manager.
# Runs as a non-root user; everything it keeps is in the volume /var/lib/wafgateway.
#
# Built from the packages of deploy/linux/build-package.sh (one per architecture), from the repository root:
#
#   bash deploy/linux/build-package.sh linux-x64
#   docker build -f deploy/docker/Dockerfile -t wafgateway .                   amd64
#   deploy/docker/build-image.sh                                                does both
#
# Release images (amd64 and arm64, signed) are built by .github/workflows/release.yml: ghcr.io/fa-soft/wafgateway.

ARG BASE_IMAGE=mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled-extra

# The package of the target architecture (Docker's names: amd64, arm64; .NET's: linux-x64, linux-arm64).
FROM scratch AS package-amd64
COPY artifacts/linux/wafgateway-linux-x64/ /app/

FROM scratch AS package-arm64
COPY artifacts/linux/wafgateway-linux-arm64/ /app/

FROM package-${TARGETARCH} AS package

# The data folder, owned by the user the gateway runs as (the image has no shell to create it).
FROM --platform=$BUILDPLATFORM busybox:stable AS folders
RUN mkdir -p /out/var/lib/wafgateway

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="WAF Gateway" \
      org.opencontainers.image.description="Reverse proxy with a web application firewall and a web admin UI" \
      org.opencontainers.image.vendor="FA-Soft" \
      org.opencontainers.image.licenses="LicenseRef-FA-Soft-Proprietary" \
      org.opencontainers.image.source="https://github.com/FA-Soft/WAF" \
      org.opencontainers.image.documentation="https://github.com/FA-Soft/WAF#docker" \
      org.opencontainers.image.version="${VERSION}"

WORKDIR /app
# Only what the gateway runs with: not the installer, the systemd units or the keepalived examples of the package.
COPY --from=package --chmod=0755 /app/WafGateway /app/wafctl /app/
COPY --from=package /app/libe_sqlite3.so /app/appsettings.json /app/WafGateway.staticwebassets.endpoints.json \
     /app/LICENSE /app/THIRD-PARTY-NOTICES.md /app/PACKAGE /app/
COPY --from=package /app/wwwroot/ /app/wwwroot/
COPY --from=folders --chown=1654:1654 /out/var/lib/wafgateway /var/lib/wafgateway

# Settings as in appsettings.json, as environment variables (Gateway__Section__Key). Ports above 1024, so the
# non-root user needs no extra capability; publish them as 80 and 443 on the host (-p 80:8080 -p 443:8443).
# Container mode: the admin UI listens on the container's interfaces (publish it only as -p 127.0.0.1:8900:8900).
# ASPNETCORE_HTTP_PORTS of the .NET base image is cleared: the gateway opens its own listeners.
ENV DOTNET_ENVIRONMENT=Production \
    ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_HTTP_PORTS= \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    Gateway__Storage__DataDirectory=/var/lib/wafgateway \
    Gateway__Endpoints__HttpPort=8080 \
    Gateway__Endpoints__HttpsPort=8443 \
    Gateway__Endpoints__AdminPort=8900 \
    Gateway__Admin__ContainerMode=true

# The "app" user of the .NET images.
USER 1654
VOLUME ["/var/lib/wafgateway"]
EXPOSE 8080 8443 8900

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 CMD ["/app/wafctl", "health"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/app/WafGateway"]
