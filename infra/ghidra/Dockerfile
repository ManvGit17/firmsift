# FirmSift binary-analysis image: Ghidra 12.2 headless on Temurin JDK 25 (ADR 0007).
# Build: make build-ghidra. It runs only inside the sandbox (no network, read-only root,
# non-root, job volume read-only); the export script is bind-mounted at run time.

FROM eclipse-temurin:25-jdk-noble@sha256:e1a6ad3d4280bd8c0e501c240b51c85534caf2322a2ae9156fc64ed263f3892f AS unpack
# SHA-256 from the release notes of Ghidra_12.2_build (2026-10-22).
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
    /tmp/ghidra.zip
WORKDIR /opt
# The JDK's jar tool extracts the zip (no extra packages); it drops the exec bits, so
# they are restored for the launch scripts and the native decompiler/sleigh helpers.
RUN jar xf /tmp/ghidra.zip \
 && mv ghidra_12.2_PUBLIC ghidra \
 && rm -rf ghidra/docs ghidra/Extensions ghidra/licenses/*.html \
 && find ghidra -name '*-src.zip' -delete \
 && chmod 0755 ghidra/support/* ghidra/ghidraRun \
 && find ghidra -path '*/os/linux_x86_64/*' -type f -exec chmod 0755 {} + \
 && printf 'VMARGS=-Duser.home=/tmp\nVMARGS=-Djava.io.tmpdir=/tmp\n' >> ghidra/support/launch.properties

FROM eclipse-temurin:25-jdk-noble@sha256:e1a6ad3d4280bd8c0e501c240b51c85534caf2322a2ae9156fc64ed263f3892f
COPY --from=unpack /opt/ghidra /opt/ghidra
LABEL org.opencontainers.image.title="firmsift-ghidra" \
      org.opencontainers.image.version="12.2-1" \
      org.opencontainers.image.source="https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build"
ENV HOME=/tmp XDG_CONFIG_HOME=/tmp/.config XDG_CACHE_HOME=/tmp/.cache
USER 1000:1000
WORKDIR /tmp
ENTRYPOINT ["/opt/ghidra/support/analyzeHeadless"]
