# syntax=docker/dockerfile:1

# libewf: build from source (GIFT PPA lacks arm64 packages)
# Build against FUSE 2 (libfuse-dev), not libfuse3-dev: this libewf release's
# configure prefers fuse3 and then defines only HAVE_LIBFUSE3, but ewfmount.c
# compiles its mount code under HAVE_LIBFUSE, so a fuse3 build yields an
# ewfmount that prints "No sub system to mount EWF format." The runtime image
# already carries libfuse2 (dislocker, afflib-tools, libvshadow-utils) and
# fuse3 provides the fusermount symlink libfuse2 execs.
FROM ubuntu:22.04 AS libewf-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        pkg-config \
        zlib1g-dev \
        libbz2-dev \
        libssl-dev \
        libfuse-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://github.com/libyal/libewf/releases/download/20240506/libewf-experimental-20240506.tar.gz \
        -o /tmp/libewf.tar.gz \
    && tar xzf /tmp/libewf.tar.gz -C /tmp \
    && cd /tmp/libewf-20240506 \
    && ./configure --prefix=/opt/libewf \
    && make -j"$(nproc)" \
    && make install

# ntfs-3g: rebuild with external FUSE (libfuse2 -> setuid fusermount3) so the
# unprivileged mulder user can mount NTFS image files. Ubuntu's package uses
# integrated FUSE without setuid, which refuses every non-root mount; making it
# setuid would parse hostile evidence with root privileges instead.
# --disable-library links libntfs-3g statically so nothing shadows the distro
# copy that libguestfs-tools depends on.
# Source is the GitHub tag archive: tuxera.com answers CI runners with 403. The
# archive carries no generated configure, hence autogen.sh and the autotools;
# libgcrypt20-dev only supplies the AM_PATH_LIBGCRYPT macro autoreconf needs.
FROM libewf-builder AS ntfs-3g-builder
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        autoconf \
        automake \
        libtool \
        libgcrypt20-dev \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://github.com/tuxera/ntfs-3g/archive/refs/tags/2022.10.3.tar.gz \
        -o /tmp/ntfs-3g.tgz \
    && echo "8bd7749ea9d8534c9f0664d48b576e90b96d45ec8803c9427f6ffaa2f0dde299  /tmp/ntfs-3g.tgz" \
        | sha256sum -c - \
    && tar xzf /tmp/ntfs-3g.tgz -C /tmp \
    && cd /tmp/ntfs-3g-2022.10.3 \
    && ./autogen.sh \
    && ./configure --with-fuse=external \
        --disable-library --disable-ntfsprogs \
    && make -j"$(nproc)" \
    && make install DESTDIR=/opt/ntfs-3g \
    && strip --strip-debug /opt/ntfs-3g/bin/ntfs-3g

# Keep headers/static libraries available to bulk-builder, but out of runtime.
FROM libewf-builder AS libewf-runtime
RUN strip --strip-debug /opt/libewf/bin/* /opt/libewf/lib/libewf.so.* \
    && rm -rf /opt/libewf/include /opt/libewf/lib/pkgconfig \
    && rm -f /opt/libewf/lib/libewf.a /opt/libewf/lib/libewf.la

# bulk_extractor: build from source with libewf support
FROM ubuntu:22.04 AS bulk-builder

ENV DEBIAN_FRONTEND=noninteractive

COPY --from=libewf-builder /opt/libewf /opt/libewf

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        ca-certificates \
        python3 \
        pkg-config \
        autoconf \
        automake \
        flex \
        libtool \
        libssl-dev \
        libre2-dev \
        zlib1g-dev \
        libbz2-dev \
    && rm -rf /var/lib/apt/lists/*

ENV PKG_CONFIG_PATH=/opt/libewf/lib/pkgconfig \
    CPPFLAGS="-I/opt/libewf/include" \
    LDFLAGS="-L/opt/libewf/lib" \
    LD_LIBRARY_PATH=/opt/libewf/lib

RUN git clone --recursive --depth 1 \
        https://github.com/simsong/bulk_extractor.git /tmp/bulk_extractor \
    && cd /tmp/bulk_extractor \
    && ./bootstrap.sh \
    && ./configure --prefix=/opt/bulk_extractor --with-libewf=/opt/libewf \
    && make -j"$(nproc)" \
    && make install

RUN strip --strip-debug /opt/bulk_extractor/bin/bulk_extractor

# Eric Zimmerman tools: .NET runtime + forensic parsers
FROM ubuntu:22.04 AS eztools-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# SSL read failures (curl 56) need --retry-all-errors, not just --retry.
RUN curl -fsSL --retry 3 --retry-all-errors --connect-timeout 30 --max-time 120 \
        https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh \
    && chmod +x /tmp/dotnet-install.sh \
    && /tmp/dotnet-install.sh --channel 10.0 --runtime dotnet \
        --install-dir /opt/dotnet \
    && rm /tmp/dotnet-install.sh

# /net/ always serves the vendor's current build (.NET 10 since net9/ was
# retired), so the runtime channel above has to follow it.
RUN mkdir -p /opt/zimmermantools && cd /opt/zimmermantools \
    && for tool in AmcacheParser AppCompatCacheParser EvtxECmd JLECmd LECmd MFTECmd PECmd RBCmd RECmd SBECmd SrumECmd; do \
        wget -q "https://download.ericzimmermanstools.com/net/${tool}.zip" \
            -O "/tmp/${tool}.zip" \
        && unzip -qo "/tmp/${tool}.zip" -d /opt/zimmermantools \
        && rm "/tmp/${tool}.zip"; \
    done

# Volatility 3 symbol tables (data-only; pin to build platform to avoid QEMU)
FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS symbols-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/vol-symbols \
    && wget -q https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip \
        -O /opt/vol-symbols/windows.zip \
    && wget -q https://downloads.volatilityfoundation.org/volatility3/symbols/linux.zip \
        -O /opt/vol-symbols/linux.zip

# YARA rule libraries (data-only; pin to build platform to avoid QEMU)
FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS yara-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ARG SIGNATURE_BASE_SHA=e737ebd96c27a52ee99485d4d3e02e9c256d1d3a
RUN git init /opt/signature-base \
    && cd /opt/signature-base \
    && git remote add origin https://github.com/Neo23x0/signature-base.git \
    && git fetch --depth 1 origin "$SIGNATURE_BASE_SHA" \
    && git checkout --detach FETCH_HEAD

# Hayabusa: Sigma rule engine for Windows EVTX logs.
# amd64: pre-built musl binary (statically linked, no GLIBC dependency).
# arm64: build from source because the pre-built aarch64-gnu binary requires
# GLIBC >= 2.38 while Ubuntu 22.04 ships GLIBC 2.35.
FROM ubuntu:22.04 AS hayabusa-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip git build-essential \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG HAYABUSA_VERSION=3.8.1
RUN mkdir -p /opt/hayabusa \
    && if [ "$TARGETARCH" != "arm64" ]; then \
        curl -fsSL "https://github.com/Yamato-Security/hayabusa/releases/download/v${HAYABUSA_VERSION}/hayabusa-${HAYABUSA_VERSION}-lin-x64-musl.zip" \
            -o /tmp/hayabusa.zip \
        && unzip /tmp/hayabusa.zip -d /opt/hayabusa \
        && chmod +x /opt/hayabusa/hayabusa-${HAYABUSA_VERSION}-lin-x64-musl \
        && ln -s /opt/hayabusa/hayabusa-${HAYABUSA_VERSION}-lin-x64-musl /opt/hayabusa/hayabusa \
        && rm /tmp/hayabusa.zip; \
    else \
        curl --proto '=https' --tlsv1.2 -fsSL \
            https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-unknown-linux-gnu/rustup-init \
            -o /tmp/rustup-init \
        && printf '%s  %s\n' \
            '9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282' /tmp/rustup-init \
            | sha256sum --check --strict \
        && chmod +x /tmp/rustup-init \
        && /tmp/rustup-init -y --default-toolchain stable --profile minimal \
        && rm /tmp/rustup-init \
        && export PATH="/root/.cargo/bin:${PATH}" \
        && git clone --depth 1 --branch v${HAYABUSA_VERSION} \
            --recurse-submodules --shallow-submodules \
            https://github.com/Yamato-Security/hayabusa.git /tmp/hayabusa-src \
        && cd /tmp/hayabusa-src \
        && cargo build --release \
        && cp target/release/hayabusa /opt/hayabusa/hayabusa \
        && cp -r config rules /opt/hayabusa/ \
        && rm -rf /tmp/hayabusa-src /root/.cargo /root/.rustup; \
    fi

# radare2: fetch release .deb from GitHub (not in Ubuntu 22.04 repos)
FROM ubuntu:22.04 AS radare2-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG RADARE2_VERSION=5.9.8
RUN ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_${ARCH}.deb" \
        -o /tmp/radare2.deb

# MITRE ATT&CK Enterprise + ICS STIX data (data-only; pin to build platform to avoid QEMU)
FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS attack-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/attack \
    && curl -fsSL https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json \
        -o /opt/attack/enterprise-attack.json \
    && curl -fsSL https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json \
        -o /opt/attack/ics-attack.json

# Ransomware reference data (data-only; pin to build platform to avoid QEMU):
# the LOLRMM remote access tool catalog and the ThreatLabz ransom note corpus.
# Neither repository tags releases, so both are pinned to a commit.
FROM --platform=$BUILDPLATFORM ubuntu:22.04 AS ransomware-data-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG LOLRMM_VERSION=0c2d56639673a232ff9d2548e16c6d045d3a1217
ARG LOLRMM_SHA256=607f5195c0a16f8dcc2e382c91557cd1c0d7fe21d07fcd64df4c45dad1731e20
ARG RANSOMWARE_NOTES_VERSION=8765d0b53dc09571b217a3fa3365730c46be9dee
RUN mkdir -p /opt/lolrmm /opt/ransomware-notes \
    && curl -fsSL "https://raw.githubusercontent.com/magicsword-io/LOLRMM/${LOLRMM_VERSION}/website/public/api/rmm_tools.json" \
        -o /opt/lolrmm/rmm_tools.json \
    && echo "${LOLRMM_SHA256}  /opt/lolrmm/rmm_tools.json" | sha256sum -c - \
    && curl -fsSL "https://raw.githubusercontent.com/magicsword-io/LOLRMM/${LOLRMM_VERSION}/LICENSE" \
        -o /opt/lolrmm/LICENSE \
    && curl -fsSL "https://github.com/ThreatLabz/ransomware_notes/archive/${RANSOMWARE_NOTES_VERSION}.tar.gz" \
        | tar xz -C /opt/ransomware-notes --strip-components=1

# stegdetect: build from source
FROM ubuntu:22.04 AS stegdetect-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        build-essential \
        git \
        ca-certificates \
        autoconf \
        automake \
        libtool \
        libjpeg-dev \
    && rm -rf /var/lib/apt/lists/*

ARG STEGDETECT_SHA=28a4f074a71c682581314491224f9f41511c82e7
RUN git clone https://github.com/redNixon/stegdetect.git /tmp/stegdetect \
    && cd /tmp/stegdetect && git checkout $STEGDETECT_SHA \
    && autoreconf -ivf \
    && CFLAGS="-O2 -fcommon" ./configure --prefix=/opt/stegdetect \
    && make -j"$(nproc)" \
    && mkdir -p /opt/stegdetect/bin /opt/stegdetect/share /opt/stegdetect/man/man1 \
    && make install

RUN strip --strip-debug /opt/stegdetect/bin/stegdetect /opt/stegdetect/bin/stegbreak

# CAPA: download pre-built binary (multi-arch)
FROM ubuntu:22.04 AS capa-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG CAPA_VERSION=9.4.0
RUN case "${TARGETARCH}" in \
        arm64) CAPA_ARCH="linux-arm64" ;; \
        *)     CAPA_ARCH="linux" ;; \
    esac \
    && curl -fsSL "https://github.com/mandiant/capa/releases/download/v${CAPA_VERSION}/capa-v${CAPA_VERSION}-${CAPA_ARCH}.zip" \
        -o /tmp/capa.zip \
    && unzip /tmp/capa.zip -d /opt/capa \
    && chmod +x /opt/capa/capa \
    && rm /tmp/capa.zip

# FLOSS: download pre-built binary (amd64 only; arm64 uses pip in runtime)
FROM ubuntu:22.04 AS floss-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG FLOSS_VERSION=3.1.0
RUN mkdir -p /opt/floss \
    && if [ "$TARGETARCH" = "amd64" ]; then \
        curl -fsSL "https://github.com/mandiant/flare-floss/releases/download/v${FLOSS_VERSION}/floss-v${FLOSS_VERSION}-linux.zip" \
            -o /tmp/floss.zip \
        && unzip /tmp/floss.zip -d /opt/floss \
        && chmod +x /opt/floss/floss \
        && rm /tmp/floss.zip; \
    fi

# gitleaks: download pre-built binary (multi-arch)
FROM ubuntu:22.04 AS gitleaks-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
RUN case "${TARGETARCH}" in \
        arm64) GITLEAKS_ARCH="arm64" ;; \
        *)     GITLEAKS_ARCH="x64" ;; \
    esac \
    && mkdir -p /opt/gitleaks \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz" \
        | tar xz -C /opt/gitleaks \
    && chmod +x /opt/gitleaks/gitleaks

# zizmor: download pre-built binary (multi-arch; needs GLIBC 2.34, jammy has 2.35)
FROM ubuntu:22.04 AS zizmor-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG ZIZMOR_VERSION=1.32.0
RUN case "${TARGETARCH}" in \
        arm64) ZIZMOR_ARCH="aarch64" ;; \
        *)     ZIZMOR_ARCH="x86_64" ;; \
    esac \
    && mkdir -p /opt/zizmor \
    && curl -fsSL "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${ZIZMOR_ARCH}-unknown-linux-gnu.tar.gz" \
        | tar xz -C /opt/zizmor \
    && chmod +x /opt/zizmor/zizmor

# evtx_dump: download pre-built binary (amd64: static musl; arm64: gnu, needs GLIBC 2.18)
FROM ubuntu:22.04 AS evtx-dump-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG EVTX_DUMP_VERSION=0.15.1
RUN case "${TARGETARCH}" in \
        arm64) EVTX_DUMP_TARGET="aarch64-unknown-linux-gnu" ;; \
        *)     EVTX_DUMP_TARGET="x86_64-unknown-linux-musl" ;; \
    esac \
    && mkdir -p /opt/evtx-dump \
    && curl -fsSL "https://github.com/omerbenamram/evtx/releases/download/v${EVTX_DUMP_VERSION}/evtx_dump-v${EVTX_DUMP_VERSION}-${EVTX_DUMP_TARGET}" \
        -o /opt/evtx-dump/evtx_dump \
    && chmod +x /opt/evtx-dump/evtx_dump

# Chainsaw: download pre-built binary (multi-arch), Sigma rules, and mappings
FROM ubuntu:22.04 AS chainsaw-fetch

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG CHAINSAW_VERSION=2.16.0
RUN case "${TARGETARCH}" in \
        arm64) CHAINSAW_ARCH="aarch64-unknown-linux-gnu" ;; \
        *)     CHAINSAW_ARCH="x86_64-unknown-linux-gnu" ;; \
    esac \
    && curl -fsSL "https://github.com/WithSecureLabs/chainsaw/releases/download/v${CHAINSAW_VERSION}/chainsaw_${CHAINSAW_ARCH}.tar.gz" \
        -o /tmp/chainsaw.tar.gz \
    && mkdir -p /opt/chainsaw \
    && tar xzf /tmp/chainsaw.tar.gz -C /opt/chainsaw --strip-components=1 \
    && chmod +x /opt/chainsaw/chainsaw \
    && rm /tmp/chainsaw.tar.gz

RUN git clone --depth 1 --branch v${CHAINSAW_VERSION} \
        https://github.com/WithSecureLabs/chainsaw.git /tmp/chainsaw-repo \
    && cp -r /tmp/chainsaw-repo/mappings /opt/chainsaw/mappings \
    && cp -r /tmp/chainsaw-repo/rules /opt/chainsaw/rules \
    && rm -rf /tmp/chainsaw-repo

ARG SIGMA_VERSION=r2024-09-02
RUN curl -fsSL "https://github.com/SigmaHQ/sigma/archive/refs/tags/${SIGMA_VERSION}.tar.gz" \
        -o /tmp/sigma.tar.gz \
    && mkdir -p /opt/sigma-rules \
    && tar xzf /tmp/sigma.tar.gz -C /opt/sigma-rules --strip-components=1 \
    && rm /tmp/sigma.tar.gz

# Suricata: build from source for arm64 (amd64 uses PPA in runtime)
FROM ubuntu:22.04 AS suricata-builder

ENV DEBIAN_FRONTEND=noninteractive

ARG TARGETARCH
ARG SURICATA_VERSION=7.0.7
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    mkdir -p /opt/suricata /etc/suricata \
    && if [ "$TARGETARCH" = "arm64" ]; then \
        sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
            build-essential ca-certificates curl pkg-config \
            libpcre2-dev libpcap-dev libyaml-dev libjansson-dev \
            libcap-ng-dev libmagic-dev zlib1g-dev liblz4-dev \
            rustc cargo python3-yaml \
        && rm -rf /var/lib/apt/lists/* \
        && curl -fsSL "https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz" \
            -o /tmp/suricata.tar.gz \
        && tar xzf /tmp/suricata.tar.gz -C /tmp \
        && cd /tmp/suricata-${SURICATA_VERSION} \
        && ./configure --prefix=/opt/suricata --sysconfdir=/etc \
            --localstatedir=/var --enable-non-root --disable-geoip \
        && make -j"$(nproc)" \
        && make install \
        && rm -rf /tmp/suricata*; \
    fi

RUN if [ "$TARGETARCH" = "arm64" ]; then \
        strip --strip-debug /opt/suricata/bin/suricata \
        && find /opt/suricata/lib -type f -name 'libhtp.so.*' \
            -exec strip --strip-debug {} + \
        && rm -rf /opt/suricata/include /opt/suricata/lib/pkgconfig \
        && rm -f /opt/suricata/lib/libhtp.a /opt/suricata/lib/libhtp.la; \
    fi

# nfdump: build the release from its tag archive. Ubuntu 22.04 packages nfdump
# 1.6, which cannot read the layout-2 files nfdump 1.7 collectors write. The
# NetFlow tools run /opt/nfdump/bin/nfdump; nfcapd stays for the container
# smoke test, which collects a synthetic NetFlow v5 export with it. libbsd
# supplies arc4random(), which glibc 2.35 lacks.
FROM ubuntu:22.04 AS nfdump-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        autoconf \
        automake \
        libtool \
        pkg-config \
        bison \
        flex \
        libbsd-dev \
        libbz2-dev \
        liblz4-dev \
        libzstd-dev \
    && rm -rf /var/lib/apt/lists/*

ARG NFDUMP_VERSION=1.7.10
ARG NFDUMP_SHA256=9a1bc84eb484c7383eea3b48ad2abe5b9ffe7e90aab3fda7055aa3f64be0cc29
RUN curl -fsSL "https://github.com/phaag/nfdump/archive/refs/tags/v${NFDUMP_VERSION}.tar.gz" \
        -o /tmp/nfdump.tgz \
    && echo "${NFDUMP_SHA256}  /tmp/nfdump.tgz" | sha256sum -c - \
    && tar xzf /tmp/nfdump.tgz -C /tmp \
    && cd /tmp/nfdump-${NFDUMP_VERSION} \
    && ./autogen.sh \
    && ./configure --prefix=/opt/nfdump \
    && make -j"$(nproc)" \
    && make install \
    && find /opt/nfdump/bin -type f ! -name nfdump ! -name nfcapd -delete \
    && rm -rf /opt/nfdump/etc /opt/nfdump/include /opt/nfdump/share \
        /opt/nfdump/lib/pkgconfig \
    && rm -f /opt/nfdump/lib/*.a /opt/nfdump/lib/*.la \
    && strip --strip-debug /opt/nfdump/bin/nfdump /opt/nfdump/bin/nfcapd \
        /opt/nfdump/lib/lib*.so \
    && /opt/nfdump/bin/nfdump -V \
    && rm -rf /tmp/nfdump*

# Target-native Python ABI shared by both images and the isolated proxy.
FROM ubuntu:22.04 AS python-runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISABLE_AUTOUPDATE=1 \
    DOTNET_ROOT=/usr/local/share/dotnet \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true \
    PATH="/usr/local/share/dotnet:${PATH}"


COPY --from=ghcr.io/astral-sh/uv:0.12.7 /uv /usr/local/bin/uv

RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        software-properties-common \
        gnupg \
        ca-certificates \
        curl \
        git \
        gosu \
    && add-apt-repository -y --no-update ppa:deadsnakes/ppa \
    && sh /tmp/apt-update.sh \
    && apt-get install -y --no-install-recommends python3.12 python3.12-venv \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Shared forensic runtime for both image variants.
FROM python-runtime AS forensics-runtime
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        afflib-tools \
        sleuthkit \
        yara \
        libssl3 \
        libbsd0 \
        libre2-9 \
        fuse3 \
        libfuse2 \
        xmount \
        fuse2fs \
        libffi8 \
        libsqlite3-0 \
        regripper \
        clamav clamav-freshclam \
        hashdeep \
        foremost \
        libimage-exiftool-perl \
        binutils \
        libvshadow-utils \
        libbde-utils \
        libfvde-utils \
        tcpflow \
        tcpxtract \
        dislocker \
        dc3dd \
        libguestfs-tools \
        pasco \
        pst-utils \
        tshark \
        tcpdump \
        ssdeep \
        scalpel \
        binwalk \
        testdisk \
        chkrootkit \
        outguess \
        libheif-examples \
        p7zip-full \
    && (freshclam --quiet || true) \
    && update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.12 1 \
    && update-alternatives --install /usr/bin/python python /usr/bin/python3.12 1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set symbol ownership while copying to avoid a second archive-sized chown layer.
RUN groupadd -g 1000 mulder \
    && useradd -u 1000 -g 1000 -m -s /bin/bash mulder \
    && install -d -o mulder -g mulder /home/mulder/.mulder /home/mulder/.mulder/cases \
        /home/mulder/.cache \
        /home/mulder/.cache/volatility3 /home/mulder/.cache/volatility3/symbols

COPY --from=bulk-builder /opt/bulk_extractor /usr/local
COPY --from=libewf-runtime /opt/libewf /usr/local
# /usr/local/bin precedes /usr/bin, so this shadows the distro ntfs-3g binary.
COPY --from=ntfs-3g-builder /opt/ntfs-3g/bin/ntfs-3g /usr/local/bin/ntfs-3g
COPY --from=eztools-fetch /opt/dotnet /usr/local/share/dotnet
COPY --from=eztools-fetch /opt/zimmermantools /opt/zimmermantools
COPY --from=symbols-fetch --chown=mulder:mulder /opt/vol-symbols/windows.zip /home/mulder/.cache/volatility3/symbols/windows.zip
COPY --from=symbols-fetch --chown=mulder:mulder /opt/vol-symbols/linux.zip /home/mulder/.cache/volatility3/symbols/linux.zip
COPY --from=stegdetect-builder /opt/stegdetect/bin/stegdetect /usr/local/bin/stegdetect
COPY --from=stegdetect-builder /opt/stegdetect/bin/stegbreak /usr/local/bin/stegbreak
# Deliberately root-owned: the server (running as mulder) sees a read-only clone
# and uses the pinned rules instead of pulling at scan time.
COPY --from=yara-fetch /opt/signature-base /opt/signature-base
COPY --from=attack-fetch /opt/attack/enterprise-attack.json /opt/attack/enterprise-attack.json
COPY --from=attack-fetch /opt/attack/ics-attack.json /opt/attack/ics-attack.json
COPY --from=ransomware-data-fetch /opt/lolrmm/ /opt/lolrmm/
COPY --from=ransomware-data-fetch /opt/ransomware-notes/ /opt/ransomware-notes/
COPY --from=hayabusa-fetch /opt/hayabusa /opt/hayabusa
# Keep capa where the asset manifest says it lives, then link it onto PATH --
# same shape as chainsaw below. Copying only the binary to /usr/local/bin
# left /opt/capa absent, so `mulder setup --verify` called capa missing on
# an image where capa works fine.
COPY --from=capa-fetch /opt/capa/ /opt/capa/
RUN ln -sf /opt/capa/capa /usr/local/bin/capa
COPY --from=floss-fetch /opt/floss/ /opt/floss/
COPY --from=gitleaks-fetch /opt/gitleaks/ /opt/gitleaks/
RUN ln -sf /opt/gitleaks/gitleaks /usr/local/bin/gitleaks
COPY --from=zizmor-fetch /opt/zizmor/ /opt/zizmor/
RUN ln -sf /opt/zizmor/zizmor /usr/local/bin/zizmor
# Not linked onto PATH: python-evtx installs its own "evtx_dump" script there.
COPY --from=evtx-dump-fetch /opt/evtx-dump/ /opt/evtx-dump/
COPY --from=chainsaw-fetch /opt/chainsaw/ /opt/chainsaw/
RUN ln -sf /opt/chainsaw/chainsaw /usr/local/bin/chainsaw
COPY --from=chainsaw-fetch /opt/sigma-rules/ /opt/sigma-rules/
COPY --from=suricata-builder /opt/suricata/ /opt/suricata/
COPY --from=suricata-builder /etc/suricata/ /etc/suricata/
COPY --from=nfdump-builder /opt/nfdump/ /opt/nfdump/
RUN ln -sf /opt/nfdump/bin/nfdump /usr/local/bin/nfdump \
    && ln -sf /opt/nfdump/bin/nfcapd /usr/local/bin/nfcapd

RUN --mount=type=bind,from=radare2-fetch,source=/tmp/radare2.deb,target=/tmp/radare2.deb \
    dpkg -i /tmp/radare2.deb || apt-get install -yf --no-install-recommends

ARG TARGETARCH

# FLOSS: symlink pre-built binary on amd64 (arm64 uses pip entry point)
RUN if [ -x /opt/floss/floss ]; then ln -sf /opt/floss/floss /usr/local/bin/floss; fi

# Suricata: PPA on amd64, link source build on arm64
# python3 now points to 3.12 (deadsnakes), but apt_pkg is compiled for
# the system 3.10, so invoke add-apt-repository via python3.10 explicitly.
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    if [ "$TARGETARCH" = "amd64" ]; then \
        /usr/bin/python3.10 /usr/bin/add-apt-repository -y --no-update ppa:oisf/suricata-stable \
        && sh /tmp/apt-update.sh \
        && apt-get install -y --no-install-recommends suricata \
        && apt-get clean && rm -rf /var/lib/apt/lists/*; \
    elif [ -x /opt/suricata/bin/suricata ]; then \
        sh /tmp/apt-update.sh \
        && apt-get install -y --no-install-recommends \
            libpcre3 libpcap0.8 libyaml-0-2 libjansson4 \
            libcap-ng0 libmagic1 liblz4-1 \
        && apt-get clean && rm -rf /var/lib/apt/lists/* \
        && ln -sf /opt/suricata/bin/suricata /usr/bin/suricata; \
    fi

# Download Emerging Threats Open ruleset for Suricata
RUN mkdir -p /etc/suricata/rules \
    && curl -fsSL "https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz" \
        -o /tmp/et-rules.tar.gz \
    && tar xzf /tmp/et-rules.tar.gz -C /etc/suricata/rules --strip-components=1 \
    && rm /tmp/et-rules.tar.gz

# Zeek: install from OBS repository (provides amd64 and arm64 packages).
# Install the runtime packages directly; the metapackage adds development/test
# files that later compiler purges remove, leaving their bytes in earlier layers.
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    echo "deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /" \
        > /etc/apt/sources.list.d/zeek.list \
    && curl -fsSL "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/Release.key" \
        | gpg --dearmor -o /etc/apt/trusted.gpg.d/zeek.gpg \
    && sh /tmp/apt-update.sh \
    && apt-get install -y --no-install-recommends zeek-core zeekctl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/zeek/bin:/opt/chainsaw:/opt/hayabusa:${PATH}"
RUN ldconfig || true

# Install Python forensic packages that require C compilation, then purge build deps
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        gcc g++ make pkg-config python3.12-dev \
        zlib1g-dev libbz2-dev libssl-dev libsqlcipher-dev \
        libffi-dev libsqlite3-dev libfuse3-dev \
    && uv pip install --system --no-cache \
        volatility3 plaso mvt==2026.11.30 pysqlcipher3 pyhindsight oletools \
    && if [ "$TARGETARCH" = "arm64" ]; then \
        uv pip install --system --no-cache flare-floss; \
    fi \
    && apt-get purge -y \
        gcc g++ make pkg-config python3.12-dev \
        zlib1g-dev libbz2-dev libssl-dev libsqlcipher-dev \
        libffi-dev libsqlite3-dev libfuse3-dev \
    && apt-get autoremove -y \
    && apt-get install -y --no-install-recommends libsqlcipher0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Keep the v1.6.2 Sigma pair compatible with MVT's packaging pin.
# Install pure Python forensic tool dependencies
RUN uv pip install --system --no-cache \
        stix2 evtx jsonpath-ng colorama tqdm aiohttp lark \
        orjson xxhash pysigma==2.1.0 pysigma-backend-sqlite==2.1.1 lxml

# Keep real Git metadata for setup --verify, excluding mobile test fixtures
# from both the working tree and the partial clone's object store.
RUN git clone --depth 1 --branch 2.20.0 \
        https://github.com/wagga40/Zircolite.git /opt/zircolite \
    && chmod +x /opt/zircolite/zircolite.py \
    && git clone --depth 1 --filter=blob:none --sparse --branch v2026.3.2 \
        https://github.com/abrignoni/ALEAPP.git /opt/aleapp \
    && git -C /opt/aleapp sparse-checkout set --no-cone '/*' '!/admin/test/' \
    && git clone --depth 1 --filter=blob:none --sparse --branch v2026.3.2 \
        https://github.com/abrignoni/iLEAPP.git /opt/ileapp \
    && git -C /opt/ileapp sparse-checkout set --no-cone '/*' '!/admin/test/' \
    && git init /opt/didier-stevens \
    && cd /opt/didier-stevens \
    && git remote add origin https://github.com/DidierStevens/DidierStevensSuite.git \
    && git fetch --depth 1 origin dea6816048fb2fd3a3597f2e131449fc87f60138 \
    && git checkout --detach FETCH_HEAD \
    && chmod +x /opt/didier-stevens/pdfid.py /opt/didier-stevens/pdf-parser.py

# Install ALEAPP and iLEAPP Python dependencies; strip version pins and
# filter non-PyPI entries to avoid conflicts between the two projects
RUN --mount=type=bind,source=docker/apt-update.sh,target=/tmp/apt-update.sh \
    sh /tmp/apt-update.sh && apt-get install -y --no-install-recommends \
        gcc g++ python3.12-dev libffi-dev libsqlite3-dev libfuse3-dev \
    && cat /opt/aleapp/requirements.txt /opt/ileapp/requirements.txt \
        | sed 's/[;].*//; s/==.*//; s/>=.*//; s/<=.*//; s/~=.*//' \
        | grep -v '^\s*#' | grep -v '^\s*$' | grep -v '/' | sort -u \
        | xargs uv pip install --system --no-cache \
    && apt-get purge -y gcc g++ python3.12-dev libffi-dev libsqlite3-dev libfuse3-dev \
    && apt-get autoremove -y \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Copy Linux Sigma rules for Zircolite
RUN mkdir -p /opt/zircolite/rules/linux \
    && cp -r /opt/sigma-rules/rules/linux/* /opt/zircolite/rules/linux/ 2>/dev/null || true

RUN python3 -c "import pyewf; print('libewf-python', pyewf.get_version())"

# The image is already provisioned, so pin the resolver to /opt outright. It is
# exclusive: without it a bind-mounted host $HOME carrying
# ~/.local/share/mulder/assets would silently supplement (and could shadow) the
# image's curated, version-matched tree. `mulder setup` inside the container
# consequently exits 1 -- /opt is root:root 0755 and the process runs as
# `mulder` -- which is correct; there is nothing for it to do here.
ENV MULDER_ASSET_ROOT=/opt
# Mount a directory of your own YARA rules here to have them used in every scan.
ENV MULDER_YARA_RULES=/rules/yara

# Build the isolated proxy with the same native Python ABI and absolute venv
# path as the full runtime. Neither MCP stages nor production requirements
# depend on this install.
FROM python-runtime AS litellm-builder
RUN --mount=type=bind,source=docker/litellm-requirements.txt,target=/tmp/litellm.txt \
    python3.12 -m venv /opt/litellm \
    && find /opt/litellm -type d -name __pycache__ -prune -exec rm -rf {} + \
    && /opt/litellm/bin/pip install --no-cache-dir --no-compile -r /tmp/litellm.txt \
    && /opt/litellm/bin/pip check

FROM forensics-runtime AS application-dependencies
RUN --mount=type=bind,source=docker/mulder-shared-requirements.txt,target=/tmp/shared.txt \
    uv pip install --python /usr/bin/python3.12 --no-cache --no-deps --require-hashes -r /tmp/shared.txt

FROM application-dependencies AS build-backend
RUN --mount=type=bind,source=docker/build-requirements.txt,target=/tmp/build.txt \
    uv pip install --python /usr/bin/python3.12 --no-cache --no-deps -r /tmp/build.txt

FROM build-backend AS mcp-wheel
RUN --network=none \
    --mount=type=bind,source=src,target=/checkout/src \
    --mount=type=bind,source=packaging/mcp-image,target=/checkout/packaging/mcp-image \
    --mount=type=bind,source=pyproject.toml,target=/checkout/pyproject.toml \
    --mount=type=bind,source=LICENSE,target=/checkout/LICENSE \
    python3 /checkout/packaging/mcp-image/stage.py /checkout /build/mcp-image \
    && uv build --wheel --offline --no-build-isolation --python /usr/bin/python3.12 \
        --out-dir /dist /build/mcp-image \
    && python3 /checkout/packaging/mcp-image/stage.py /checkout /build/mcp-image \
        --verify-wheel /dist/*.whl

FROM application-dependencies AS mcp-runtime
RUN --network=none --mount=type=bind,from=mcp-wheel,source=/dist,target=/dist \
    uv pip install --python /usr/bin/python3.12 --no-cache --no-deps /dist/*.whl \
    && uv pip check --python /usr/bin/python3.12

LABEL io.modelcontextprotocol.server.name="io.github.calebevans/mulder"
ENV HOME=/home/mulder
WORKDIR /home/mulder
USER 1000:1000
ENTRYPOINT ["mulder"]
CMD ["serve"]

FROM build-backend AS full-runtime-base
RUN --mount=type=bind,source=docker/mulder-full-requirements.txt,target=/tmp/full.txt \
    uv pip install --python /usr/bin/python3.12 --no-cache --no-deps --require-hashes -r /tmp/full.txt

COPY --from=litellm-builder /opt/litellm /opt/litellm
RUN ln -s /opt/litellm/bin/litellm /usr/local/bin/litellm

COPY .mcp.json /mulder-investigation/.mcp.json
RUN cd /mulder-investigation && git init && git config user.email "mulder@local" \
    && git config user.name "mulder" && git add -A && git commit -m "init" \
    && chown -R mulder:mulder /mulder-investigation

FROM full-runtime-base AS runtime
COPY .mcp.json LICENSE README.md pyproject.toml /app/
COPY src/ /app/src/
RUN --network=none \
    uv pip install --python /usr/bin/python3.12 --no-cache --no-deps --no-build-isolation -e /app \
    && uv pip check --python /usr/bin/python3.12

COPY --chmod=755 scripts/entrypoint.sh /usr/local/bin/entrypoint.sh

# NOTE: disk image mounting is pure FUSE (xmount + ntfs-3g/fuse2fs, see
# src/mulder/extractors/disk.py) and needs --privileged or
# --cap-add SYS_ADMIN --device /dev/fuse when running this container. No loop
# devices and no root: the kernel `mount -o loop` path was removed because a
# --cap-add container exposes no loop device even to root.
# The container runs as non-root user 'mulder'; the entrypoint handles
# credential setup and permission fixups before dropping to that user.

# --cwd defaults to ~/.mulder/workspace on a native install; pin it back to the
# directory this image already creates, populates and git-inits above so
# container behaviour is unchanged.
ENV MULDER_CWD=/mulder-investigation

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
    CMD ["mulder", "--version"]

WORKDIR /mulder-investigation
ENTRYPOINT ["entrypoint.sh"]
CMD ["mulder", "investigate"]
