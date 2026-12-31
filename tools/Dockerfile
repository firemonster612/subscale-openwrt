# Build and test environment for Subscale.
# Native musl for self-contained harness binaries, the SDK for the product,
# qemu-user to run ARM binaries, and Go to build the reference Tailscale.
FROM debian:trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git make gcc libc6-dev curl perl libssl-dev libsodium-dev \
      qemu-user golang-go iproute2 bind9-dnsutils iputils-ping procps python3 file binutils \
      clang-format clang-tidy shellcheck shfmt openresolv iptables nftables openssh-client \
    && rm -rf /var/lib/apt/lists/*

# musl from source, once per target. Each prefix gets a musl-gcc wrapper.
ARG MUSL_TAG=v1.2.6
RUN git clone --depth 1 -b $MUSL_TAG https://git.musl-libc.org/git/musl /src/musl \
 && for t in x86_64:gcc; do \
      name=${t%%:*}; cc=${t#*:}; \
      rm -rf /src/musl-build && cp -r /src/musl /src/musl-build && cd /src/musl-build && \
      ./configure --prefix=/opt/musl-$name CC=$cc --disable-shared >/dev/null && \
      make -j"$(nproc)" >/dev/null && make install >/dev/null || exit 1; \
    done && rm -rf /src/musl-build

# Firmware versions, built against musl rather than Debian's glibc libraries.
ARG OPENSSL_VERSION=3.5.8
ARG OPENSSL_SHA256=a8f84a39918ec6415ce765d9b429d313ba97b8143169c172e734b9514464f5b2
# musl installs libc headers only; OpenSSL also uses the kernel UAPI.
RUN ln -s /usr/include/linux /usr/include/asm-generic /usr/include/x86_64-linux-gnu/asm /opt/musl-x86_64/include/ \
 && curl -fL --retry 3 https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz -o /src/openssl.tar.gz \
 && echo "${OPENSSL_SHA256}  /src/openssl.tar.gz" | sha256sum -c - \
 && tar -xzf /src/openssl.tar.gz -C /src \
 && cd /src/openssl-${OPENSSL_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc ./Configure linux-x86_64 --prefix=/opt/musl-x86_64 --libdir=lib \
      no-shared no-tests no-module -Os -ffunction-sections -fdata-sections \
 && make -j"$(nproc)" build_libs >/dev/null && make install_dev >/dev/null \
 && rm -rf /src/openssl*

ARG SODIUM_VERSION=1.0.20
ARG SODIUM_SHA256=ebb65ef6ca439333c2bb41a0c1990587288da07f6c7fd07cb3a18cc18d30ce19
RUN curl -fL --retry 3 https://download.libsodium.org/libsodium/releases/libsodium-${SODIUM_VERSION}.tar.gz -o /src/sodium.tar.gz \
 && echo "${SODIUM_SHA256}  /src/sodium.tar.gz" | sha256sum -c - \
 && tar -xzf /src/sodium.tar.gz -C /src \
 && cd /src/libsodium-${SODIUM_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc LDFLAGS=-static CFLAGS='-Os -ffunction-sections -fdata-sections' \
      ./configure --prefix=/opt/musl-x86_64 --disable-shared --enable-static --enable-minimal \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && rm -rf /src/libsodium* /src/sodium.tar.gz

# Reference Tailscale, pinned. Upstream go.mod may want a newer Go than Debian's;
# GOTOOLCHAIN=auto fetches the version it names.
ARG TS_TAG=v1.104.7
ENV GOTOOLCHAIN=auto GOPATH=/go GOFLAGS=-buildvcs=false
RUN git clone --depth 1 -b $TS_TAG https://github.com/tailscale/tailscale /src/tailscale \
 && cd /src/tailscale \
 && go build -o /opt/ref/ ./cmd/tailscale ./cmd/tailscaled ./cmd/derper

ARG STATICCHECK_VERSION=v0.8.2
RUN cd /src/tailscale && GOTOOLCHAIN=$(go env GOVERSION) GOBIN=/usr/local/bin go install honnef.co/go/tools/cmd/staticcheck@${STATICCHECK_VERSION}

# The firmware's streaming decoder, built statically only for native musl tests.
ARG ZSTD_VERSION=1.5.7
ARG ZSTD_SHA256=eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3
RUN apt-get update && apt-get install -y --no-install-recommends libzstd-dev \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fL --retry 3 https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/zstd-${ZSTD_VERSION}.tar.gz -o /src/zstd.tar.gz \
 && echo "${ZSTD_SHA256}  /src/zstd.tar.gz" | sha256sum -c - \
 && tar -xzf /src/zstd.tar.gz -C /src \
 && make -C /src/zstd-${ZSTD_VERSION}/lib -j"$(nproc)" libzstd.a \
      CC=/opt/musl-x86_64/bin/musl-gcc CFLAGS='-Os -ffunction-sections -fdata-sections' ZSTD_LEGACY_SUPPORT=0 \
 && make -C /src/zstd-${ZSTD_VERSION}/lib install-static install-includes PREFIX=/opt/musl-x86_64 \
 && rm -rf /src/zstd*

# The product uses firmware libz; native musl tests need a static copy.
ARG ZLIB_VERSION=1.3.1
ARG ZLIB_SHA256=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
RUN apt-get update && apt-get install -y --no-install-recommends zlib1g-dev \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fL https://zlib.net/fossils/zlib-${ZLIB_VERSION}.tar.gz -o /src/zlib.tar.gz \
 && echo "${ZLIB_SHA256}  /src/zlib.tar.gz" | sha256sum -c - \
 && tar -xzf /src/zlib.tar.gz -C /src \
 && cd /src/zlib-${ZLIB_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc CFLAGS='-Os -ffunction-sections -fdata-sections' \
      ./configure --static --prefix=/opt/musl-x86_64 \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && rm -rf /src/zlib*

# Throughput lab traffic generator. Keep the toolchain layers cached for lab changes.
RUN apt-get update && apt-get install -y --no-install-recommends iperf3 \
    && rm -rf /var/lib/apt/lists/*

ENV PATH=/opt/ref:$PATH
WORKDIR /work

# clang and pkg-config for the native desktop-tier builds a stranger runs (docs/BUILDING.md).
RUN apt-get update && apt-get install -y --no-install-recommends clang pkg-config \
 && rm -rf /var/lib/apt/lists/*

# Expat for Taildrive XML, statically built for the native musl tests.
ARG EXPAT_VERSION=2.8.4
ARG EXPAT_SHA256=b8ece2437692dad44d851c4532723390a5a330990007706be9c8d2b90d294f36
RUN apt-get update && apt-get install -y --no-install-recommends libexpat1-dev \
 && rm -r /var/lib/apt/lists/* \
 && curl -fL --retry 3 https://github.com/libexpat/libexpat/releases/download/R_$(echo "${EXPAT_VERSION}" | tr . _)/expat-${EXPAT_VERSION}.tar.gz -o /src/expat.tar.gz \
 && echo "${EXPAT_SHA256}  /src/expat.tar.gz" | sha256sum -c - \
 && tar -xzf /src/expat.tar.gz -C /src \
 && cd /src/expat-${EXPAT_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc LDFLAGS=-static CFLAGS='-Os -ffunction-sections -fdata-sections' \
      ./configure --prefix=/opt/musl-x86_64 --disable-shared --enable-static \
          --without-docbook --without-examples --without-tests --without-xmlwf \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && rm -r /src/expat-${EXPAT_VERSION} /src/expat.tar.gz

# Serve uses the firmware's HTTP/2 library. Build a static copy for musl tests.
ARG NGHTTP2_VERSION=1.70.0
ARG NGHTTP2_SHA256=aa317e2cf9dca6afa0aed68f8fad6ff303ec6982e25a78c75c0b65e2b9b3ded5
RUN apt-get update && apt-get install -y --no-install-recommends libnghttp2-dev \
 && rm -r /var/lib/apt/lists/* \
 && curl -fL --retry 3 https://github.com/nghttp2/nghttp2/releases/download/v${NGHTTP2_VERSION}/nghttp2-${NGHTTP2_VERSION}.tar.gz -o /src/nghttp2.tar.gz \
 && echo "${NGHTTP2_SHA256}  /src/nghttp2.tar.gz" | sha256sum -c - \
 && tar -xzf /src/nghttp2.tar.gz -C /src \
 && cd /src/nghttp2-${NGHTTP2_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc LDFLAGS=-static CFLAGS='-Os -ffunction-sections -fdata-sections' \
      ./configure --prefix=/opt/musl-x86_64 --disable-shared --enable-lib-only \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && rm -r /src/nghttp2-${NGHTTP2_VERSION} /src/nghttp2.tar.gz

# Kubeconfig uses the firmware's libyaml. Build a static copy for musl tests.
ARG YAML_VERSION=0.2.5
ARG YAML_SHA256=c642ae9b75fee120b2d96c712538bd2cf283228d2337df2cf2988e3c02678ef4
RUN apt-get update && apt-get install -y --no-install-recommends libyaml-dev \
 && rm -r /var/lib/apt/lists/* \
 && curl -fL --retry 3 https://pyyaml.org/download/libyaml/yaml-${YAML_VERSION}.tar.gz -o /src/yaml.tar.gz \
 && echo "${YAML_SHA256}  /src/yaml.tar.gz" | sha256sum -c - \
 && tar -xzf /src/yaml.tar.gz -C /src \
 && cd /src/yaml-${YAML_VERSION} \
 && CC=/opt/musl-x86_64/bin/musl-gcc LDFLAGS=-static CFLAGS='-Os -ffunction-sections -fdata-sections' \
      ./configure --prefix=/opt/musl-x86_64 --disable-shared \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && rm -r /src/yaml-${YAML_VERSION} /src/yaml.tar.gz

# The SFTP session child used on both Linux hosts and the SmartOS firmware.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-sftp-server \
 && rm -r /var/lib/apt/lists/*
# TLC for make tla (docs/formal/README.md), pinned. A JRE runs it; make tla caps its heap.
ARG TLA_VERSION=v1.7.4
ARG TLA_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-21-jre-headless \
 && rm -r /var/lib/apt/lists/* \
 && mkdir -p /opt/tla \
 && curl -fL --retry 3 https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar -o /opt/tla/tla2tools.jar \
 && echo "${TLA_SHA256}  /opt/tla/tla2tools.jar" | sha256sum -c -
