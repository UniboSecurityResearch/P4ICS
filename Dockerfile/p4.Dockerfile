# loriringhio97/p4: the switch image of the testbed (testbed/lab.conf) and of
# the tests. kathara/p4 (bmv2 1.15.0, p4c 1.2.5.11, PI) plus what kathara/p4
# lacks to compile the C++ externs of the switches at start-up
# (testbed/sN/extern_lib: the bmv2 headers need gmp, boost ...), and p4-utils.
# It is the p4 image of the Lab-Net-Prog course project
# (UniboSecurityResearch/Lab-Net-Prog-Final-Project-2026, docker/p4), with the
# base image, p4-utils and the Python packages pinned to the versions of the
# published image the testbed was validated with
# (loriringhio97/p4@sha256:4ecf4ad5c433ff214f076ad06d051c2c9b5b9394bb6dfc0bb81a102b53fff5f2).
# The Debian packages come from the bookworm archive at build time: a rebuild
# may get newer point releases of them. Build from the repository root:
#   docker build -f Dockerfile/p4.Dockerfile -t loriringhio97/p4 .

# kathara/p4:latest of 2026-03-23 (linux/amd64, linux/arm64)
ARG KATHARA_P4=kathara/p4@sha256:62d4511908530028e275420b644d05e45ed9b4f5d786b56a63b5fb287dcce6ef

FROM ${KATHARA_P4} AS p4utils-builder

# nsg-ethz/p4-utils master of 2024-07-09
ARG P4UTILS_COMMIT=83b118bbae530b31cc74e7fa32f9174f7c0a1184
ENV DEBIAN_FRONTEND=noninteractive

RUN apt update && \
    apt install -y --no-install-recommends \
    ca-certificates \
    curl \
    gcc \
    help2man \
    python3 \
    python3-pip \
    python3-setuptools \
    python3-wheel && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /tmp

RUN mkdir p4-utils && \
    curl -fsSL "https://codeload.github.com/nsg-ethz/p4-utils/tar.gz/${P4UTILS_COMMIT}" | \
        tar xz -C p4-utils --strip-components=1 && \
    cd p4-utils && \
    python3 -m pip wheel --no-deps --wheel-dir=/tmp/wheels . && \
    cd utils && \
    cc -Wall -Wextra -DVERSION=\"1.4\" mxexec.c -o mxexec && \
    help2man -N \
        -n "Mininet namespace execution utility" \
        -h "-h" \
        -v "-v" \
        --no-discard-stderr \
        ./mxexec \
        -o mxexec.1 && \
    mkdir -p /tmp/output/usr/bin /tmp/output/usr/share/man/man1 && \
    install mxexec /tmp/output/usr/bin && \
    install mx /tmp/output/usr/bin && \
    install mxexec.1 /tmp/output/usr/share/man/man1


FROM ${KATHARA_P4}

ENV DEBIAN_FRONTEND=noninteractive

# Headers and libraries of the externs (bmv2's bm_sim headers include gmp,
# boost, ...), and the tools p4-utils needs.
RUN apt update && \
    apt install -y --no-install-recommends \
    pkg-config \
    python3-pip \
    python3-setuptools \
    python3-numpy \
    python3-termcolor \
    libgmp-dev \
    libpcap-dev \
    libboost-dev \
    libboost-system-dev \
    libboost-filesystem-dev \
    libboost-program-options-dev \
    libboost-thread-dev \
    libboost-iostreams-dev \
    libevent-dev \
    libprotobuf-dev \
    libssl-dev \
    libnanomsg-dev \
    libthrift-dev \
    protobuf-compiler && \
    apt clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

COPY --from=p4utils-builder /tmp/output/usr /usr
COPY --from=p4utils-builder /tmp/wheels/*.whl /tmp/

RUN python3 -m pip install --no-cache-dir --break-system-packages \
    ipaddr==2.2.0 \
    ipaddress==1.0.23 \
    networkx==3.6.1 \
    psutil==7.2.2 \
    scapy==2.7.0 && \
    python3 -m pip install --no-cache-dir --break-system-packages --no-deps \
    /tmp/p4utils*.whl && \
    rm -rf /tmp/*.whl

RUN ldconfig
