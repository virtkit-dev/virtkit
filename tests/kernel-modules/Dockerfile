# Exercise link and netfilter modules in the guest.
FROM debian:trixie

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        iproute2 iptables kmod util-linux; \
    rm -rf /var/lib/apt/lists/*
