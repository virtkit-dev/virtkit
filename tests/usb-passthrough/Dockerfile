# A stock Debian kernel with its modules: for a guest that drives a USB device with its
# image's kernel and, for the outer guest of the test, to make a device up (dummy_hcd and
# a CDC-ACM gadget).
FROM debian:trixie

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        linux-image-amd64 kmod usbutils ca-certificates procps; \
    rm -rf /var/lib/apt/lists/*
