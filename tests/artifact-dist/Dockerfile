FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      apt-utils dpkg-dev gnupg curl wget ca-certificates openssl python3 jq && \
    rm -rf /var/lib/apt/lists/*
COPY vk-registry vk-testkit apt-retry.sh run.sh swap-proxy.py /opt/artifact-dist/
