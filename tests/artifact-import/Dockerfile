FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      curl ca-certificates python3 jq && \
    rm -rf /var/lib/apt/lists/*
COPY vk-registry vk-testkit run.sh /opt/artifact-import/
