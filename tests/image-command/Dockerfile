FROM docker.io/library/alpine:3.21 AS marker
RUN printf '#!/bin/sh\necho "marker:$#:$1:$(pwd):$(id -un)"\nexit 7\n' >/usr/local/bin/marker \
    && chmod 755 /usr/local/bin/marker
WORKDIR /tmp
USER nobody
ENTRYPOINT ["/usr/local/bin/marker"]
CMD ["one word"]
