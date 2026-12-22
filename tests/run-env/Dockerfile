FROM debian:bookworm AS base
ENV PATH=/opt/image/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV IMAGE_ONLY=from-image
RUN mkdir -p /opt/image/bin && printf '#!/bin/sh\nprintf "image-path-ok\\n"\n' >/opt/image/bin/image-tool && chmod 755 /opt/image/bin/image-tool
RUN mkdir -p /etc/profile.d/private && chown root:nogroup /etc/profile.d /etc/profile.d/private && chmod 750 /etc/profile.d /etc/profile.d/private

FROM base AS nonroot
USER nobody

FROM base AS fullvm
# The preinit currently probes a version directory even with --kernel default.
RUN mkdir -p /lib/modules/test-kernel
ENTRYPOINT ["/bin/sleep", "infinity"]

# The login profiles set PATH and LD_LIBRARY_PATH. After the /etc/profile.d loop, /etc/profile
# and root's profile each append a directory already on the image's PATH.
FROM debian:bookworm AS appliance
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client openssh-server
ENV PATH=/opt/image/bin:/opt/appliance/bin:/opt/appliance/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV LD_LIBRARY_PATH=/opt/image/lib
ENV IMAGE_ONLY=from-image
RUN mkdir -p /opt/image/bin /opt/appliance/bin /opt/appliance/sbin /lib/modules/test-kernel && printf '#!/bin/sh\nprintf "image-path-ok\\n"\n' >/opt/image/bin/image-tool && chmod 755 /opt/image/bin/image-tool
COPY appliance/profile /etc/profile
COPY appliance/root.profile /root/.profile
COPY appliance/login-check /usr/local/bin/login-check
CMD ["/bin/sleep", "infinity"]
