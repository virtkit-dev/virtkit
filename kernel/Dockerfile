# Generic guests boot the pinned vmlinux without a per-image kernel or initrd.
# Apply kernel/patches/ to vanilla Linux and merge three configs in order.
# - kernel-fragment.config is Kata's non-confidential x86_64 set. It builds in
#   virtio blk/net/vsock/pci, ext4, virtio-fs/FUSE and IP autoconfig.
# - kernel-removals.config enables Landlock and drops Mellanox/VFIO/SGX/NVDIMM-pmem,
#   CIFS/9p/XFS/SCSI/FIPS, debug, exotic netfilter, CPU-freq/thermal/NUMA and unprivileged
#   eBPF. The host switch handles networking. Jobs needing IPsec, VXLAN or other removed
#   tunnels supply a kernel in their bundle.
# - kernel-modules.config enables LoadPin and packages less frequently used
#   USB, networking, netfilter, storage, filesystem and crypto features in a module image
#   appended to vmlinux.
#
# Built in the SAME image as the binaries (virtkit-build, the .devcontainer Nix image —
# base digest- and flake.lock-pinned, and it carries the rust toolchain recent kernels want
# for CONFIG_RUST). So the base is frozen; with the pinned kernel-build deps below + fixed
# KBUILD_BUILD_* the build is reproducible. build-kernel.sh builds virtkit-build first.
FROM virtkit-build AS build
USER root

ARG KERNEL_VERSION=6.18.70
# Primary source: the pinned tarball from cdn.kernel.org, integrity-checked against this
# sha256. https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
ARG KERNEL_SHA256=92226180b2aebb92a50e71842f84d94d032ac5bbca38adbb9fd975ddeba4c31c
# Fallback source (used automatically when the CDN is unavailable): the PGP-signed stable
# git tag v${KERNEL_VERSION} on the gregkh/linux GitHub mirror. KERNEL_COMMIT is the
# immutable commit that signed tag resolves to; verified below against Greg KH's vendored
# signing key (kernel-signing-key.asc).
ARG KERNEL_COMMIT=faea3d7bf80f735e5d82e7aff9702cf9001fdb07

# Kernel build deps on top of the shared image: the `kernelBuildEnv` closure of the same
# flake (already at /src/nix in the base stage; `nix` is on its PATH). gcc/binutils here are
# the kernel's own C toolchain — a plain glibc gcc, NOT the musl cross gcc the Rust build
# uses; the kernel links no libc. Its /bin goes first so `cc`/`gcc`/`ld` resolve to it, ahead
# of the Rust toolchain. coreutils/findutils/diffutils/sed/grep are the GNU tools the kernel
# build expects. PKG_CONFIG_PATH: tools/objtool asks `pkg-config libelf` for its -I/-l, and
# the nixpkgs gcc wrapper searches no /opt paths on its own — scoped to pkg-config, so the
# kernel's own -nostdinc compiles see nothing extra.
RUN nix build "path:/src/nix#kernelBuildEnv" --out-link /opt/kernel-toolchain
ENV PATH=/opt/kernel-toolchain/bin:/opt/toolchain/bin:/root/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/nix/var/nix/profiles/default/sbin \
    SSL_CERT_FILE=/opt/kernel-toolchain/etc/ssl/certs/ca-bundle.crt \
    PKG_CONFIG_PATH=/opt/kernel-toolchain/lib/pkgconfig

WORKDIR /build
# Fetch the kernel source. Primary path: the pinned tarball from cdn.kernel.org, verified
# against KERNEL_SHA256. Fallback (taken automatically when the download or the checksum
# fails — e.g. a kernel.org mirror outage): clone the PGP-signed stable git tag from the
# gregkh/linux GitHub mirror, verify its signature against Greg KH's vendored key, and
# confirm it resolves to KERNEL_COMMIT. Both paths leave the source at linux-${KERNEL_VERSION}.
COPY kernel-signing-key.asc /tmp/kernel-signing-key.asc
RUN set -e; \
    if curl -fsSLO "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" \
       && echo "${KERNEL_SHA256}  linux-${KERNEL_VERSION}.tar.xz" | sha256sum -c; then \
        tar xf "linux-${KERNEL_VERSION}.tar.xz"; \
        rm "linux-${KERNEL_VERSION}.tar.xz"; \
    else \
        echo "cdn.kernel.org unavailable — falling back to the signed git tag" >&2; \
        rm -f "linux-${KERNEL_VERSION}.tar.xz"; \
        export GNUPGHOME="$(mktemp -d)"; \
        gpg --batch --quiet --import /tmp/kernel-signing-key.asc; \
        git clone --quiet --depth 1 --branch "v${KERNEL_VERSION}" \
            https://github.com/gregkh/linux.git "linux-${KERNEL_VERSION}"; \
        git -C "linux-${KERNEL_VERSION}" verify-tag "v${KERNEL_VERSION}"; \
        test "$(git -C "linux-${KERNEL_VERSION}" rev-parse HEAD)" = "${KERNEL_COMMIT}"; \
        rm -rf "linux-${KERNEL_VERSION}/.git" "$GNUPGHOME"; \
    fi; \
    rm -f /tmp/kernel-signing-key.asc

COPY kernel-fragment.config /build/kernel-fragment.config
# Removals overlay: base-config options virtkit does not use, plus the few it adds.
# Merged AFTER the base fragment so it overrides those defaults (see
# kernel-removals.config).
COPY kernel-removals.config /build/kernel-removals.config
# Merge module and LoadPin settings last.
COPY kernel-modules.config /build/kernel-modules.config

WORKDIR /build/linux-${KERNEL_VERSION}
# Local patches on top of the pinned vanilla source, applied with -p1 in lexical order.
# Keep them few, each documented in its own header, and preferably on their way
# upstream — every KERNEL_VERSION bump must re-check that they still apply and are
# still needed. `git apply` is the applier (git is a pinned build dep; `patch` is not).
COPY patches/ /build/patches/
RUN set -e; for p in /build/patches/*.patch; do \
        echo "applying $(basename "$p")"; git apply --verbose -p1 "$p"; \
    done

# Reproducible build metadata: no current date / user@host baked into the kernel banner.
ENV KBUILD_BUILD_TIMESTAMP="@0" KBUILD_BUILD_USER=virtkit KBUILD_BUILD_HOST=virtkit \
    SOURCE_DATE_EPOCH=0
# allnoconfig + the config fragment + virtkit's removals, then let kconfig resolve
# dependencies. Verify before the (long) compile that the load-bearing options survived
# AND that the removed options stayed disabled (olddefconfig can resurrect a symbol that
# something still selects) — so either failure is loud here, not at boot.
#
# RO_LIMIT caps the first LOAD segment (text, then read-only data aligned to 2 MiB).
# Exceeding it by one byte moves .data to the next 2 MiB boundary, adding 2 MiB
# to both the file and guest memory. Fail the build before that happens.
RUN export ARCH=x86_64 RO_LIMIT=$(( 12 * 1024 * 1024 )) \
    && scripts/kconfig/merge_config.sh -n /build/kernel-fragment.config /build/kernel-removals.config \
           /build/kernel-modules.config \
    && make ARCH=x86_64 olddefconfig \
    && for opt in CONFIG_64BIT CONFIG_SMP CONFIG_EXT4_FS CONFIG_VIRTIO_BLK \
                  CONFIG_VIRTIO_NET CONFIG_VIRTIO_PCI CONFIG_VIRTIO_VSOCKETS \
                  CONFIG_VIRTIO_FS CONFIG_FUSE_FS CONFIG_IP_PNP CONFIG_OVERLAY_FS \
                  CONFIG_CRAMFS CONFIG_CRAMFS_BLOCKDEV \
                  CONFIG_DAX CONFIG_FS_DAX CONFIG_FUSE_DAX \
                  CONFIG_BLK_DEV_INITRD CONFIG_DEVTMPFS_MOUNT \
                  CONFIG_KVM_IOAPIC \
                  CONFIG_ACPI CONFIG_ACPI_BUTTON CONFIG_INPUT_EVDEV \
                  CONFIG_DUMMY CONFIG_IPV6 \
                  CONFIG_SECURITY_LOADPIN CONFIG_SECURITY_LOADPIN_ENFORCE \
                  CONFIG_DEBUG_FS CONFIG_LRU_GEN CONFIG_STACKTRACE \
                  CONFIG_BPF_UNPRIV_DEFAULT_OFF CONFIG_SECURITY_LANDLOCK \
                  CONFIG_CROSS_MEMORY_ATTACH CONFIG_X86_VSYSCALL_EMULATION \
                  CONFIG_LEGACY_VSYSCALL_XONLY; do \
           grep -q "^${opt}=y" .config || { echo "missing ${opt}=y in .config"; exit 1; }; \
       done \
    && { grep -q '^CONFIG_LSM=".*landlock' .config || { echo "landlock missing from CONFIG_LSM"; exit 1; }; } \
    && for opt in CONFIG_MLX5_CORE CONFIG_VFIO CONFIG_X86_SGX CONFIG_VIRTIO_PMEM \
                  CONFIG_CIFS CONFIG_NET_9P CONFIG_XFS_FS CONFIG_CRYPTO_FIPS \
                  CONFIG_SCSI CONFIG_IP_VS CONFIG_IP_SET \
                  CONFIG_NETFILTER_XT_MATCH_RECENT CONFIG_CPU_FREQ \
                  CONFIG_NUMA CONFIG_VIRTIO_MEM CONFIG_XFRM \
                  CONFIG_VXLAN CONFIG_LIBNVDIMM; do \
           grep -q "^${opt}=[ym]" .config && { echo "removed option ${opt} resurrected by olddefconfig"; exit 1; } || true; \
       done \
    && { ! grep -q '^CONFIG_MODULE_SIG=y\|^CONFIG_MODULE_UNLOAD=y\|^CONFIG_MODVERSIONS=y' .config \
         || { echo "a module option the modules overlay turns off is on"; exit 1; }; } \
    && { grep -q '^CONFIG_MODPROBE_PATH=""' .config || { echo "CONFIG_MODPROBE_PATH is not empty"; exit 1; }; } \
    && { grep -q '^CONFIG_LSM=".*loadpin' .config || { echo "loadpin missing from CONFIG_LSM"; exit 1; }; } \
    && for opt in $(sed -n 's/^\(CONFIG_[A-Z0-9_]*\)=m$/\1/p' /build/kernel-modules.config); do \
           grep -q "^${opt}=m" .config || { echo "${opt} is not a module: something built in selects it"; exit 1; }; \
       done \
    && make ARCH=x86_64 -j"$(nproc)" vmlinux modules \
    && ro=$(( $(readelf -lW vmlinux | awk '$1 == "LOAD" { print $5; exit }') )) \
    && { [ "$ro" -gt 0 ] || { echo "vmlinux: no LOAD segment in readelf's output"; exit 1; }; } \
    && echo "vmlinux: text and read-only data end $(( RO_LIMIT - ro )) bytes under the 2 MiB boundary" \
    && { [ "$ro" -le "$RO_LIMIT" ] || { echo "vmlinux: text and read-only data are $ro bytes, over" \
         "$RO_LIMIT: .data moves up to the next 2 MiB boundary and the file grows by 2 MiB." \
         "Build a feature few guests use as a module (kernel-modules.config; size -A on the" \
         "built-in.a archives shows what is large), or raise RO_LIMIT by 2 MiB if the growth" \
         "is meant."; exit 1; }; } \
    && strip --strip-all vmlinux \
    && cp vmlinux /build/vmlinux
# Append the cramfs image to vmlinux to keep modules paired with their kernel.
# The trailer "VKMODULES2 <offset> <length>\n" gives both values in 16 hex digits each.
# Both image and trailer lie outside the ELF segments. The loader ignores them,
# and vk exposes the image as a read-only guest disk.
#
# Keep the /lib/modules/<release> layout from make modules_install and depmod.
# Add modules.builtin.alias so vk-agent can resolve built-in aliases as text
# (depmod provides only a binary index). virtkit/with lists companion modules
# as "<module> <companion>...". dockerd expects br_netfilter with bridge but
# does not request it. virtkit/options lists defaults as "<module> <parameter>...".
# These enable NBD partitions unless the caller supplies explicit parameters.
# virtkit/kvm-intel and virtkit/kvm-amd list the modules loaded at boot for a guest
# with nested virtualization. virtkit/usb lists drivers for USB passthrough.
#
# cramfs exposes plain .ko files so modprobe can load from disk as LoadPin requires.
# It compresses each page with zlib, reusing the kernel's initramfs decoder, and
# stores no timestamps, so the same tree produces the same image.
#
# Run modules_install with kmod's depmod. BusyBox depmod in the build image omits
# the .bin indexes and modules.devname needed by kmod's modprobe and vk-agent.
# The build flake pins nixpkgs for both kmod and util-linux's mkfs.cramfs.
# Nix links util-linux's .bin output at /opt/util-linux-bin.
RUN nix build --inputs-from path:/src/nix nixpkgs#kmod --out-link /opt/kmod \
 && nix build --inputs-from path:/src/nix nixpkgs#util-linux.bin --out-link /opt/util-linux \
 && test -x /opt/util-linux-bin/bin/mkfs.cramfs
RUN set -e; \
    release=$(make -s ARCH=x86_64 kernelrelease); \
    rm -rf /build/modroot; \
    make ARCH=x86_64 INSTALL_MOD_PATH=/build/modroot INSTALL_MOD_STRIP=1 \
        DEPMOD=/opt/kmod/bin/depmod modules_install >/dev/null; \
    root=/build/modroot/lib/modules/$release; \
    for index in modules.dep.bin modules.alias.bin modules.builtin modules.devname; do \
        test -s "$root/$index" || { echo "depmod wrote no $index"; exit 1; }; \
    done; \
    tr '\0' '\n' < "$root/modules.builtin.modinfo" \
        | sed -n 's/^\([^.]*\)\.alias=\(.*\)/alias \2 \1/p' > "$root/modules.builtin.alias"; \
    grep -q '^alias fs-ext4 ext4$' "$root/modules.builtin.alias" \
        || { echo "no built-in alias for ext4 in modules.builtin.alias"; exit 1; }; \
    grep -q '^tun net/tun c10:200$' "$root/modules.devname" \
        || { echo "no /dev/net/tun in modules.devname"; exit 1; }; \
    grep -q '^dm[-_]mod mapper/control c10:236$' "$root/modules.devname" \
        || { echo "no /dev/mapper/control in modules.devname"; exit 1; }; \
    grep -q '^autofs4 autofs c10:235$' "$root/modules.devname" \
        || { echo "no /dev/autofs in modules.devname"; exit 1; }; \
    rm -f "$root/build" "$root/source"; \
    for m in usb-common xhci-pci cp210x ftdi_sio ch341 pl2303 cdc-acm wireguard macvlan btrfs bridge \
             br_netfilter nf_conntrack_netlink tun kvm kvm-intel kvm-amd dm-mod dm-crypt \
             dm-snapshot dm-thin-pool dm-mirror dm-raid nbd raid1 xts vfat isofs squashfs \
             nf_conntrack nf_nat iptable_filter iptable_nat xt_conntrack xt_nat xt_MASQUERADE \
             autofs4; do \
        grep -q "/$m\.ko:" "$root/modules.dep" || { echo "no $m module was built"; exit 1; }; \
    done; \
    mkdir "$root/virtkit"; \
    printf '%s\n' xhci-pci cdc-acm cp210x ftdi_sio ch341 pl2303 > "$root/virtkit/usb"; \
    echo kvm-intel > "$root/virtkit/kvm-intel"; \
    echo kvm-amd > "$root/virtkit/kvm-amd"; \
    echo 'bridge br_netfilter' > "$root/virtkit/with"; \
    echo 'nbd max_part=16' > "$root/virtkit/options"; \
    rm -f /build/modules.img; \
    /opt/util-linux-bin/bin/mkfs.cramfs -b 4096 -N little -n vk-modules "$root" /build/modules.img; \
    truncate -s %4096 /build/modules.img; \
    offset=$(stat -c %s /build/vmlinux); length=$(stat -c %s /build/modules.img); \
    cat /build/modules.img >> /build/vmlinux; \
    printf 'VKMODULES2 %016x %016x\n' "$offset" "$length" >> /build/vmlinux; \
    echo "vmlinux: $offset bytes of kernel, $length of modules ($(grep -c . "$root/modules.dep") modules)"
# Keep the resolved config for provenance / auditing (separate layer, so it does not
# invalidate the compile cache): `docker build --target config` extracts it.
RUN cp .config /build/kernel.config

FROM scratch AS artifact
COPY --from=build /build/vmlinux /vmlinux

FROM scratch AS config
COPY --from=build /build/kernel.config /kernel.config
