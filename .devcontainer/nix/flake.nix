{
  # The build toolchain: the closures .devcontainer/Dockerfile (`buildEnv`) and
  # kernel/Dockerfile (`kernelBuildEnv`) install, and the UEFI firmware (`firmware`) that
  # firmware/Dockerfile extracts. Its .devcontainer/nix/ location puts it inside the Docker/vk
  # build context (.devcontainer), where the Dockerfile's `COPY nix /src/nix` resolves.
  #
  # `buildEnv` provides, for the static-musl release build:
  #   - Rust (channel pinned inline — ./update.sh keeps it in step with rust-toolchain.toml;
  #     see the note at rustToolchain) with the x86_64-unknown-linux-musl target + clippy/rustfmt;
  #   - a musl cross gcc for the vendored C in ring / zstd-sys, and a host gcc
  #     for build scripts and proc-macros (.cargo/config.toml names which is used where);
  #   - mold, make, git, ca-certificates, file, cargo-audit, sccache and the dev search tools;
  #   - qemu-utils and e2fsprogs for qcow2/ext4 test cross-checks.
  #
  # Everything is pinned by flake.lock (nixpkgs by git rev), so the inputs are
  # rebuildable-from-source years later. cache.nixos.org serves the binaries; if it ever
  # went away, the same lock rebuilds them from content-addressed sources. Nix runs only
  # INSIDE the build image (a `RUN nix build` at image-build time) — no Nix on any host.
  #
  # Verified: `./build-kernel.sh` builds vmlinux, and `./build.sh --bootstrap-check` passes —
  # the Docker build and a from-scratch vk microVM rebuild produce byte-identical binaries.
  #
  # On a host with Nix:  nix develop ./.devcontainer/nix    (the same toolchain, interactively)
  #                      nix build ./.devcontainer/nix#buildEnv

  inputs = {
    # Pin nixpkgs by a specific commit for reproducibility. `nix flake update` bumps it
    # and rewrites flake.lock; a release pins the lock the same way Cargo.lock is pinned.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };

        # Exact toolchain: channel 1.98.0, musl target, clippy + rustfmt. Kept in sync
        # with ../rust-toolchain.toml by hand. Reading that file directly (rust-overlay's
        # fromRustupToolchainFile) would require the flake at the repo ROOT — a flake
        # cannot read `..` outside its own dir in pure eval — so with the flake under
        # .devcontainer/nix/ the channel is inline. Moving flake.nix to the repo root would
        # let it be single-sourced from rust-toolchain.toml.
        rustToolchain = pkgs.rust-bin.stable."1.101.0".default.override {
          extensions = [ "clippy" "rustfmt" ];
          targets = [ muslTarget ];
        };

        muslTarget = "x86_64-unknown-linux-musl";

        # The crux of the migration: the vendored C (ring, zstd) must be compiled
        # for musl, exactly as Alpine's musl-native gcc does today. On a glibc host we point
        # cargo's cc-crate at a musl-targeting compiler for that target triple only; rustc
        # itself runs from the (glibc) host toolchain and cross-compiles the Rust to musl.
        muslPkgs = pkgs.pkgsCross.musl64;
        muslCC = "${muslPkgs.stdenv.cc}/bin/${muslPkgs.stdenv.cc.targetPrefix}cc";
        muslAR = "${muslPkgs.stdenv.cc.bintools.bintools}/bin/${muslPkgs.stdenv.cc.targetPrefix}ar";

        # dev.sh uses SCCACHE_ALLOW_INCREMENTAL=cache, available since sccache 0.20.
        # Build 0.20.1 from source until nixpkgs provides that version or later.
        sccache =
          if pkgs.lib.versionAtLeast pkgs.sccache.version "0.20.1" then
            pkgs.sccache
          else
            pkgs.sccache.overrideAttrs (finalAttrs: old: {
              version = "0.20.1";
              src = pkgs.fetchFromGitHub {
                owner = "mozilla";
                repo = "sccache";
                rev = "v${finalAttrs.version}";
                hash = "sha256-zuPOjAfWUy/uifUZfcmVcIefH93JwcqFiaJBVvtSZPQ=";
              };
              cargoHash = "sha256-nhYw1Pl2V72TH7JG/o6oi4MNaWHIt1hJclJn9UkWvXc=";
              # cargoSetupHook sets AWS_LC_SYS_USE_SYSTEM=1 without providing AWS-LC.
              # Let aws-lc-sys 0.47 build its copy to avoid a panic in the sccache 0.20.1 build.
              preBuild = (old.preBuild or "") + "export AWS_LC_SYS_USE_SYSTEM=0\n";
            });

        # The build tools. busybox supplies the `sh` that build.sh's
        # `docker run ... sh -c "$BUILD_CMD"` invokes.
        buildTools = with pkgs; [
          rustToolchain
          mold          # the linker every build.sh/dev.sh link runs through
          gnumake       # the guest kernel build (kernel/Dockerfile) runs it
          git
          cacert
          file
          ugrep         # dev.sh VM source search
          bfs
          busybox
          wget          # Remote-SSH uses GNU wget to download its server in the guest
          cargo-audit   # audit.sh (RUSTSEC scan)
          sccache       # dev.sh compiles through it when vk lends a shared cache
          # Without these tools, qcow2 and ext4 cross-checks skip and CI still passes.
          # Compilation neither links nor invokes them.
          qemu-utils    # qemu-img/qemu-io: the qcow2 reader/writer is checked against qemu
          e2fsprogs     # e2fsck/debugfs/dumpe2fs: the ext4 builder is checked against them
          # clippy + rustfmt come with rustToolchain.
          # The musl cross cc: `x86_64-unknown-linux-musl-{cc,gcc,ar,...}` land in the merged
          # /bin. .cargo/config.toml points CC_<triple> (the vendored C in ring/zstd)
          # and the musl target's linker at it, so nothing musl goes through the glibc driver.
          muslPkgs.stdenv.cc
          # A HOST (glibc) cc as well: cargo compiles build scripts and proc-macros for the
          # host triple and rustc links those with plain `cc`. Unprefixed `cc`/`gcc`/`ld` — no
          # clash with the prefixed musl set above.
          stdenv.cc
        ];

        # One merged prefix so a single PATH exposes the whole toolchain in the image.
        # /etc is linked too so cacert's ca-bundle.crt lands at <env>/etc/ssl/certs/... —
        # the SSL_CERT_FILE the image bakes (buildEnv links only /bin by default).
        binEnv = pkgs.buildEnv {
          name = "virtkit-build-bin";
          paths = buildTools;
          pathsToLink = [ "/bin" "/etc" "/lib" "/libexec" ];
        };

        # Env that mirrors build.sh's reproducibility knobs. The path-remap prefixes and
        # SOURCE_DATE_EPOCH are the same idea; the CC_* override is what replaces "Alpine
        # ships a musl gcc as the system cc".
        commonEnv = {
          "CC_${builtins.replaceStrings ["-"] ["_"] muslTarget}" = muslCC;
          "AR_${builtins.replaceStrings ["-"] ["_"] muslTarget}" = muslAR;
          CARGO_BUILD_TARGET = muslTarget;
          RUSTFLAGS = "-C link-arg=-fuse-ld=mold";
          SOURCE_DATE_EPOCH = "0";
        };
      in
      {
        # `nix develop ./nix` — an interactive shell equivalent to the build image.
        devShells.default = pkgs.mkShell (commonEnv // {
          packages = buildTools;
          shellHook = ''
            echo "virtkit nix devShell — rust $(rustc --version), musl cc: ${muslCC}"
          '';
        });

        # The whole toolchain as ONE closure with a merged /bin. .devcontainer/Dockerfile
        # realizes it INSIDE the nixos/nix base image (`nix build .#buildEnv --out-link
        # /opt/toolchain`) and puts it on PATH — stable /opt/toolchain paths, so no store
        # hashes leak into the Dockerfile. No image is built or pushed by Nix itself.
        packages.buildEnv = binEnv;

        # Prebuilt, glibc-linked binaries that VS Code Remote-SSH installs into the guest home
        # after connecting — its bundled node, rust-analyzer — expect an FHS system: the
        # interpreter at /lib64/ld-linux-x86-64.so.2 and glibc/libstdc++ on its default search
        # path. The nixos/nix base has neither, so the server fails VS Code's "prerequisites for
        # running VS Code Server" check. This closure is what .devcontainer/Dockerfile wires up
        # the way NixOS' programs.nix-ld does: nix-ld becomes /lib64/ld-linux-x86-64.so.2 and
        # execs the real loader (NIX_LD) with NIX_LD_LIBRARY_PATH (this closure's /lib) as the
        # library path. nixpkgs' own ld.so cannot be the /lib64 loader directly: it is patched
        # to read its ld.so.cache from its store path, never /etc, so no ldconfig setup in the
        # image would let it find libstdc++. Runtime only: out-linked to /opt/fhs, never on the
        # build PATH; the two variables only affect binaries whose interpreter is the shim, so
        # the musl release build (static) and the nix-store toolchain (own loader + RPATH) never
        # see it.
        packages.fhsRuntime = pkgs.buildEnv {
          name = "virtkit-fhs-runtime";
          pathsToLink = [ "/lib" "/libexec" ];
          # nix-ld: the shim (libexec/nix-ld); glibc.out: loader + libc — spelled `.out` because
          # buildEnv installs meta.outputsToInstall, which for glibc is its `bin` output alone
          # (ldconfig, ldd...) and no libraries at all; cc.cc.lib: libstdc++.so.6 / libgcc_s.so.1;
          # zlib: node dlopens it; openssl.out: libssl/libcrypto, which the server's .NET
          # extension-signature verifier dlopens — without them every extension install fails
          # with "Signature verification failed with 'ENOENT'". Extend if a later extension's
          # binary needs more (e.g. gmp).
          paths = with pkgs; [ nix-ld glibc.out stdenv.cc.cc.lib zlib openssl.out ];
        };

        # The kernel-build deps, installed on top of the build image by kernel/Dockerfile
        # (`FROM virtkit-build`). gcc/binutils are the kernel's own C toolchain here — NOT the
        # musl cross cc the Rust build uses; the kernel links no libc, so a glibc gcc builds it.
        packages.kernelBuildEnv = pkgs.buildEnv {
          name = "virtkit-kernel-bin";
          pathsToLink = [ "/bin" "/etc" "/lib" "/include" ];
          paths = with pkgs; [
            gcc binutils gnumake          # cc / ld / objcopy + make
            bc bison flex                 # kconfig + timeconst
            perl rsync cpio xz            # headers_install, initramfs tooling, tarball xz
            elfutils elfutils.dev         # objtool links libelf; headers + libelf.pc are in .dev
            pkg-config zlib.dev zstd.dev  # objtool finds libelf via pkg-config (libelf.pc
                                          # Requires.private zlib/zstd, so their .pc too)
            openssl                       # module/signing crypto
            pahole                        # BTF encoder, if DEBUG_INFO_BTF is ever on
            gnupg curl git                # source fetch: tarball + signed-tag fallback
            gettext                       # kconfig gettext calls
            coreutils findutils diffutils gnused gnugrep  # the GNU tools the kernel build
                                          # expects
            cacert python3                # TLS roots + kernel build scripts
          ];
        };

        # The UEFI firmware a Windows (UEFI) guest boots: edk2's OvmfPkg/CloudHv platform,
        # an ELF with a PVH entry point that libkrun loads like a kernel and hands the memory
        # map and ACPI tables. firmware/Dockerfile copies its CLOUDHV.fd into dist/. Built
        # with TPM 2.0 support (libkrun's CRB TPM, measured boot) and Secure Boot (without SMM,
        # which libkrun lacks). firmware/cloudhv-host-variables.patch, a configuration change
        # only, swaps the platform's variable driver for edk2's client of a variable service on
        # the host (VirtMmCommunicationDxe, as for qemu's uefi-vars device), which vk's
        # vk-uefi-vars is, and adds the MemoryOverwriteRequestControl variable BitLocker looks
        # for with a TPM. firmware/cloudhv-display.patch adds QemuVideoDxe for QEMU's
        # bochs-display, dynamic resolution PCDs for PlatformConfig, and the xHCI,
        # USB bus and keyboard drivers.
        # firmware/cloudhv-cdrom.patch adds the IDE controller driver for libkrun's CD drives.
        # Update NOTICE whenever a lock bump changes the edk2 or OpenSSL version.
        packages.firmware =
          ((pkgs.OVMF-cloud-hypervisor.override {
            secureBoot = true;
            systemManagementModeRequired = false;
            tpmSupport = true;
          }).overrideAttrs (old: {
            patches = (old.patches or [ ]) ++ [
              ./firmware/cloudhv-host-variables.patch
              ./firmware/cloudhv-display.patch
              ./firmware/cloudhv-cdrom.patch
            ];
          })).fd;

        # Variable store templates for that flash, from the QEMU OVMF build of the same
        # edk2 (same 4 MiB layout): OVMF_VARS.fd empty, OVMF_VARS.ms.fd with Microsoft's
        # Secure Boot keys enrolled. firmware/Dockerfile copies both into dist/.
        packages.firmwareVars = pkgs.OVMFFull.fd;
      });
}
