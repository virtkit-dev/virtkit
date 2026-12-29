# Vendored ipstack

Source: https://github.com/virtkit-dev/ipstack
Revision: `35cdc7dd3232b52feb586256ed85c94fe850ff3a`

Our fork of [narrowlink/ipstack](https://github.com/narrowlink/ipstack), branched from
upstream `3ebb250` (1.1.1). Every fix the switch needs lives there as its own commit, written to go
upstream as a pull request; nothing is patched here, so `git log` in the fork is the patch
list.

Refresh it with `third_party/ipstack/vendor.sh <fork checkout> [rev]`, which copies the
sources, trims the manifest down to what a patched crate outside the workspace can carry
(see the script's header) and regenerates `Cargo.lock`.

The root workspace's `[patch.crates-io]` points the `ipstack` dependency here, so the
switch (`vk-switch/src/switch.rs`) builds against this copy. Keep its requirement in step
when the fork's version moves: cargo ignores a patch that does not match. Run the tests in the
fork, with `cargo test --lib`: they need the dev-dependencies this copy drops.
