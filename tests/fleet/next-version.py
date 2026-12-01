#!/usr/bin/env python3
"""Copy virtkit binaries with their version raised, for tests that update to a newer release.

usage: next-version.py <from dir> <to dir> <binary>...

Read the version from `<from dir>/vk --version` and print the new version. Write each
copy to <to dir>. Keep the version the same length by incrementing the minor, then
trying the patch, then choosing the lowest newer version that fits (0.9.9 becomes
1.0.0). Compiled literals can be adjacent, so skip matches preceded by a digit and a
dot or followed by a dot and a digit. Check each copy's version mark and `--version`.
For `vk`, stop before the first embedded blob to preserve the payload digests
(see vk-run/src/embed.rs).

Use `./build.sh --fast`. Optimized code can retain the old version in instruction
immediates after string replacement. Each `<name>.build` stamp must record the debug
profile and a matching SHA-256. For vk, `vk-bare.build` covers the bytes before the
payload. CI builds the next version from source (.github/workflows/next-build.yml).
"""

import hashlib
import itertools
import os
import re
import subprocess
import sys

TRAILER = re.compile(rb"VKPAYLOAD1 ([0-9a-f]{16}) ([0-9a-f]{16})\n\Z")


def raised(version):
    old = tuple(int(p) for p in version.split("."))
    major, minor, patch = old
    text = lambda v: ".".join(map(str, v))
    for up in ((major, minor + 1, patch), (major, minor, patch + 1)):
        if len(text(up)) == len(version):
            return text(up)
    # Each component of the smallest candidate is unchanged, incremented, or the
    # smallest value of its width.
    lowest = [0] + [10**d for d in range(1, len(version))]
    fits = [
        v
        for v in itertools.product(*({n, n + 1, *lowest} for n in old))
        if v > old and len(text(v)) == len(version)
    ]
    if not fits:
        sys.exit(f"next-version: no version above {version} of the same length")
    return text(min(fits))


def executable_end(data):
    """Return the first blob offset, the manifest offset for an empty manifest,
    or the file size without a trailer.
    """
    trailer = TRAILER.search(data[-64:])
    if not trailer:
        return len(data)
    at, length = int(trailer.group(1), 16), int(trailer.group(2), 16)
    offsets = [int(line.split()[1]) for line in data[at : at + length].splitlines() if line]
    return min(offsets, default=at)


def debug_build(src, name, code):
    """Exit unless the build stamp records the debug profile and SHA-256 of code."""
    stamp = os.path.join(src, ("vk-bare" if name == "vk" else name) + ".build")
    try:
        with open(stamp) as f:
            pairs = re.findall(r"^(\w+):\s*(\S+)", f.read(), re.M)
        fields = dict(pairs)
    except FileNotFoundError:
        why = "is missing"
    else:
        if len(fields) != len(pairs):
            why = "repeats a field"
        elif fields.get("profile") != "debug":
            why = f"says profile {fields.get('profile')}, not debug"
        elif fields.get("sha256") != hashlib.sha256(code).hexdigest():
            why = f"does not match {name}"
        else:
            return
    sys.exit(
        f"next-version: {stamp} {why}; patch only a debug build (./build.sh --fast),"
        " or set VK_NEXT_DIR to binaries built as the next version"
    )


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__.split("\n\n")[1])
    src, dst, names = sys.argv[1], sys.argv[2], sys.argv[3:]
    out = subprocess.run(
        [os.path.join(src, "vk"), "--version"], check=True, capture_output=True, text=True
    ).stdout.split()
    old = out[1]
    new = raised(old)
    # Exclude an extra dotted component on either side, such as 1.<old> or <old>.2.
    pattern = re.compile(rb"(?<![0-9]\.)" + re.escape(old.encode()) + rb"(?!\.[0-9])")
    os.makedirs(dst, exist_ok=True)
    for name in names:
        with open(os.path.join(src, name), "rb") as f:
            data = f.read()
        end = executable_end(data)
        debug_build(src, name, data[:end])
        head = pattern.sub(new.encode(), data[:end])
        if f"\0{name} {new}\0".encode() not in head:
            sys.exit(f"next-version: {name} has no version mark of {old}")
        path = os.path.join(dst, name)
        with open(path, "wb") as f:
            f.write(head + data[end:])
        os.chmod(path, 0o755)
        said = subprocess.run([path, "--version"], check=True, capture_output=True, text=True)
        if said.stdout.split()[1:2] != [new]:
            sys.exit(f"next-version: {name} --version says {said.stdout.strip()!r}, not {new}")
    print(new)


main()
