#!/usr/bin/env python3
"""Copy virtkit binaries with their version raised, for tests that update to a newer release.

usage: next-version.py <from dir> <to dir> <binary>...

Read the version from `<from dir>/vk --version` and print the new version. Write each
copy to <to dir>. Keep the version the same length by incrementing the minor, then
trying the patch, then choosing the lowest newer version that fits (0.9.9 becomes
1.0.0). Compiled literals can be adjacent, so skip matches preceded by a digit and a
dot or followed by a dot and a digit. An optimized build can also hold the version as
two instruction immediates, its first and last 4 or 8 bytes, a few bytes apart in code:
raise those pairs too. Check each copy's version mark and `--version`.
For `vk`, stop before the first embedded blob to preserve the payload digests
(see vk-run/src/embed.rs).
"""

import itertools
import os
import re
import struct
import subprocess
import sys

TRAILER = re.compile(rb"VKPAYLOAD1 ([0-9a-f]{16}) ([0-9a-f]{16})\n\Z")
# How far apart the two immediates of one copy of the version may be in code.
PAIR_SPAN = 32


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


def code_ranges(data):
    """Return the file ranges of the executable segments of the ELF64 `data`."""
    if data[:5] != b"\x7fELF\x02":
        sys.exit("next-version: not an ELF64 binary")
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    ranges = []
    for i in range(phnum):
        kind, flags, offset = struct.unpack_from("<IIQ", data, phoff + i * phentsize)
        filesz = struct.unpack_from("<Q", data, phoff + i * phentsize + 32)[0]
        if kind == 1 and flags & 1:
            ranges.append((offset, offset + filesz))
    return ranges


def raise_immediates(data, old, new):
    """Raise in the code of `data` the copies of `old` split over two immediates: for a
    width w with w < len(old) <= 2w, old[:w] and old[-w:] within PAIR_SPAN bytes.
    """
    data = bytearray(data)
    for w in (4, 8):
        if not w < len(old) <= 2 * w:
            continue
        pieces = [(old[:w].encode(), new[:w].encode()), (old[-w:].encode(), new[-w:].encode())]
        if all(a == b for a, b in pieces):
            continue
        for start, end in code_ranges(data):
            code = bytes(data[start:end])
            at = [[m.start() for m in re.finditer(re.escape(a), code)] for a, _ in pieces]
            for head in at[0]:
                for tail in at[1]:
                    if abs(tail - head) <= PAIR_SPAN:
                        for i, (a, b) in zip((head, tail), pieces):
                            if data[start + i : start + i + w] == a:
                                data[start + i : start + i + w] = b
    return bytes(data)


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
        head = raise_immediates(pattern.sub(new.encode(), data[:end]), old, new)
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
