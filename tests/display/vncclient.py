#!/usr/bin/env python3
"""A minimal RFB 3.8 client for tests/display-e2e.sh: Raw encoding, 32-bit pixels.

Use ADDRESS:PORT for TCP. A Unix socket path must contain a slash, as in ./vnc.sock.

  vncclient.py SERVER check                                   wait for a whole screen
  vncclient.py SERVER shot WIDTHxHEIGHT OUT.png                wait for a screen of this size
                                                             and save it as a PNG
  vncclient.py SERVER type TEXT                               type TEXT, then Enter
  vncclient.py SERVER keys KEYSYM...                          press and release keysyms
"""
import socket
import struct
import sys
import time
import zlib

RAW, DESKTOP_SIZE, EXT_DESKTOP_SIZE = 0, -223, -308


class Client:
    def __init__(self, server):
        if "/" in server:
            self.s = socket.socket(socket.AF_UNIX)
            self.s.settimeout(30)
            self.s.connect(server)
        else:
            address, port = server.rsplit(":", 1)
            self.s = socket.create_connection((address, int(port)), timeout=30)
        version = self.read(12)
        if not version.startswith(b"RFB 003."):
            raise RuntimeError(f"not a VNC server: {version!r}")
        self.s.sendall(b"RFB 003.008\n")
        n = self.read(1)[0]
        security = self.read(n)
        if 1 not in security:
            raise RuntimeError(f"the server requires authentication: {security!r}")
        self.s.sendall(b"\x01")
        result = self.u32()
        if result != 0:
            raise RuntimeError(f"the server refused the connection: {result}")
        self.s.sendall(b"\x01")
        self.w, self.h = struct.unpack(">HH", self.read(4))
        self.read(16)
        self.read(self.u32())
        # 32 bpp, depth 24, little-endian, true colour, R at 16, G at 8, B at 0.
        self.s.sendall(struct.pack(">B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
        encs = [RAW, DESKTOP_SIZE, EXT_DESKTOP_SIZE]
        self.s.sendall(struct.pack(">BxH", 2, len(encs)) + b"".join(struct.pack(">i", e) for e in encs))
        self.fb = bytearray(self.w * self.h * 4)
        self.pending = False

    def read(self, n):
        out = bytearray()
        while len(out) < n:
            chunk = self.s.recv(n - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return bytes(out)

    def u32(self):
        return struct.unpack(">I", self.read(4))[0]

    def update(self, incremental, wait=30):
        """Request an update and return the number of pixels received.
        If no reply starts within `wait` seconds, return 0 and leave the request
        pending. The next call waits for that reply."""
        if not self.pending:
            self.s.sendall(struct.pack(">BBHHHH", 3, incremental, 0, 0, self.w, self.h))
            self.pending = True
        self.s.settimeout(wait)
        try:
            first = self.read(1)
        except socket.timeout:
            return 0
        finally:
            self.s.settimeout(30)
        self.pending = False
        kind = first[0]
        while True:
            if kind == 0:
                break
            if kind == 248:
                self.read(7)
                self.read(self.read(1)[0])
            elif kind != 150:
                raise RuntimeError(f"server message {kind}")
            kind = self.read(1)[0]
        self.read(1)
        (count,) = struct.unpack(">H", self.read(2))
        pixels = 0
        for _ in range(count):
            x, y, w, h, enc = struct.unpack(">HHHHi", self.read(12))
            if enc == RAW:
                data = self.read(w * h * 4)
                for row in range(h):
                    at = ((y + row) * self.w + x) * 4
                    self.fb[at:at + w * 4] = data[row * w * 4:(row + 1) * w * 4]
                pixels += w * h
            elif enc in (DESKTOP_SIZE, EXT_DESKTOP_SIZE):
                if enc == EXT_DESKTOP_SIZE:
                    screens = self.read(4)[0]
                    self.read(16 * screens)
                if enc == DESKTOP_SIZE or x == 0:
                    self.w, self.h = w, h
                    self.fb = bytearray(w * h * 4)
                    pixels = 0
            else:
                raise RuntimeError(f"encoding {enc}")
        return pixels

    def refresh(self):
        """Request the whole screen, even if an earlier request is still pending."""
        self.pending = False
        # The server can answer the full request with the screen layout alone. The pixels then
        # come with the next requests.
        pixels = self.update(0)
        while pixels < self.w * self.h:
            if self.pending:
                raise RuntimeError("the server sent no screen in 30 seconds")
            pixels += self.update(1)

    def key(self, keysym, down):
        self.s.sendall(struct.pack(">BBxxI", 4, down, keysym))

    def png(self, path):
        rows = b"".join(
            b"\x00" + bytes(b for px in range(self.w) for b in self.fb[(y * self.w + px) * 4:(y * self.w + px) * 4 + 3][::-1])
            for y in range(self.h)
        )

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

        with open(path, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
            f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0)))
            f.write(chunk(b"IDAT", zlib.compress(rows, 6)))
            f.write(chunk(b"IEND", b""))


KEYSYMS = {"\n": 0xFF0D, " ": 0x20}


def main():
    server, cmd, *args = sys.argv[1:]
    c = Client(server)
    c.update(0)
    if cmd == "check":
        c.refresh()
    elif cmd == "shot":
        want, out = args
        # The server reports 640x480 until the first framebuffer capture, and the guest changes
        # the mode while it boots.
        deadline = time.monotonic() + 120
        while f"{c.w}x{c.h}" != want:
            if time.monotonic() > deadline:
                sys.exit(f"the screen is {c.w}x{c.h}, not {want}, after 120 seconds")
            c.update(1, wait=1)
        c.refresh()
        if f"{c.w}x{c.h}" != want:
            sys.exit(f"the screen changed from {want} to {c.w}x{c.h}")
        c.png(out)
    elif cmd == "type":
        for ch in args[0] + "\n":
            sym = KEYSYMS.get(ch, ord(ch))
            shift = ch.isupper() or ch in '~!@#$%^&*()_+{}|:"<>?'
            if shift:
                c.key(0xFFE1, 1)
            c.key(sym, 1)
            c.key(sym, 0)
            if shift:
                c.key(0xFFE1, 0)
            time.sleep(0.03)
        try:
            c.update(1, wait=0.5)
        except (EOFError, OSError):
            pass  # The command that was typed can reboot the guest.
    elif cmd == "keys":
        for sym in args:
            c.key(int(sym, 0), 1)
            c.key(int(sym, 0), 0)
            time.sleep(0.05)
        c.update(1, wait=0.5)


if __name__ == "__main__":
    main()
