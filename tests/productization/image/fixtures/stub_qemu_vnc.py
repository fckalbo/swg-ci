#!/usr/bin/env python3
"""Stub VNC (RFB 3.8, no auth) for test_packer_boot_stub_qemu.sh.

Stands in for the VNC console of qemu-system-x86_64 so Packer types its real, rendered boot
command into it. Records the key presses as text: printable keysyms as characters, Return as
"<enter>\n". No VM, no framebuffer content. Listens on the address QEMU's -vnc gave (loopback).

usage: stub_qemu_vnc.py HOST PORT OUT_FILE
"""
import socket
import struct
import sys


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def serve(conn, out):
    conn.sendall(b"RFB 003.008\n")
    recv_exact(conn, 12)
    conn.sendall(bytes([1, 1]))  # one security type: None
    recv_exact(conn, 1)
    conn.sendall(struct.pack(">I", 0))  # SecurityResult OK
    recv_exact(conn, 1)  # ClientInit (shared flag)
    name = b"stub-qemu"
    pixfmt = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
    conn.sendall(struct.pack(">HH", 640, 480) + pixfmt + struct.pack(">I", len(name)) + name)
    while True:
        t = recv_exact(conn, 1)[0]
        if t == 0:  # SetPixelFormat
            recv_exact(conn, 19)
        elif t == 2:  # SetEncodings
            _, n = struct.unpack(">BH", recv_exact(conn, 3))
            recv_exact(conn, 4 * n)
        elif t == 3:  # FramebufferUpdateRequest
            recv_exact(conn, 9)
        elif t == 4:  # KeyEvent
            down, _, key = struct.unpack(">BHI", recv_exact(conn, 7))
            if not down:
                continue
            if 0x20 <= key <= 0x7E:
                out.write(chr(key))
            elif key in (0xFF0D, 0xFF8D):
                out.write("<enter>\n")
            out.flush()
        elif t == 5:  # PointerEvent
            recv_exact(conn, 5)
        elif t == 6:  # ClientCutText
            _, n = struct.unpack(">3sI", recv_exact(conn, 7))
            recv_exact(conn, n)
        else:
            return


def main():
    host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(4)
    with open(path, "a", encoding="ascii") as out:
        while True:
            conn, _ = srv.accept()
            try:
                serve(conn, out)
            except (EOFError, ConnectionError):
                pass
            finally:
                conn.close()


if __name__ == "__main__":
    main()
