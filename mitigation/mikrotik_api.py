#!/usr/bin/env python3
"""
Minimal pure-Python 3 stdlib MikroTik RouterOS API / API-SSL client (ports 8728/8729).
Supports RouterOS v6 (type=blackhole) and v7 (blackhole=yes) for fastnetmon-notify.sh.

Usage:
  mikrotik_api.py --host 160.22.6.19 --port 8729 --ssl --user USER --pass PASS \
    --ros-ver 6 --mode route --action ban --ip 192.0.2.99 --pps 650000 --timeout 5m
"""

import argparse
import binascii
import hashlib
import socket
import ssl
import sys


class RouterOSAPI:
    def __init__(self, host: str, port: int, use_ssl: bool, timeout: float = 4.0):
        raw = socket.create_connection((host, port), timeout=timeout)
        if use_ssl:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            self.sock = raw

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _encode_len(self, length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        if length < 0x4000:
            val = length | 0x8000
            return val.to_bytes(2, "big")
        if length < 0x200000:
            val = length | 0xC00000
            return val.to_bytes(3, "big")
        if length < 0x10000000:
            val = length | 0xE0000000
            return val.to_bytes(4, "big")
        return b"\xF0" + length.to_bytes(4, "big")

    def _read_bytes(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF from RouterOS API")
            buf.extend(chunk)
        return bytes(buf)

    def _read_len(self) -> int:
        b0 = self._read_bytes(1)[0]
        if (b0 & 0x80) == 0:
            return b0
        if (b0 & 0xC0) == 0x80:
            return ((b0 & ~0xC0) << 8) + self._read_bytes(1)[0]
        if (b0 & 0xE0) == 0xC0:
            b = self._read_bytes(2)
            return ((b0 & ~0xE0) << 16) + (b[0] << 8) + b[1]
        if (b0 & 0xF0) == 0xE0:
            b = self._read_bytes(3)
            return ((b0 & ~0xF0) << 24) + (b[0] << 16) + (b[1] << 8) + b[2]
        return int.from_bytes(self._read_bytes(4), "big")

    def _read_word(self) -> str:
        length = self._read_len()
        if length == 0:
            return ""
        return self._read_bytes(length).decode("utf-8", errors="replace")

    def send_sentence(self, words):
        for w in words:
            b = w.encode("utf-8")
            self.sock.sendall(self._encode_len(len(b)) + b)
        self.sock.sendall(b"\x00")

    def read_response(self):
        replies = []
        while True:
            sentence = []
            while True:
                w = self._read_word()
                if w == "":
                    break
                sentence.append(w)
            if not sentence:
                continue
            tag = sentence[0]
            attrs = {}
            for item in sentence[1:]:
                if item.startswith("="):
                    kv = item[1:].split("=", 1)
                    attrs[kv[0]] = kv[1] if len(kv) > 1 else ""
            replies.append((tag, attrs))
            if tag in ("!done", "!trap", "!fatal"):
                if tag == "!trap":
                    raise RuntimeError(attrs.get("message", "RouterOS API trap"))
                if tag == "!fatal":
                    raise RuntimeError("RouterOS API fatal error")
                if tag == "!done":
                    return replies

    def login(self, user: str, password: str):
        # RouterOS >= 6.43 supports plain =name / =password; older v6 returns =ret challenge
        self.send_sentence(["/login", f"=name={user}", f"=password={password}"])
        res = self.read_response()
        for _, attrs in res:
            if "ret" in attrs:
                chal = binascii.unhexlify(attrs["ret"])
                md5 = hashlib.md5(b"\x00" + password.encode("utf-8") + chal).hexdigest()
                self.send_sentence(["/login", f"=name={user}", f"=response=00{md5}"])
                self.read_response()
                return


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=8729)
    p.add_argument("--ssl", action="store_true")
    p.add_argument("--user", required=True)
    p.add_argument("--pass", dest="password", required=True)
    p.add_argument("--ros-ver", default="6")
    p.add_argument("--mode", choices=("route", "address-list"), default="route")
    p.add_argument("--list", dest="list_name", default="ddos_blackhole")
    p.add_argument("--action", choices=("ban", "unban"), required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--pps", default="0")
    p.add_argument("--timeout", default="5m")
    args = p.parse_args()

    api = RouterOSAPI(args.host, args.port, args.ssl)
    try:
        api.login(args.user, args.password)
        comment = f"fnm-ddos:{args.ip}"
        if args.mode == "route":
            if args.action == "ban":
                bh = "=type=blackhole" if str(args.ros_ver) == "6" else "=blackhole=yes"
                api.send_sentence(["/ip/route/add", f"=dst-address={args.ip}/32", bh, f"=comment={comment}"])
                api.read_response()
            else:
                api.send_sentence(["/ip/route/print", f"?comment={comment}"])
                for tag, attrs in api.read_response():
                    if tag == "!re" and ".id" in attrs:
                        api.send_sentence(["/ip/route/remove", f"=.id={attrs['.id']}"])
                        api.read_response()
        else:
            if args.action == "ban":
                api.send_sentence([
                    "/ip/firewall/address-list/add",
                    f"=list={args.list_name}",
                    f"=address={args.ip}",
                    f"=timeout={args.timeout}",
                    f"=comment=fnm-ddos:{args.pps}pps",
                ])
                api.read_response()
            else:
                api.send_sentence(["/ip/firewall/address-list/print", f"?list={args.list_name}", f"?address={args.ip}"])
                for tag, attrs in api.read_response():
                    if tag == "!re" and ".id" in attrs:
                        api.send_sentence(["/ip/firewall/address-list/remove", f"=.id={attrs['.id']}"])
                        api.read_response()
    finally:
        api.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"mikrotik_api error: {exc}", file=sys.stderr)
        sys.exit(1)
