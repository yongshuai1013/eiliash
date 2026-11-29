#!/usr/bin/env python3
"""Minimal mock lockdownd for eiliash phase-1 verification.

Speaks the real classic-lockdown framing (u32 BE length + XML plist),
answers GetValue / StartSession, upgrades to TLS with the test device
certificate when StartSession says EnableSessionSSL, then answers
GetValue / StartService on the TLS connection.
"""
import plistlib
import socket
import ssl
import struct
import sys

D = "/tmp/eiliash-test"
VALUES = {
    "ProductVersion": "15.8.8",
    "UniqueDeviceID": "00008020-001A2C3E0E91801E",
    "DeviceName": "MockPhone",
    "ProductType": "iPhone9,3",
}


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def recv_plist(conn):
    (ln,) = struct.unpack(">I", recv_exact(conn, 4))
    body = recv_exact(conn, ln)
    return plistlib.loads(body)


def send_plist(conn, obj):
    body = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
    conn.sendall(struct.pack(">I", len(body)) + body)


def serve(conn):
    tls = False
    while True:
        req = recv_plist(conn)
        r = req.get("Request")
        print(f"mock: got Request={r} tls={tls}", flush=True)
        if r == "QueryType":
            send_plist(conn, {"Type": "com.apple.mobile.lockdown"})
        elif r == "GetValue":
            key = req.get("Key")
            send_plist(conn, {"Request": "GetValue", "Value": VALUES.get(key, "")})
        elif r == "StartSession":
            send_plist(conn, {"SessionID": "MOCK-SESSION-ID", "EnableSessionSSL": True})
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(f"{D}/device.pem", f"{D}/device-key.pem")
            ctx.verify_mode = ssl.CERT_OPTIONAL
            ctx.load_verify_locations(cafile=f"{D}/root.pem")
            conn = ctx.wrap_socket(conn, server_side=True)
            tls = True
            print("mock: TLS up, client cert presented:", bool(conn.getpeercert()), flush=True)
        elif r == "StartService":
            send_plist(conn, {
                "Service": req.get("Service"),
                "Port": 43210,
                "EnableServiceSSL": True,
            })
        elif r == "StopSession":
            send_plist(conn, {"Request": "StopSession"})
            return
        else:
            send_plist(conn, {"Error": "InvalidRequest"})


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 62078))
    srv.listen(1)
    print("mock: listening on 127.0.0.1:62078", flush=True)
    conn, _ = srv.accept()
    try:
        serve(conn)
    except Exception as e:  # noqa: BLE001
        print(f"mock: ended: {e!r}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
