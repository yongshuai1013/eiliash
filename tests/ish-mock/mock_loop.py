#!/usr/bin/env python3
"""Mock lockdownd for running INSIDE iSH (eiliash transport probe).

Same classic-lockdown framing as tests/mock_lockdownd.py, but:
- file dir = this script's own directory (no /tmp/eiliash-test),
- accepts connections in a loop (the diag opens ~15 of them),
- TLS capped at 1.2, mirroring what the real iOS 15 lockdownd negotiates.
Run it in the background, then run the diag against 127.0.0.1.
"""
import os
import plistlib
import socket
import ssl
import struct
import sys

D = os.path.dirname(os.path.abspath(__file__))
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
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 62078
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    print(f"mock: listening on 127.0.0.1:{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            serve(conn)
        except Exception as e:  # noqa: BLE001
            print(f"mock: connection ended: {e!r}", flush=True)
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    sys.exit(main())
