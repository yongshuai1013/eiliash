#!/usr/bin/env python3
"""Mock lockdownd + Phase 2 services for eiliash verification.

Same classic-lockdown framing as tests/mock_lockdownd.py, but:
- file dir = this script's own directory (works both in the repo kit
  and dropped into /tmp/eiliash-test),
- accepts connections in a loop, one thread per connection (the diag
  opens ~15 of them; install keeps the lockdown connection open while
  talking to the service ports, so serving must be concurrent),
- lockdown-upgrade TLS capped at 1.2, mirroring what the real iOS 15
  lockdownd negotiates; the service-port context is uncapped since
  v0.3.5 so the tls-k measurement can negotiate TLS 1.3 against it,
- StartService answers per service with the Phase 2 mock ports and
  EnableServiceSSL True (com.apple.afc -> AFC_PORT, installation_proxy
  -> PROXY_PORT; anything else keeps the legacy 43210/True answer),
  matching the real device's v0.3.0 field answer,
- a minimal syslog_relay fake (v0.3.3): StartService answers
  SYSLOG_PORT with EnableServiceSSL False — the plaintext shape —
  and the listener pushes a few syslog-shaped lines on connect,
  then drains until the client closes,
- a Pair fake (v0.3.7): GetValue answers DevicePublicKey (the kit
  device key's PKCS#1 PEM, device-pub.pem), SystemBUID and
  WiFiAddress; Pair saves the request's DeviceCertificate to
  paired-device.pem, answers a fixed EscrowBag, and every TLS
  context (lockdown upgrade + service ports) presents the paired
  certificate from then on, like the real device does,
- pair key-fetch modes (v0.3.8), selected by the MOCK_PAIR_MODE
  environment variable, for exercising pair's fallback chain:
  "default" answers the named DevicePublicKey GetValue as before;
  "prohibit-named" answers it with GetProhibited (the v0.3.7 field
  failure) while the keyless full-table GetValue still carries the
  key; "prohibit-all" withholds the key from both plaintext reads
  but still answers it inside a TLS session. A keyless GetValue
  (no Key) returns the full value table in every mode,
- a minimal AFC server (CFA6LPAA packets, in-memory files): MakeDir /
  FileOpen / Write / FileClose / GetFileInfo, printing the received
  size + sha256 when a file is closed,
- a minimal installation_proxy server: on Install it streams
  PercentComplete 50 (Status Installing) then Status Complete,
- both service listeners wrap each accepted connection in TLS with
  the mock device certificate before running their protocol (the
  v0.3.1 service-layer TLS), and log the connection as tls=True.
Run it in the background, then run the diag/probe/install against
127.0.0.1 on the chosen lockdown port.
"""
import hashlib
import os
import plistlib
import socket
import ssl
import struct
import sys
import threading

D = os.path.dirname(os.path.abspath(__file__))
VALUES = {
    "ProductVersion": "15.8.8",
    "UniqueDeviceID": "00008020-001A2C3E0E91801E",
    "DeviceName": "MockPhone",
    "ProductType": "iPhone9,3",
    "SystemBUID": "22222222-3333-4444-5555-666666666666",
    "WiFiAddress": "aa:bb:cc:dd:ee:ff",
}
# Set by the Pair handler: once a host pairs, the device presents
# the host-issued device certificate from the pair record (saved to
# PAIRED_CERT), not the kit's stock device.pem — mirroring the real
# device, whose TLS leaf is exactly the paired record's certificate
# (the property svcprobe's [svc-cert] check verifies).
PAIRED_CERT = os.path.join(D, "paired-device.pem")
MOCK_ESCROW_BAG = b"mock-escrow-bag-0123456789abcdef"
# v0.3.8: how the DevicePublicKey reads behave (see the header).
PAIR_MODE = os.environ.get("MOCK_PAIR_MODE", "default")


def device_cert_file():
    return PAIRED_CERT if os.path.exists(PAIRED_CERT) else f"{D}/device.pem"


# Client-certificate verification is CERT_NONE everywhere in this
# mock, deliberately: a real pair record's host certificate is
# self-issued (empty subject == empty issuer, signed by the record's
# root), and Python/OpenSSL chain building rejects that shape with
# "self-signed certificate" (verify error 18) even when the root is
# trusted — while the real device, verifying with Apple's stack
# against the root it stored at pairing time, accepts it. No
# measurement here depends on mock-side client-cert verification
# (the identity check that matters, [svc-cert], is client-side).
AFC_PORT = 43211
PROXY_PORT = 43212
SYSLOG_PORT = 43213
SERVICE_PORTS = {
    "com.apple.afc": AFC_PORT,
    "com.apple.mobile.installation_proxy": PROXY_PORT,
    "com.apple.syslog_relay": SYSLOG_PORT,
}
# Services StartService offers without SSL (the real syslog_relay
# is plaintext; v0.3.3's svcprobe measures that shape).
PLAINTEXT_SERVICES = {"com.apple.syslog_relay"}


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
            if key is None:
                # Keyless GetValue: the full value table as one dict.
                # prohibit-all withholds the device key from it too.
                table = dict(VALUES)
                if PAIR_MODE != "prohibit-all":
                    with open(f"{D}/device-pub.pem", "rb") as f:
                        table["DevicePublicKey"] = f.read()
                send_plist(conn, {"Request": "GetValue", "Value": table})
            elif key == "DevicePublicKey":
                if PAIR_MODE in ("prohibit-named", "prohibit-all") and not tls:
                    # The v0.3.7 field failure, on plaintext only:
                    # inside a TLS session the key is still served,
                    # which is what pair's rung 4 banks on.
                    send_plist(conn, {"Error": "GetProhibited"})
                else:
                    with open(f"{D}/device-pub.pem", "rb") as f:
                        send_plist(conn, {"Request": "GetValue", "Value": f.read()})
            else:
                send_plist(conn, {"Request": "GetValue", "Value": VALUES.get(key, "")})
        elif r == "Pair":
            rec = req.get("PairRecord", {})
            dev_cert = rec.get("DeviceCertificate")
            if dev_cert:
                with open(PAIRED_CERT, "wb") as f:
                    f.write(dev_cert)
            print(
                f"mock: Pair accepted (HostID={rec.get('HostID')},"
                f" device cert saved: {bool(dev_cert)})",
                flush=True,
            )
            send_plist(conn, {"EscrowBag": MOCK_ESCROW_BAG})
        elif r == "StartSession":
            send_plist(conn, {"SessionID": "MOCK-SESSION-ID", "EnableSessionSSL": True})
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(device_cert_file(), f"{D}/device-key.pem")
            ctx.verify_mode = ssl.CERT_NONE
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            conn = ctx.wrap_socket(conn, server_side=True)
            tls = True
            print("mock: TLS up, client cert presented:", bool(conn.getpeercert(binary_form=True)), flush=True)
        elif r == "StartService":
            svc = req.get("Service")
            if svc in SERVICE_PORTS:
                send_plist(conn, {
                    "Service": svc,
                    "Port": SERVICE_PORTS[svc],
                    "EnableServiceSSL": svc not in PLAINTEXT_SERVICES,
                })
            else:
                send_plist(conn, {
                    "Service": svc,
                    "Port": 43210,
                    "EnableServiceSSL": True,
                })
        elif r == "StopSession":
            send_plist(conn, {"Request": "StopSession"})
            return
        else:
            send_plist(conn, {"Error": "InvalidRequest"})


# ---------------------------------------------------------------- AFC mock
# Packet: 40-byte header ("CFA6LPAA" + u64le entire_len, header_payload_len,
# packet_num, operation), then header_payload, then payload. Mirrors what
# the idevice crate's AfcClient sends and expects back.
AFC_MAGIC = b"CFA6LPAA"
OP_STATUS = 1
OP_MAKE_DIR = 9
OP_GET_FILE_INFO = 10
OP_FILE_OPEN = 13
OP_FILE_OPEN_RES = 14
OP_WRITE = 16
OP_FILE_CLOSE = 20
AFC_E_OBJECT_NOT_FOUND = 8
AFC_E_OBJECT_EXISTS = 16


class AfcState:
    def __init__(self):
        self.dirs = set()
        self.files = {}
        self.fds = {}
        self.next_fd = 1
        self.lock = threading.Lock()


def afc_send(conn, op, header_payload=b"", payload=b"", packet_num=0):
    header_len = 40 + len(header_payload)
    entire = header_len + len(payload)
    hdr = AFC_MAGIC + struct.pack("<QQQQ", entire, header_len, packet_num, op)
    conn.sendall(hdr + header_payload + payload)


def afc_status(conn, code, packet_num=0):
    afc_send(conn, OP_STATUS, struct.pack("<Q", code), b"", packet_num)


def serve_afc(conn, state):
    while True:
        hdr = recv_exact(conn, 40)
        if hdr[:8] != AFC_MAGIC:
            raise ConnectionError("bad AFC magic")
        entire, header_len, packet_num, op = struct.unpack("<QQQQ", hdr[8:40])
        header_payload = recv_exact(conn, header_len - 40)
        payload = recv_exact(conn, entire - header_len)
        if op == OP_MAKE_DIR:
            path = header_payload.decode()
            with state.lock:
                exists = path in state.dirs
                state.dirs.add(path)
            print(f"afc: MAKE_DIR {path} exists={exists}", flush=True)
            afc_status(conn, AFC_E_OBJECT_EXISTS if exists else 0, packet_num)
        elif op == OP_FILE_OPEN:
            mode = struct.unpack("<Q", header_payload[:8])[0]
            path = header_payload[8:].decode()
            with state.lock:
                fd = state.next_fd
                state.next_fd += 1
                state.fds[fd] = path
                state.files[path] = bytearray()
            print(f"afc: FILE_OPEN {path} mode={mode} -> fd {fd}", flush=True)
            afc_send(conn, OP_FILE_OPEN_RES, struct.pack("<Q", fd), b"", packet_num)
        elif op == OP_WRITE:
            fd = struct.unpack("<Q", header_payload[:8])[0]
            with state.lock:
                path = state.fds[fd]
                state.files[path] += payload
                total = len(state.files[path])
            print(f"afc: WRITE fd {fd} +{len(payload)} total={total}", flush=True)
            afc_status(conn, 0, packet_num)
        elif op == OP_FILE_CLOSE:
            fd = struct.unpack("<Q", header_payload[:8])[0]
            with state.lock:
                path = state.fds.pop(fd, "?")
                data = bytes(state.files.get(path, b""))
            digest = hashlib.sha256(data).hexdigest()
            print(f"afc: FILE_CLOSE {path} size={len(data)} sha256={digest}", flush=True)
            afc_status(conn, 0, packet_num)
        elif op == OP_GET_FILE_INFO:
            path = header_payload.decode()
            with state.lock:
                if path in state.files:
                    size, ifmt = len(state.files[path]), "S_IFREG"
                elif path in state.dirs:
                    size, ifmt = 0, "S_IFDIR"
                else:
                    size, ifmt = None, None
            if size is None:
                print(f"afc: GET_FILE_INFO {path} -> not found", flush=True)
                afc_status(conn, AFC_E_OBJECT_NOT_FOUND, packet_num)
            else:
                kv = {
                    "st_size": str(size),
                    "st_blocks": str((size + 511) // 512),
                    "st_birthtime": "1700000000000000000",
                    "st_mtime": "1700000000000000000",
                    "st_nlink": "1",
                    "st_ifmt": ifmt,
                }
                body = b"".join(f"{k}\0{v}\0".encode() for k, v in kv.items())
                print(f"afc: GET_FILE_INFO {path} size={size} ifmt={ifmt}", flush=True)
                afc_send(conn, OP_GET_FILE_INFO, b"", body, packet_num)
        else:
            print(f"afc: unknown op {op}", flush=True)
            afc_status(conn, 1, packet_num)


def service_ctx():
    """TLS context for the Phase 2 service ports: same device cert
    and shape as the lockdown upgrade (client cert not verified —
    see the CERT_NONE note at the top) — the
    real device's services present the device identity. No version
    cap since v0.3.5: the tls-k measurement offers TLS 1.3 + 1.2
    and must be able to negotiate 1.3 here (the lockdown upgrade
    context keeps its 1.2 cap — the session path is tls-j by
    design, and nothing else uses this context)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(device_cert_file(), f"{D}/device-key.pem")
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def listen_loop(port, handler, name, ctx=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    print(f"mock: {name} listening on 127.0.0.1:{port}", flush=True)
    while True:
        conn, _ = srv.accept()

        def run(c=conn):
            try:
                if ctx is not None:
                    # ctx may be a factory (the service ports pass
                    # service_ctx itself) so each connection rebuilds
                    # it and picks up a paired device cert saved after
                    # startup.
                    c = (ctx() if callable(ctx) else ctx).wrap_socket(
                        c, server_side=True
                    )
                    print(
                        f"mock: {name} connection tls=True, client cert presented:"
                        f" {bool(c.getpeercert(binary_form=True))}",
                        flush=True,
                    )
                handler(c)
            except Exception as e:  # noqa: BLE001
                print(f"mock: {name} connection ended: {e!r}", flush=True)
            finally:
                try:
                    c.close()
                except Exception:  # noqa: BLE001
                    pass

        threading.Thread(target=run, daemon=True).start()


# ------------------------------------------------------- installation_proxy
def serve_proxy(conn):
    req = recv_plist(conn)
    print(f"proxy: got {req}", flush=True)
    if req.get("Command") == "Install":
        send_plist(conn, {"PercentComplete": 50, "Status": "Installing"})
        send_plist(conn, {"PercentComplete": 100, "Status": "Complete"})
        print("proxy: Install -> Complete", flush=True)
    # Drain until the client closes.
    try:
        while conn.recv(4096):
            pass
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------ syslog_relay
def serve_syslog(conn):
    """Plaintext fake: push a few syslog-shaped lines on connect
    (the real relay streams without being asked), then drain."""
    lines = [
        b"<Notice> mock syslog_relay: streaming started\n",
        b"<Debug> mock syslog_relay: heartbeat 0\n",
    ]
    for ln in lines:
        conn.sendall(ln)
    print(f"syslog: pushed {len(lines)} lines", flush=True)
    try:
        while conn.recv(4096):
            pass
    except Exception:  # noqa: BLE001
        pass


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 62078
    print(f"mock: pair mode = {PAIR_MODE}", flush=True)
    state = AfcState()
    threading.Thread(
        target=listen_loop,
        args=(AFC_PORT, lambda c: serve_afc(c, state), "afc", service_ctx),
        daemon=True,
    ).start()
    threading.Thread(
        target=listen_loop, args=(PROXY_PORT, serve_proxy, "proxy", service_ctx), daemon=True
    ).start()
    threading.Thread(
        target=listen_loop, args=(SYSLOG_PORT, serve_syslog, "syslog"), daemon=True
    ).start()
    listen_loop(port, serve, "lockdown")


if __name__ == "__main__":
    sys.exit(main())
