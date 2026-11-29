#!/usr/bin/env python3
"""Build a synthetic classic pairing file (test material only)."""
import plistlib

D = "/tmp/eiliash-test"


def rd(name):
    with open(f"{D}/{name}", "rb") as f:
        return f.read()


rec = {
    "DeviceCertificate": rd("device.pem"),
    "HostCertificate": rd("host.pem"),
    "HostPrivateKey": rd("host-key.pem"),
    "RootCertificate": rd("root.pem"),
    "RootPrivateKey": rd("root-key.pem"),
    "SystemBUID": "11111111-2222-3333-4444-555555555555",
    "HostID": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
    "WiFiMACAddress": "aa:bb:cc:dd:ee:ff",
    "UDID": "00008020-001A2C3E0E91801E",
}
with open(f"{D}/test-pairing.plist", "wb") as f:
    plistlib.dump(rec, f, fmt=plistlib.FMT_XML)
print("wrote test-pairing.plist")
