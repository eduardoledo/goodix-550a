#!/usr/bin/env python3
"""Read-only probe for the Goodix 27c6:550a fingerprint sensor.

Reports firmware mode (IAP/APP) and version, reads OTP, and checks whether
the sensor PSK is all zeros by comparing its stored SHA-256 with the hash of
32 zero bytes. It also saves the sealed PSK and OTP to dumps/ as a backup.

Only the commands in READ_ONLY_COMMANDS can be sent; anything else raises
before touching the bus. Protocol reference: aquasr/goodix550a-linux
(src/protocol.rs, src/transport.rs).
"""

import hashlib
import json
import struct
import sys
import time
from pathlib import Path

import usb.core
import usb.util

VID, PID = 0x27C6, 0x550A
INTERFACE, EP_OUT, EP_IN = 0, 0x01, 0x83

CMD_GET_VERSION = 0xA8
CMD_READ_OTP = 0xA6
CMD_PSK_READ = 0xE4
CMD_ACK = 0xB0

# Commands that do not change sensor state. Never add reset (A2), firmware
# (F0/F4/A4), PSK write (E0), config (90), register write (80), sleep/idle
# (60/70), TLS (D0/D2) or image/FDT commands here.
READ_ONLY_COMMANDS = {CMD_GET_VERSION, CMD_READ_OTP, CMD_PSK_READ}

PSK_HASH_OBJECT = 0xBB020001  # SHA-256 of plaintext PSK, 32 bytes
PSK_SEALED_OBJECT = 0xBB010002  # sealed PSK blob, 0x66 bytes
ZERO_PSK_SHA256 = hashlib.sha256(bytes(32)).hexdigest()

READ_SLICE_MS = 500
COMMAND_TIMEOUT_S = 5.0


def encode(cmd: int, payload: bytes) -> bytes:
    if cmd not in READ_ONLY_COMMANDS:
        raise PermissionError(f"command 0x{cmd:02x} is not in the read-only allowlist")
    length = len(payload) + 1
    inner = bytes([cmd]) + struct.pack("<H", length) + payload
    inner += bytes([(0xAA - sum(inner)) & 0xFF])
    outer = bytes([0xA0]) + struct.pack("<H", len(inner))
    outer += bytes([sum(outer) & 0xFF])
    packet = outer + inner
    if len(packet) > 64:
        raise ValueError("probe only sends single-packet commands")
    return packet.ljust(64, b"\x00")


def decode(raw: bytes) -> tuple[int, bytes]:
    if len(raw) < 4 or raw[0] != 0xA0:
        raise ValueError(f"bad outer header: {raw[:8].hex()}")
    inner_len = struct.unpack_from("<H", raw, 1)[0]
    if raw[3] != (raw[0] + raw[1] + raw[2]) & 0xFF:
        raise ValueError(f"bad outer checksum: {raw[:4].hex()}")
    inner = raw[4 : 4 + inner_len]
    cmd = inner[0]
    length = struct.unpack_from("<H", inner, 1)[0]
    payload = inner[3 : 3 + length - 1]
    chk = inner[3 + length - 1] if len(inner) >= 3 + length else None
    expected = (0xAA - sum(inner[: 3 + length - 1])) & 0xFF
    if chk not in (expected, 0x88):
        raise ValueError(f"bad inner checksum for cmd 0x{cmd:02x}: got {chk}, want {expected:02x}")
    return cmd, payload


class Sensor:
    def __init__(self):
        self.dev = usb.core.find(idVendor=VID, idProduct=PID)
        if self.dev is None:
            sys.exit("sensor 27c6:550a not found")
        if self.dev.is_kernel_driver_active(INTERFACE):
            sys.exit("a kernel driver is bound to the sensor; refusing to detach it")
        try:
            usb.util.claim_interface(self.dev, INTERFACE)
        except usb.core.USBError as e:
            sys.exit(f"cannot claim the sensor ({e}). Is fprintd using it? "
                     "Close anything waiting for a fingerprint (lock screen, sudo prompt) and retry.")
        self.ack_flags = None

    def close(self):
        usb.util.release_interface(self.dev, INTERFACE)
        usb.util.dispose_resources(self.dev)

    def _read_packet(self, deadline: float) -> bytes:
        while time.monotonic() < deadline:
            try:
                data = bytes(self.dev.read(EP_IN, 0x8000, timeout=READ_SLICE_MS))
            except usb.core.USBTimeoutError:
                continue
            if data:
                return data
        raise TimeoutError("no reply from sensor")

    def command(self, cmd: int, payload: bytes) -> bytes:
        self.dev.write(EP_OUT, encode(cmd, payload), timeout=1000)
        deadline = time.monotonic() + COMMAND_TIMEOUT_S
        got_ack = False
        while True:
            rcmd, rpayload = decode(self._read_packet(deadline))
            if rcmd == CMD_ACK:
                if rpayload[0] != cmd:
                    raise ValueError(f"ACK for 0x{rpayload[0]:02x}, expected 0x{cmd:02x}")
                if rpayload[1] & 0x01 == 0:
                    raise ValueError(f"sensor rejected command 0x{cmd:02x} (flags 0x{rpayload[1]:02x})")
                self.ack_flags = rpayload[1]
                got_ack = True
                continue
            if rcmd == cmd and got_ack:
                return rpayload
            raise ValueError(f"unexpected packet 0x{rcmd:02x}: {rpayload.hex()}")

    def get_version(self) -> tuple[str, int]:
        payload = self.command(CMD_GET_VERSION, b"\x00\x00")
        return payload.split(b"\x00", 1)[0].decode("ascii", "replace"), self.ack_flags

    def read_otp(self) -> bytes:
        return self.command(CMD_READ_OTP, b"\x40\x00")

    def read_object(self, obj: int, size: int) -> bytes:
        out = b""
        while len(out) < size:
            chunk = min(0x100, size - len(out))
            payload = struct.pack("<IIII", chunk, len(out), obj, 0)
            reply = self.command(CMD_PSK_READ, payload)
            status, echoed, rlen = reply[0], *struct.unpack_from("<II", reply, 1)
            if status != 0:
                raise ValueError(f"PSK read of 0x{obj:08x} failed: status 0x{status:02x}")
            if echoed != obj:
                raise ValueError(f"PSK read echoed 0x{echoed:08x}, expected 0x{obj:08x}")
            data = reply[9 : 9 + rlen]
            if not data:
                break
            out += data
        return out


def main():
    dumps = Path(__file__).resolve().parent.parent / "dumps"
    sensor = Sensor()
    report = {}
    try:
        version, flags = sensor.get_version()
        mode = "APP" if "_APP_" in version else "IAP" if "_IAP_" in version else "unknown"
        report.update(version=version, mode=mode, ack_flags=f"0x{flags:02x}",
                      mcu_power_lost=bool(flags & 0x02))
        print(f"firmware: {version}  mode: {mode}  ack flags: 0x{flags:02x}")

        otp = sensor.read_otp()
        report["otp"] = otp.hex()
        print(f"OTP ({len(otp)} bytes): {otp.hex()}")

        psk_hash = sensor.read_object(PSK_HASH_OBJECT, 32).hex()
        report["psk_sha256"] = psk_hash
        report["psk_all_zero"] = psk_hash == ZERO_PSK_SHA256
        print(f"PSK SHA-256: {psk_hash}")
        print("PSK is ALL ZEROS" if report["psk_all_zero"]
              else "PSK is NOT zero (provisioned, probably by Windows)")

        sealed = sensor.read_object(PSK_SEALED_OBJECT, 0x66)
        report["sealed_psk"] = sealed.hex()
        print(f"sealed PSK: {len(sealed)} bytes")
    finally:
        sensor.close()

    dumps.mkdir(exist_ok=True)
    out = dumps / time.strftime("probe-%Y%m%d-%H%M%S.json")
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"saved {out}")


if __name__ == "__main__":
    main()
