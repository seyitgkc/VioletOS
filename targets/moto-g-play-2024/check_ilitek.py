"""Read-only Android touch identification and offline RETCA -23 firmware checks."""
import argparse
import binascii
from collections import Counter
import hashlib
from pathlib import Path
import re
import subprocess
import zipfile
import zlib


MEMBER = "super.img_sparsechunk.39"
CHUNK_SIZE = 134213720
CHUNK_SHA256 = "2b35e529e73ac4abd65ce1a27271238bdf0225dbc976d2274f2b86e8027ee6ec"
FIRMWARE_SIZE = 518645
FIRMWARE_SHA256 = "737a407c7618c6ba76b2e9f159716ca012916e90e52b0596621128f4a4b80cf2"
# RETCA U1TFS34.100-35-14-1-23 only. vendor_a starts at super sector 10205184.
# ILITEK_FW_TXD_9883C occupies 60 contiguous EROFS blocks starting at block 25557.
OFFSET = 0x478F040
BLOCK_SIZE = 4096
BLOCKS = 60


def check_input(listing):
    """Match one Android input descriptor. The panel part number remains inferred."""
    devices = re.split(r"(?m)^add device \d+:", listing)[1:]
    screens = [dev for dev in devices if "INPUT_PROP_DIRECT" in dev.split()
               and "ABS_MT_POSITION_X" in dev and "ABS_MT_POSITION_Y" in dev]
    if len(screens) != 1:
        raise ValueError("Expected one direct multitouch device in getevent output")
    screen = screens[0]
    if not re.search(r'(?m)^\s*name:\s*"ILITEK_TDDI"\s*$', screen):
        raise ValueError("The active touchscreen does not report ILITEK_TDDI")
    if not (re.search(r'(?m)^\s*location:\s*"SPI"\s*$', screen)
            and re.search(r"(?m)^\s*bus:\s*001c\s*$", screen)):
        raise ValueError("Expected ILITEK_TDDI on SPI")
    for axis, maximum in (("X", 719), ("Y", 1599)):
        if not re.search(rf"\bABS_MT_POSITION_{axis}\s*:[^\n]*\bmin 0, max {maximum}\b", screen):
            raise ValueError(f"Unexpected Ilitek {axis} range")


def detect(serial):
    # A single Android shell invocation keeps the properties and input on the
    # same device. -d refuses multiple USB devices. -p lists without monitoring.
    if serial is not None and not serial.strip():
        raise ValueError("Expected a nonempty ADB serial")
    target = ["-s", serial] if serial is not None else ["-d"]
    command = "getprop ro.product.device && getprop ro.boot.hardware.sku && getevent -ilp"
    try:
        result = subprocess.run(["adb", *target, "shell", command], capture_output=True,
                                text=True, check=True, timeout=15)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise ValueError("ADB query failed. Check the USB connection and debugging authorization.") from None
    fields = result.stdout.split("\n", 2)
    if len(fields) != 3 or fields[:2] != ["fogona", "XT2413-2"]:
        raise ValueError("Expected a Moto G Play 2024 (fogona, XT2413-2)")
    check_input(fields[2])


def check_hex(data):
    """Check lengths and checksums, including Ilitek's AF and B0 records."""
    counts = Counter()
    payload = 0
    for number, line in enumerate(data.splitlines(), 1):
        if counts[1]:
            raise ValueError("Data after HEX end record")
        if not line.startswith(b":") or not 11 <= len(line) <= 521:
            raise ValueError(f"Malformed HEX record at line {number}")
        try:
            record = binascii.unhexlify(line[1:])
        except binascii.Error as exc:
            raise ValueError(f"Invalid hexadecimal data at line {number}") from exc
        if len(record) != record[0] + 5 or sum(record) % 256:
            raise ValueError(f"Bad HEX length or checksum at line {number}")
        kind = record[3]
        counts[kind] += 1
        if kind == 0:
            payload += record[0]
        elif kind == 1 and record != bytes.fromhex("00000001FF"):
            raise ValueError("Invalid HEX end record")
    if not counts[1]:
        raise ValueError("Missing HEX end record")
    return counts, payload


def decompress(blocks):
    try:
        import lz4.block
    except ImportError as exc:
        raise ValueError("Firmware verification needs the Python lz4 package") from exc
    data = bytearray()
    for offset in range(0, len(blocks), BLOCK_SIZE):
        block = blocks[offset:offset + BLOCK_SIZE].lstrip(b"\0")  # EROFS zero padding
        data.extend(lz4.block.decompress(block, uncompressed_size=65536))
    return data


def verify_chunk(stream):
    # Hash the whole member in one pass. Retain only the compressed touch blocks
    # and never decompress bytes from a different factory layout.
    digest = hashlib.sha256()
    blocks = bytearray()
    end = OFFSET + BLOCKS * BLOCK_SIZE
    pos = 0
    while chunk := stream.read(1024 * 1024):
        digest.update(chunk)
        if pos < end and pos + len(chunk) > OFFSET:
            blocks.extend(chunk[max(0, OFFSET - pos):end - pos])
        pos += len(chunk)
    if pos != CHUNK_SIZE or digest.hexdigest() != CHUNK_SHA256:
        raise ValueError(f"{MEMBER} does not match RETCA -23")
    data = decompress(blocks)
    if len(data) != FIRMWARE_SIZE or hashlib.sha256(data).hexdigest() != FIRMWARE_SHA256:
        raise ValueError("Unexpected ILITEK_FW_TXD_9883C firmware")
    return check_hex(data)


def verify(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            entries = [entry for entry in archive.infolist() if entry.filename == MEMBER]
            if len(entries) != 1 or entries[0].file_size != CHUNK_SIZE:
                raise ValueError(f"Expected exactly one {MEMBER} of the reviewed size")
            with archive.open(entries[0]) as stream:
                return verify_chunk(stream)
    if path.stat().st_size != CHUNK_SIZE:
        raise ValueError(f"Expected the RETCA -23 factory ZIP or its {MEMBER}")
    with path.open("rb") as stream:
        return verify_chunk(stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    probe = commands.add_parser("detect", help="identify the active touchscreen on stock Android")
    probe.add_argument("--serial", help="ADB serial (default: the only USB device)")
    check = commands.add_parser("verify", help="verify touch firmware offline without extracting files")
    check.add_argument("path", type=Path, help=f"RETCA -23 factory ZIP or its {MEMBER}")
    args = parser.parse_args()
    try:
        if args.command == "detect":
            detect(args.serial)
            print("XT2413-2 reports ILITEK_TDDI on SPI, 720 x 1600. TXD ILI9883C is inferred.")
        else:
            counts, payload = verify(args.path)
            print(f"ILITEK_FW_TXD_9883C SHA-256 {FIRMWARE_SHA256}")
            print(f"{sum(counts.values())} valid HEX records ({counts[0xaf]} AF, {counts[0xb0]} B0), "
                  f"{payload} data bytes")
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        parser.exit(1, f"Check failed. {exc}\n")


if __name__ == "__main__":
    main()
