"""Synthetic Android and firmware fixtures. No phone or factory files required."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build as board
import check_ilitek as ilitek


SCREEN = """add device 8: /dev/input/event3
  bus:      001c
  name:     "ILITEK_TDDI"
  location: "SPI"
  events:
    ABS (0003): ABS_MT_POSITION_X : value 0, min 0, max 719, fuzz 0
                ABS_MT_POSITION_Y : value 0, min 0, max 1599, fuzz 0
  input props:
    INPUT_PROP_DIRECT
"""
OTHER = 'add device 9: /dev/input/event2\n  name: "double-tap"\n'


class Detection(unittest.TestCase):
    def test_single_read_only_query(self):
        for serial, selector in ((None, ["-d"]), ("test-device", ["-s", "test-device"])):
            with patch.object(subprocess, "run") as run:
                run.return_value.stdout = "fogona\nXT2413-2\n" + SCREEN + OTHER
                ilitek.detect(serial)
                run.assert_called_once_with(
                    ["adb", *selector, "shell",
                     "getprop ro.product.device && getprop ro.boot.hardware.sku && getevent -ilp"],
                    capture_output=True, text=True, check=True, timeout=15)

    def test_board_and_sku_must_both_match(self):
        for prefix in ("other\nXT2413-2\n", "fogona\nXT2413-20\n", ""):
            with patch.object(subprocess, "run") as run:
                run.return_value.stdout = prefix + SCREEN
                with self.assertRaisesRegex(ValueError, "XT2413-2"):
                    ilitek.detect(None)

    def test_blank_serial_does_not_fall_back_to_usb(self):
        with patch.object(subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "serial"):
                ilitek.detect("")
            run.assert_not_called()

    def test_adb_error_does_not_echo_serial_or_retry(self):
        for error in (subprocess.CalledProcessError(1, "private-id"),
                      subprocess.TimeoutExpired("private-id", 15)):
            with patch.object(subprocess, "run", side_effect=error) as run:
                with self.assertRaisesRegex(ValueError, "ADB query failed") as failure:
                    ilitek.detect("private-id")
                self.assertNotIn("private-id", str(failure.exception))
                run.assert_called_once()

    def test_require_one_matching_direct_touch_descriptor(self):
        for listing in (OTHER, SCREEN + SCREEN, SCREEN.replace("ILITEK_TDDI", "chipone-tddi"),
                        SCREEN.replace("ILITEK_TDDI", "ILITEK_TDDI_extra"),
                        SCREEN.replace("INPUT_PROP_DIRECT", "INPUT_PROP_POINTER"),
                        SCREEN.replace("001c", "0018"), SCREEN.replace("SPI", "I2C"),
                        SCREEN.replace("max 719", "max 7190"), SCREEN.replace("1599", "999"),
                        SCREEN.replace("  location:", OTHER + "  location:")):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                ilitek.check_input(listing)


def record(kind, data=b"", offset=0):
    body = bytes([len(data), offset >> 8, offset & 255, kind]) + data
    return b":" + (body + bytes([-sum(body) % 256])).hex().encode() + b"\r\n"


END = record(1)
HEX = record(0xaf, bytes(7)) + record(0xb0, bytes(4)) + record(0, b"test") + END


class Firmware(unittest.TestCase):
    def test_independent_zero_padded_erofs_blocks(self):
        try:
            import lz4.block
        except ImportError:
            self.skipTest("optional factory extraction dependency lz4 unavailable")
        blocks = b"".join(lz4.block.compress(data, store_size=False).rjust(4096, b"\0")
                          for data in (HEX[:17], HEX[17:]))
        self.assertEqual(ilitek.decompress(blocks), HEX)

    def test_records_count_only_data_as_payload(self):
        counts, size = ilitek.check_hex(HEX)
        self.assertEqual(counts, {0xaf: 1, 0xb0: 1, 0: 1, 1: 1})
        self.assertEqual(size, 4)

    def test_reject_malformed_records_and_end_markers(self):
        for bad in (b"", b":0000000001\n" + END, b":01000000ff\n" + END,
                    b":0000000g00\n" + END, END[1:], HEX[:-len(END)],
                    record(1, b"x"), END + record(0), HEX + END):
            with self.subTest(data=bad), self.assertRaises(ValueError):
                ilitek.check_hex(bad)

    def test_zip_and_raw_chunk_verify_the_same_range_offline(self):
        # Cross a read boundary to exercise both ends of the selected extent.
        prefix = bytes(1024 * 1024 - 2)
        chunk = prefix + b"abcd" + b"tail"
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                ilitek, OFFSET=len(prefix), BLOCK_SIZE=4, BLOCKS=1,
                CHUNK_SIZE=len(chunk), CHUNK_SHA256=hashlib.sha256(chunk).hexdigest(),
                FIRMWARE_SIZE=len(HEX), FIRMWARE_SHA256=hashlib.sha256(HEX).hexdigest()), \
                patch.object(ilitek, "decompress", return_value=HEX) as decode, \
                patch.object(subprocess, "run") as run:
            raw = Path(tmp) / ilitek.MEMBER
            raw.write_bytes(chunk)
            archive = Path(tmp) / "factory.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
                z.write(raw, ilitek.MEMBER)
            for path in (raw, archive):
                self.assertEqual(ilitek.verify(path), ilitek.check_hex(HEX))
                decode.assert_called_once_with(b"abcd")
                decode.reset_mock()
            with self.assertRaisesRegex(ValueError, "does not match"):
                ilitek.verify_chunk(io.BytesIO(chunk[:-1] + b"!"))
            decode.assert_not_called()
            decode.return_value = HEX.replace(b"af", b"aa")
            with self.assertRaisesRegex(ValueError, "Unexpected ILITEK"):
                ilitek.verify(raw)
            run.assert_not_called()

    def test_reject_missing_duplicate_or_wrong_size_members(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ilitek, "CHUNK_SIZE", 1):
            path = Path(tmp) / "bad.zip"
            for members in ([], [b"xx"], [b"x", b"x"]):
                with zipfile.ZipFile(path, "w") as z:
                    if members:
                        z.writestr(ilitek.MEMBER, members[0])
                    if len(members) == 2:
                        with self.assertWarns(UserWarning):
                            z.writestr(ilitek.MEMBER, members[1])
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    ilitek.verify(path)


class TrialImage(unittest.TestCase):
    def test_corrupt_zip_member_stops_the_image_build(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ilitek, "CHUNK_SIZE", 7):
            path = Path(tmp) / "factory.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(ilitek.MEMBER, b"fixture")
            path.write_bytes(path.read_bytes().replace(b"fixture", b"damaged"))
            with self.assertRaisesRegex(ValueError, "Cannot read"):
                ilitek.iram_image(path)

    def test_only_the_ap_data_and_tuning_ranges_reach_the_loader(self):
        firmware = (record(0, b"AP") + record(2, b"\x10\x00")
                    + record(0, b"end!", 0x3ffc) + record(0, b"factory test", 0x4000)
                    + record(2, b"\x20\x00") + record(0, b"data", 0x8000)
                    + record(0, b"tune", 0xa000) + record(0, b"gesture", 0xb000) + END)
        expected = bytearray(0x16200)
        expected[:2] = b"AP"
        expected[0x13ffc:0x14004] = b"end!data"
        expected[0x16000:0x16004] = b"tune"
        with patch.object(ilitek, "read_firmware", return_value=firmware) as read:
            with self.assertRaisesRegex(ValueError, "Unexpected Ilitek application"):
                ilitek.iram_image("fixture")
            with patch.object(ilitek, "IRAM_SHA256", hashlib.sha256(expected).hexdigest()):
                self.assertEqual(ilitek.iram_image("fixture"), expected)
                read.return_value = firmware + END
                with self.assertRaisesRegex(ValueError, "after HEX end"):
                    ilitek.iram_image("fixture")

    def test_untimed_and_release_builds_refuse_the_option_before_reading_files(self):
        for release, timeout in (("1", 60), ("", 60), ("0", 0), ("0", -1)):
            with patch.dict(os.environ, {"VIOLET_RELEASE": release}, clear=True):
                with self.assertRaisesRegex(SystemExit, "timed developer trial"):
                    board.build(Path("unused"), ilitek_firmware=Path("missing"), timeout_sec=timeout)

    def test_default_still_requires_chipone_and_trial_rejects_unknown_firmware(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"VIOLET_RELEASE": "0"}, clear=True):
            out = Path(tmp) / "build"
            wrong = Path(tmp) / "wrong"
            wrong.write_bytes(b"wrong firmware")
            with patch.object(board, "touch_path", return_value=wrong):
                with self.assertRaisesRegex(ValueError, "Chipone"):
                    board.build(out, timeout_sec=60)
            with self.assertRaisesRegex(SystemExit, "Ilitek firmware check failed"):
                board.build(out, timeout_sec=60, ilitek_firmware=wrong)
            self.assertFalse(out.exists())

    def test_trial_output_is_separate_from_the_daily_image(self):
        for options, directory in (([], "fogona"), (["--ilitek-firmware", "fixture"], "fogona-ilitek")):
            argv = ["build.py", "--no-radio", "--no-gpu", "--timeout-sec", "60", *options]
            with patch("sys.argv", argv), patch.object(board, "build") as build:
                board.main()
                self.assertEqual(build.call_args.args[0], board.REPO / "build/sel4" / directory)
                self.assertEqual(build.call_args.kwargs["ilitek_firmware"], Path("fixture") if options else None)


if __name__ == "__main__":
    unittest.main()
