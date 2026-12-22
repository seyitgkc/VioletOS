"""RETCA trial inputs and build boundaries, without real firmware."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile

import build
import build_backup
import retca_trial as trial


class TrialTests(unittest.TestCase):
    def test_retca_diagnosis_cannot_erase_or_run_as_a_backup(self):
        for kwargs in ({}, {"apply": True, "diagnose_id": "a" * 16},
                       {"reset_id": "b" * 16, "diagnose_id": "a" * 16},
                       {"userdata_bytes": 4096, "diagnose_id": "a" * 16}):
            with self.assertRaises(ValueError):
                build_backup.build(Path("unused"), retca_dedicated=True, **kwargs)

    def test_radio_must_match_before_extraction(self):
        data = b"fixture"
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            trial, RADIO_SIZE=len(data), RADIO_SHA=hashlib.sha256(data).hexdigest()
        ):
            p = Path(tmp) / "radio.img"
            p.write_bytes(data)
            self.assertEqual(trial.read_radio(p), data)
            for bad in (b"changed", b"x", b"fixture "):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    trial.read_radio(p)
            z = Path(tmp) / "factory.zip"
            with ZipFile(z, "w") as archive:
                archive.writestr("radio.img", data)
            self.assertEqual(trial.read_radio(z), data)
            with ZipFile(z, "a") as archive, warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                archive.writestr("radio.img", data)
            with self.assertRaises(ValueError):
                trial.read_radio(z)

    def test_requires_timed_ilitek_developer_build(self):
        for mode, timeout, touch in [("1", 300, True), ("0", 0, True), ("0", 300, False)]:
            with patch.dict(os.environ, {"VIOLET_RELEASE": mode}, clear=True):
                with self.assertRaisesRegex(SystemExit, "timed Ilitek"):
                    build.build(Path("unused"), retca_radio=Path("radio.img"), timeout_sec=timeout,
                                ilitek_firmware=Path("panel") if touch else None)

    def test_dedicated_requires_explicit_inputs_and_updates_off(self):
        args = dict(retca_dedicated=True, ilitek_firmware=Path("panel"),
                    retca_radio=Path("radio.img"), speaker_acdb=Path("acdb"),
                    speaker_profile=Path("speaker"))
        env = {"VIOLET_RELEASE": "0", "VIOLET_UPDATE_URL": ""}
        for mode, options in [
            ({"VIOLET_RELEASE": "0"}, {}),
            ({**env, "VIOLET_UPDATE_URL": "https://example.org"}, {}),
            ({**env, "VIOLET_RELEASE": "1"}, {}),
            (env, {"retca_radio": None}), (env, {"ilitek_firmware": None}),
            (env, {"timeout_sec": 1}), (env, {"skip_initfs": True}),
            (env, {"fp_probe": True}), (env, {"wlan_firmware": Path("other")}),
            ({**env, "VIOLET_TEST_USB_PROMPTS": "1"}, {}),
        ]:
            with self.subTest(mode=mode, options=options), patch.dict(os.environ, mode, clear=True):
                with self.assertRaisesRegex(SystemExit, "RETCA"):
                    build.build(Path("unused"), **{**args, **options})
        with patch.dict(os.environ, env, clear=True), tempfile.TemporaryDirectory() as tmp:
            # Passing the build gates never skips checking the touch firmware.
            with self.assertRaisesRegex(SystemExit, "Ilitek firmware check"):
                build.build(Path(tmp), **{**args, "ilitek_firmware": Path(tmp) / "missing"})

    def test_no_mixed_inputs_or_privileged_probes(self):
        for arg in ("wlan_firmware", "audio_firmware", "ipa_firmware", "gpu_firmware",
                    "fp_radio_raw", "fp_probe", "audio_bench"):
            with patch.dict(os.environ, {"VIOLET_RELEASE": "0"}, clear=True):
                with self.assertRaisesRegex(SystemExit, "RETCA trials"):
                    build.build(Path("unused"), timeout_sec=300, retca_radio=Path("radio.img"),
                                ilitek_firmware=Path("panel"), **{arg: True})

    def test_requires_normal_usb_gate(self):
        for flag in ("VIOLET_TEST_USB_PROMPTS", "VIOLET_FOGONA_USB_HOST"):
            with patch.dict(os.environ, {"VIOLET_RELEASE": "0", flag: "1"}, clear=True):
                with self.assertRaisesRegex(SystemExit, "normal USB"):
                    build.build(Path("unused"), timeout_sec=300, retca_radio=Path("radio.img"),
                                ilitek_firmware=Path("panel"))


if __name__ == "__main__":
    unittest.main()
