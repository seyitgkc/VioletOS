"""Factory inputs for a timed, storage-offline XT2413-2 RETCA -23 RAM trial."""

import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
from zipfile import ZipFile

import extract_wlan
import fw_manifest

RADIO_SIZE = 98_363_136
RADIO_SHA = "9c970f2ce4d96eba033b15bb0fc77b5003ef3f588df92dbc1dea92a984fb4c5c"
RETCA = fw_manifest.FirmwareDigestSet(
    label="retca-23",
    modem_mdt_sha256="e1ee4c7cea76e569a09d883047e4363786ec522e688a630fe6194728bbe43b93",
    modem_sha256="134909e97583420318216260bea6c6d8669d1981949723d185525b4156fbbda6",
    adsp_mdt_sha256="b00231dcb5cf40ef676f2045f3add1574f498a1ee4d68048e8bfeac48e9a7784",
    adsp_sha256="e1724c78c4669c8814cf2cbde1728d032bcb6c014de5834c0bc2c1840d485685",
    wlanmdsp_sha256="dcfade6963443d7f58c7f62c54fb22675a03056a2a75e18e26ed41a1b44f2e64",
    wlanmdsp_size=3820116,
)


def read_radio(path):
    path = Path(path)
    if path.suffix.lower() == ".zip":
        with ZipFile(path) as archive:
            matches = [info for info in archive.infolist() if info.filename == "radio.img"]
            if len(matches) != 1 or matches[0].file_size != RADIO_SIZE:
                raise ValueError("expected a single RETCA -23 radio.img")
            radio = archive.read(matches[0])
    else:
        if path.stat().st_size != RADIO_SIZE:
            raise ValueError("unexpected RETCA radio.img size")
        radio = path.read_bytes()
    if hashlib.sha256(radio).hexdigest() != RADIO_SHA:
        raise ValueError("expected XT2413-2 RETCA U1TFS34.100-35-14-1-23 radio.img")
    return radio


def _archive(path, items):
    with tarfile.open(path, "w") as tar:
        for name, data in items:
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))


def prepare(path, out, fingerprint=False):
    """Read the factory image once. Only publish artifacts verified as one matched set."""
    from dissect.extfs import ExtFS
    radio = read_radio(path)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile() as raw, tempfile.TemporaryDirectory(dir=out) as tmp:
        extract_wlan.expand_modem(radio, raw)
        fs = ExtFS(raw)
        wlan, audio = Path(tmp) / "retca-wlan.tar", Path(tmp) / "retca-audio.tar"
        _archive(wlan, extract_wlan.inputs(fs, extract_wlan.retail_efs(radio)))
        _archive(audio, extract_wlan.dsp_inputs(fs, "adsp", 0x53800000, 0x55600000))
        if fw_manifest.entry_from_tars(wlan, audio, RETCA.label) != RETCA:
            raise ValueError("RETCA -23 signed firmware set mismatch")
        if fingerprint:
            from extract_fp_ta import pack_ta
            target = out / "fp-ta" / "fpctzapp.fpta"
            target.parent.mkdir(exist_ok=True)
            pack_ta(fs, "fpctzapp", Path(tmp) / target.name)
            (Path(tmp) / target.name).replace(target)
        return wlan.replace(out / wlan.name), audio.replace(out / audio.name)
