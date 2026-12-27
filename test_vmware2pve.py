"""Generated VMware-style fixtures; no real VM or Proxmox services needed."""

import base64
import contextlib
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import vmware2pve as vm

PW = "test pass+à"
DATA = os.urandom(64)


def b64(data):
    return base64.b64encode(data).decode()


def envelope(key, text):
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    data = text.encode()
    pad = 16 - len(data) % 16
    return iv + enc.update(data + bytes([pad]) * pad) + enc.finalize() + bytes(20)


def fixture(folder, efi=True, parent="ffffffff", attachments="", legacy=False):
    salt, master, dk, xts = map(os.urandom, (16, 64, 32, 64))
    data_key = os.urandom(16) if legacy else DATA
    label = "AES-128" if legacy else "AES-256"
    if legacy:
        dk, xts, iv = (os.urandom(16) for _ in range(3))
    pwkey = hashlib.pbkdf2_hmac("sha1", PW.encode(), salt, 1000, 32)
    blob = b64(envelope(pwkey, "cipher=AES-256:key=" + b64(master)))
    safe = f"vmware:key/list/(pair/(phrase/id/pass2key=PBKDF2-HMAC-SHA-1:cipher=AES-256:rounds=1000:salt={b64(salt)},HMAC-SHA-1,{blob}))"
    cfg = f'dataFileKey = "cipher={label}:key=' + quote(b64(data_key)) + '"\n'
    cfg += attachments
    if efi:
        cfg += 'firmware = "efi"\n'
    (folder / "test.vmx").write_text(
        f'encryption.keySafe = "{quote(safe)}"\nencryption.data = "{b64(envelope(master, cfg))}"\n'
    )
    disk = bytearray(32 * 512)
    struct.pack_into(
        "<4sIIQQQQIQQQB4sH",
        disk,
        0,
        b"KDMV",
        1,
        3,
        10,
        2,
        1,
        15,
        4,
        0,
        16,
        20,
        0,
        bytes(4),
        0,
    )
    key1 = b64(envelope(data_key, f"cipher={label}:key=" + b64(dk)))
    safe = f"(pair/(id,HMAC%2dSHA%2d1,{quote(key1)}))".encode()
    disk[550 : 550 + len(safe)] = safe
    keys = "dataKey1.key=" + quote(quote("cipher=XTS-AES-256:key=" + b64(xts))) + "\n"
    if legacy:
        keys = (
            "dataKey1.key="
            + quote(quote("cipher=AES-128:key=" + b64(xts)))
            + "\ndataKey1.iv="
            + b64(iv)
            + "\n"
        )
    desc = f'# Disk DescriptorFile\nparentCID={parent}\ncreateType="monolithicSparse"\nkeySafe="(id,HMAC-SHA-1,{b64(envelope(data_key, keys))})"\n'
    wrapped = envelope(dk, desc)
    pos = 550 + len(safe) + 3
    struct.pack_into("<I", disk, pos, len(wrapped))
    disk[pos + 4 : pos + 4 + len(wrapped)] = wrapped
    struct.pack_into("<II", disk, 16 * 512, 17, 18)
    struct.pack_into("<IIII", disk, 17 * 512, 28, 0, 1, 24)
    struct.pack_into("<I", disk, 18 * 512, 20)
    raw = bytearray(5120)
    for logical, physical in [(0, 28), (6, 24), (8, 20)]:
        for i in range(2):
            lba = logical + i
            clear = os.urandom(510) + b"\x55\xaa" if lba == 0 else os.urandom(512)
            raw[lba * 512 : (lba + 1) * 512] = clear
            if legacy:
                address = struct.pack(">Q", lba) + bytes(8)
                mix = bytes(x ^ y for x, y in zip(address, iv))
                derived = (
                    Cipher(algorithms.AES(xts), modes.ECB()).encryptor().update(mix)
                )
                enc = Cipher(algorithms.AES(xts), modes.CBC(derived)).encryptor()
            else:
                enc = Cipher(
                    algorithms.AES(xts), modes.XTS(lba.to_bytes(16, "little"))
                ).encryptor()
            disk[(physical + i) * 512 : (physical + i + 1) * 512] = (
                enc.update(clear) + enc.finalize()
            )
    (folder / "test.vmdk").write_bytes(disk)
    return raw


class Migration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.raw = fixture(self.folder)
        self.disk = self.folder / "test.vmdk"
        self.calls = []
        self.original = vm.capture

    def capture(self, *args):
        if args[0] == "pvesh":
            return "105"
        if args[0] == "pvesm":
            return "local-zfs lvmthin active 200000 0 200000 0%"
        if args[0] == "qemu-img":
            return self.original(*args)
        if args[:2] == ("qm", "config"):
            return "sata0: local-zfs:vm-105-disk-0\nsata1: local-zfs:vm-105-disk-1"
        if args[:2] == ("qm", "status"):
            return "status: stopped"
        self.fail(args)

    def fake_run(self, cmd, **kwargs):
        self.assertEqual(cmd[:3], ["qm", "create", "105"])
        self.assertNotIn(PW, str(cmd))
        self.calls.append(cmd)
        for arg in cmd:
            if "import-from=" in arg:
                file = Path(arg.split("import-from=")[1])
                self.assertEqual(file.read_bytes(), self.raw)
                self.assertEqual(file.parent.stat().st_mode & 0o777, 0o700)

    def invoke(self, *args, passwd=PW, fail=False):
        self.run_real = subprocess.run

        def run(cmd, **kwargs):
            self.fake_run(cmd, **kwargs)
            if fail:
                raise subprocess.CalledProcessError(1, cmd)

        def dispatch(cmd, **kwargs):
            if cmd[0] == "qemu-img":
                return self.run_real(cmd, **kwargs)
            return run(cmd, **kwargs)

        with contextlib.ExitStack() as stack:
            for target, kw in [
                ("os.geteuid", dict(return_value=0)),
                ("shutil.which", dict(return_value=True)),
                ("getpass.getpass", dict(return_value=passwd)),
                ("capture", dict(side_effect=self.capture)),
                ("subprocess.run", dict(side_effect=dispatch)),
            ]:
                stack.enter_context(patch("vmware2pve." + target, **kw))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            vm.migrate(
                vm.parse([str(self.folder), "--work-dir", str(self.folder), *args])
            )

    def tearDown(self):
        self.assertFalse(list(self.folder.glob("vmware2pve-*")))

    def test_check(self):
        self.invoke("--check")
        self.assertFalse(self.calls)

    def test_legacy_aes128(self):
        self.raw = fixture(self.folder, legacy=True)
        self.invoke("--verify")
        self.assertFalse(self.calls)
        self.invoke("--apply")
        self.assertEqual(len(self.calls), 1)

    def test_invalid_legacy_iv(self):
        with self.assertRaisesRegex(ValueError, "IV length"):
            vm.LegacyCBC(bytes(16), bytes(8))

    def test_short_metadata(self):
        with self.assertRaisesRegex(ValueError, "Malformed VMware"):
            vm.unwrap(bytes(16), bytes(40))

    def test_import(self):
        before = self.disk.read_bytes()
        self.invoke("--apply")
        self.assertIn("ovmf", self.calls[0])
        self.assertEqual(before, self.disk.read_bytes())

    def test_two_disks(self):
        self.raw = fixture(self.folder, efi=False)
        (self.folder / "data.vmdk").write_bytes(self.disk.read_bytes())
        with self.assertRaisesRegex(ValueError, "one VMDK"):
            self.invoke()
        self.invoke("--apply", "--disk", "test.vmdk", "--disk", "data.vmdk")
        self.assertIn("--sata1", self.calls[0])
        self.assertIn("seabios", self.calls[0])

    def test_failed_import(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke("--apply", fail=True)

    def test_bad_password(self):
        with self.assertRaises(ValueError):
            self.invoke("--apply", passwd="wrong")
        self.assertFalse(self.calls)

    def test_mixed(self):
        with self.disk.open("r+b") as f:
            f.seek(24 * 512)
            f.write(bytes(1024))
        with self.assertRaisesRegex(ValueError, "plaintext"):
            self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_snapshot(self):
        fixture(self.folder, parent="1234abcd")
        with self.assertRaisesRegex(ValueError, "consolidate"):
            self.invoke("--apply")

    def test_truncated(self):
        self.disk.write_bytes(self.disk.read_bytes()[: 29 * 512])
        with self.assertRaisesRegex(ValueError, "Truncated"):
            self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_collision(self):
        with patch.object(vm, "free_id", side_effect=[105, ValueError("collision")]):
            with self.assertRaisesRegex(ValueError, "collision"):
                self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_low_space(self):
        with patch.object(vm.shutil, "disk_usage") as space:
            space.return_value.free = 1024
            with self.assertRaisesRegex(ValueError, "Insufficient staging"):
                self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_lock(self):
        (self.folder / "VM.lck").mkdir()
        with self.assertRaisesRegex(ValueError, r"VM\.lck.*--offline-copy"):
            self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_offline_copy_preserves_locks(self):
        lock_dir = self.folder / "VM.lck"
        lock_dir.mkdir()
        marker = self.folder / "test.vmdk.LCK"
        marker.write_bytes(b"untouched")
        self.invoke("--offline-copy", "--check")
        self.assertFalse(self.calls)
        self.invoke("--offline-copy", "--apply")
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(lock_dir.is_dir())
        self.assertEqual(marker.read_bytes(), b"untouched")

    def split_fixture(self):
        (self.folder / "test.vmx").write_text('vmx.encryptionType = "partial"\n')
        self.disk.unlink()
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "vmdk",
                "-o",
                "subformat=twoGbMaxExtentSparse",
                str(self.disk),
                "4M",
            ],
            check=True,
        )
        self.raw = bytes(4 * 1024 * 1024)

    def test_partial_empty(self):
        self.split_fixture()
        self.invoke("--verify")
        self.assertFalse(self.calls)
        self.invoke("--apply")
        self.assertEqual(len(self.calls), 1)

    def test_external_extent_rejected(self):
        self.split_fixture()
        self.disk.write_text(
            self.disk.read_text().replace('"test-s001.vmdk"', '"../test-s001.vmdk"')
        )
        with self.assertRaisesRegex(ValueError, "Invalid split extent"):
            self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_verify_encrypted(self):
        self.invoke("--verify")
        self.assertFalse(self.calls)

    def encrypted_split_fixture(self, allocated=False):
        config = self.folder / "test.vmx"
        config.write_text(
            config.read_text()
            .replace("cipher=AES-256", "cipher=XTS-AES-256")
            .replace("cipher%3DAES-256", "cipher%3DXTS-AES-256")
        )
        self.assertIn("XTS-AES-256", config.read_text())
        dk = os.urandom(64)
        safe = (
            "(pair/(id,HMAC%2dSHA%2d1,"
            + quote(b64(envelope(DATA, "cipher=XTS-AES-256:key=" + b64(dk))))
            + "))\x00"
        ).encode()
        desc = '# Disk DescriptorFile\nparentCID=ffffffff\ncreateType="twoGbMaxExtentSparse"\n'
        for i in range(1, 4):
            path = self.folder / f"test-s{i:03d}.vmdk"
            extent = bytearray(self.disk.read_bytes())
            extent[512:8192] = bytes(7680)
            if not allocated:
                extent[17 * 512 : 19 * 512] = bytes(1024)
            path.write_bytes(extent)
            desc += f'RW 10 SPARSE "{path.name}"\n'
        desc += 'ddb.encryption.keySafe = "test"\n'
        self.disk.write_bytes(
            b"".join(
                struct.pack("<I", len(v)) + v
                for v in (bytes(24), safe, envelope(dk, desc))
            )
        )
        self.raw = bytes(3 * 10 * 512)

    def test_encrypted_split_empty(self):
        self.encrypted_split_fixture()
        self.invoke("--verify")
        self.assertFalse(self.calls)
        self.invoke("--apply")
        self.assertEqual(len(self.calls), 1)

    def test_encrypted_split_wrong_password(self):
        self.encrypted_split_fixture()
        with self.assertRaisesRegex(ValueError, "password"):
            self.invoke("--verify", passwd="invalid")
        self.assertFalse(self.calls)

    def test_encrypted_split_with_data(self):
        self.encrypted_split_fixture(allocated=True)
        with self.assertRaisesRegex(ValueError, "contains data"):
            self.invoke("--apply")
        self.assertFalse(self.calls)

    def test_default_auto_encrypted_attachments(self):
        self.raw = fixture(
            self.folder,
            attachments='scsi0:2.fileName = "data.vmdk"\nscsi0:0.fileName = "test.vmdk"\nscsi0:1.fileName = "missing.vmdk"\nscsi0:1.present = "FALSE"\n',
        )
        (self.folder / "data.vmdk").write_bytes(self.disk.read_bytes())
        (self.folder / "backup.vmdk").write_bytes(b"ignore")
        with patch.object(vm, "password", return_value=PW) as prompt:
            self.invoke()
            prompt.assert_called_once()
        self.assertEqual(len(self.calls), 1)
        self.assertIn("--sata1", self.calls[0])
        self.assertNotIn("--sata2", self.calls[0])

    def test_boot_order_and_numeric_sort(self):
        for name in ("b", "c"):
            (self.folder / (name + ".vmdk")).touch()
        config = 'scsi0:10.fileName = "b.vmdk"\nscsi0:2.fileName = "c.vmdk"\nsata0:1.fileName = "test.vmdk"\nbios.hddOrder = "scsi0:2,scsi0:10"\n'
        disks = vm.attached_disks(self.folder / "test.vmx", config, None)
        self.assertEqual([x.name for x in disks], ["c.vmdk", "b.vmdk", "test.vmdk"])

    def test_no_partial_import(self):
        fixture(
            self.folder,
            attachments='scsi0:0.fileName = "test.vmdk"\nscsi0:2.fileName = "absent.vmdk"\n',
        )
        with self.assertRaisesRegex(ValueError, "absent"):
            self.invoke()
        self.assertFalse(self.calls)

    def test_password_pipe(self):
        with (
            patch("sys.stdin", io.StringIO(PW + "\n")),
            patch.object(vm.getpass, "getpass", side_effect=AssertionError),
        ):
            self.assertEqual(vm.password(vm.parse([".", "--password-stdin"])), PW)

    def test_extent_selection_denied(self):
        self.split_fixture()
        with self.assertRaisesRegex(ValueError, "extent"):
            self.invoke("--disk", "test-s001.vmdk")
        self.assertFalse(self.calls)
