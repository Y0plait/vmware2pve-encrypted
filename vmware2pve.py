#!/usr/bin/python3 -I
"""Read the encrypted VMX + monolithicSparse variant used by VirtualMachines-On-Mac.

Independent implementation of the format described by LouisBrunetLecomte's
dec.py, getkey.py and conv2.py. Only use with trusted, powered-off VM copies.
"""

import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import warnings
import hashlib
import re
import struct
import zlib
from urllib.parse import unquote

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("Install dependency: apt install python3-cryptography")

SECTOR = 512
HEADER = struct.Struct("<4sIIQQQQIQQQB4sH")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def field(text, name):
    match = re.search(r"(?im)^\s*" + re.escape(name) + r'\s*=\s*"([^"]*)"', text)
    require(match, "Missing VMX field: " + name)
    return match[1]


def decode(value):
    return base64.b64decode(unquote(value), validate=True)


def unwrap(key, blob, descriptor=False):
    # The descriptor's length can include alignment bytes. These envelopes
    # carry a 20-byte trailer. Like upstream, we do not authenticate it.
    size = len(blob) - 36
    require(
        len(key) in (16, 32, 64),
        f"Unsupported VMware metadata key length ({len(key)} bytes)",
    )
    require(
        size >= 16 and (descriptor or size % 16 == 0),
        f"Malformed VMware metadata envelope ({len(blob)} bytes)",
    )
    cbc = Cipher(algorithms.AES(key[:32]), modes.CBC(blob[:16])).decryptor()
    clear = cbc.update(blob[16 : 16 + size // 16 * 16]) + cbc.finalize()
    return unquote(clear.decode("latin1"))


def key_field(text):
    match = re.search(r"key=([a-zA-Z0-9+/]+=*)", unquote(text))
    require(match, "Incorrect VMware password or unsupported key format")
    return decode(match[1])


def password_parameters(vmx):
    safe = unquote(field(vmx, "encryption.keySafe"))
    match = re.search(
        r"phrase/.*?/pass2key=([^:]+):cipher=([^:]+):rounds=(\d+):"
        r"salt=([^,]+),([^,]+),([^)]+)\)\)",
        safe,
    )
    require(match, "Expected a VMware password keySafe")
    kdf, cipher, rounds, salt, mac, wrapped = match.groups()

    def normalize(name):
        return name.lower().replace("-", "")

    require(
        normalize(kdf) == "pbkdf2hmacsha1"
        # VMware can label the key XTS while wrapping it in a CBC envelope.
        and normalize(cipher) in {"aes256", "xtsaes256"}
        and normalize(mac) == "hmacsha1"
        and 0 < int(rounds) <= 100_000_000,
        "Unsupported VMX password parameters",
    )
    return int(rounds), decode(salt), decode(wrapped)


def unlock(vmx, password):
    rounds, salt, wrapped = password_parameters(vmx)
    wrapping = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, rounds, 32)
    master = key_field(unwrap(wrapping, wrapped))
    config = unwrap(master, decode(field(vmx, "encryption.data")))
    match = re.search(r'(?im)\bdataFileKey\s*=\s*"([^"]+)"', config)
    require(match, "Missing VMX dataFileKey; verify password and encryption type")
    efi = re.search(r'(?im)^\s*firmware\s*=\s*"efi"', config + "\n" + vmx)
    return key_field(match[1]), "ovmf" if efi else "seabios", config


def read_at(stream, offset, length):
    stream.seek(offset)
    data = stream.read(length)
    require(len(data) == length, "Truncated VMDK")
    return data


def descriptor_key(header, vm_key):
    envelope = re.search(rb"HMAC(?:%2[dD]|-)SHA(?:%2[dD]|-)1,([^)]+)\)", header)
    require(envelope, "No supported VMware disk keySafe")
    return key_field(unwrap(vm_key, decode(envelope[1].decode("ascii"))))


def disk_key(header, vm_key):
    wrapping = descriptor_key(header, vm_key)
    end = header.find(b"))", 0x220)
    require(end >= 0, "Invalid disk keySafe")
    for pos in range(end + 2, min(end + 18, len(header) - 3)):
        (size,) = struct.unpack_from("<I", header, pos)
        if not (52 <= size < 4000 and pos + 4 + size <= len(header)):
            continue
        desc = unwrap(wrapping, header[pos + 4 : pos + 4 + size], True)
        if "Descriptor" in desc:
            break
    else:
        raise ValueError("Cannot decrypt embedded VMDK descriptor")
    require(
        re.search(r'(?im)^createType\s*=\s*"monolithicSparse"', desc)
        and not re.search(r"(?im)^parentFileNameHint\s*=", desc)
        and not re.search(r"(?im)^parentCID\s*=\s*(?!ffffffff\b)\S+", desc),
        "Only standalone monolithicSparse disks supported; consolidate snapshots first",
    )
    inner = re.search(r"HMAC-SHA-1,([^)]+)\)", desc)
    require(inner, "No wrapped disk key")
    keys = unwrap(vm_key, decode(inner[1]))
    match = re.search(r"(?m)^dataKey1\.key=(.+)", keys)
    require(match, "Missing XTS data key")
    key = key_field(match[1])
    if re.search(r"(?i)\bcipher=AES-128(?:[:\s]|$)", unquote(unquote(match[1]))):
        iv = re.search(r"(?m)^dataKey1\.iv=([^\r\n\x00]+)", keys)
        require(iv, "Missing legacy disk IV")
        return LegacyCBC(key, decode(iv[1].strip()))
    require(len(key) == 64, "Unsupported disk cipher; expected AES-128 or XTS-AES-256")
    return algorithms.AES(key)


def geometry(stream):
    header = read_at(stream, 0, 8192)
    h = HEADER.unpack_from(header)
    capacity, grain, entries, directory = h[3], h[4], h[7], h[9]
    require(
        h[0] == b"KDMV" and h[13] == 0 and not h[2] & 0x10000,
        "Expected uncompressed sparse VMDK",
    )
    require(
        0 < capacity <= 2**32
        and 0 < grain <= 32768
        and 0 < entries <= 65536
        and directory > 0,
        "Unsupported sparse geometry",
    )
    return header, capacity, grain, entries, directory


def allocated(stream, capacity, grain, entries, directory):
    count = (capacity + grain - 1) // grain
    tables = (count + entries - 1) // entries
    require(tables <= 2**20, "Excessive number of grain tables")
    offsets = read_at(stream, directory * SECTOR, tables * 4)
    for i, (table,) in enumerate(struct.iter_unpack("<I", offsets)):
        if not table:
            continue
        size = min(entries, count - i * entries)
        data = read_at(stream, table * SECTOR, size * 4)
        for j, (physical,) in enumerate(struct.iter_unpack("<I", data)):
            if physical > 1:
                yield (i * entries + j) * grain, physical


class LegacyCBC:
    """VMware AES-128 with independent 512-byte CBC sectors."""

    def __init__(self, key, iv):
        require(len(key) == 16 and len(iv) == 16, "Invalid legacy AES key or IV length")
        self.algorithm = algorithms.AES(key)
        self.seed = int.from_bytes(iv, "big")
        self.address_cipher = Cipher(self.algorithm, modes.ECB()).encryptor()

    def read_sector(self, lba, data):
        # The sector address is a big-endian uint64 in the first half of the seed.
        block = (self.seed ^ (lba << 64)).to_bytes(16, "big")
        iv = self.address_cipher.update(block)
        cbc = Cipher(self.algorithm, modes.CBC(iv)).decryptor()
        return cbc.update(data) + cbc.finalize()


def sector(algorithm, lba, data):
    if isinstance(algorithm, LegacyCBC):
        return algorithm.read_sector(lba, data)
    xts = Cipher(algorithm, modes.XTS(lba.to_bytes(16, "little"))).decryptor()
    return xts.update(data) + xts.finalize()


def inspect_disk(source, vm_key, boot):
    with source.open("rb") as stream:
        header, capacity, grain, entries, directory = geometry(stream)
        algorithm = disk_key(header, vm_key)
        if boot:
            first = next(allocated(stream, capacity, grain, entries, directory), None)
            require(first and first[0] == 0, "Boot disk lacks sector zero")
            data = read_at(stream, first[1] * SECTOR, SECTOR)
            require(
                sector(algorithm, 0, data)[510:] == b"\x55\xaa",
                "Missing boot signature; select the boot VMDK first",
            )
        file_size = os.fstat(stream.fileno()).st_size
        staging = 0
        for lba, physical in allocated(stream, capacity, grain, entries, directory):
            sectors = min(grain, capacity - lba)
            require((physical + sectors) * SECTOR <= file_size, "Truncated VMDK")
            staging += sectors * SECTOR
        return capacity * SECTOR, staging


def decrypt(source, dest, vm_key, boot, progress):
    with source.open("rb") as stream, dest.open("xb") as output:
        header, capacity, grain, entries, directory = geometry(stream)
        algorithm = disk_key(header, vm_key)
        output.truncate(capacity * SECTOR)
        last = -1
        for lba, physical in allocated(stream, capacity, grain, entries, directory):
            require(not boot or last != -1 or lba == 0, "Boot disk lacks sector zero")
            sectors = min(grain, capacity - lba)
            encrypted = read_at(stream, physical * SECTOR, sectors * SECTOR)
            require(
                len(zlib.compress(encrypted, 1)) >= len(encrypted) * 0.97,
                f"Possible plaintext or damaged grain at LBA {lba}; refusing mixed disk",
            )
            clear = bytearray()
            for index in range(sectors):
                start = index * SECTOR
                clear.extend(
                    sector(algorithm, lba + index, encrypted[start : start + SECTOR])
                )
            if boot and lba == 0:
                require(
                    clear[510:512] == b"\x55\xaa",
                    "Missing boot signature; check disk and password",
                )
            output.seek(lba * SECTOR)
            output.write(clear)
            percent = (lba + sectors) * 100 // capacity
            if percent // 5 != last // 5:
                require(
                    shutil.disk_usage(dest.parent).free >= 512 * 2**20,
                    "Low staging space",
                )
                progress(percent)
            last = percent
        require(not boot or last >= 0, "Empty boot disk")
        if last != 100:
            progress(100)


def source_vmx(path, offline_copy=False):
    source = path.resolve(strict=True)
    folder = source if source.is_dir() else source.parent
    files = list(folder.iterdir())
    if source.is_dir():
        configs = [p for p in files if p.suffix.lower() == ".vmx"]
        require(len(configs) == 1, "Specify one .vmx path instead of this directory")
        source = configs[0]
    require(
        source.is_file() and source.suffix.lower() == ".vmx",
        "Expected .vmx or VM directory",
    )
    locks = sorted(p.name for p in files if p.name.lower().endswith(".lck"))
    if locks:
        names = ", ".join(map(repr, locks))
        require(
            offline_copy,
            f"VMware lock markers: {names}. Use --offline-copy only for an isolated "
            "copy taken after shutdown, with no active writers.",
        )
        print(
            f"Warning: ignoring copied lock markers without modifying them: {names}",
            file=sys.stderr,
        )
    require(not source.is_symlink(), "Use a VMX file in the VM directory")
    return source


def attached_disks(vmx, config, selected):
    """Select whole disks from the unlocked VMX, not individual extents or leftovers."""
    folder = vmx.parent
    files = list(folder.iterdir())
    disks = [p for p in files if p.suffix.lower() == ".vmdk"]
    require(
        not any(
            re.search(r"-(?:\d{6}|f\d{3}|delta|sesparse|flat)\.vmdk$", p.name, re.I)
            for p in disks
        ),
        "Snapshot or unsupported extent found; consolidate in VMware first",
    )
    if selected:
        disks = [folder / p for p in selected]
    else:
        props = {
            key.lower(): value
            for key, value in re.findall(
                r'(?im)^[ \t]*([\w.:]+)\s*=\s*"([^"\r\n]*)"', config
            )
        }
        attached = {}
        for prop, name in props.items():
            if not prop.endswith(".filename") or not name.lower().endswith(".vmdk"):
                continue
            device = prop.rsplit(".", 1)[0]
            m = re.fullmatch(r"(scsi|sata|nvme|ide)(\d+):(\d+)", device)
            if not m:
                continue
            if (
                props.get(device + ".present", "true").lower() == "false"
                or props.get(device.split(":")[0] + ".present", "true").lower()
                == "false"
            ):
                continue
            name = name.removeprefix(".\\").removeprefix("./")
            require(
                not re.search(r"[/\\:\x00]", name),
                "VMX references an external disk; copy locally and use --disk",
            )
            attached[device] = folder / name
        if attached:
            order = [
                x.strip().lower() for x in props.get("bios.hddorder", "").split(",")
            ]

            def priority(device):
                bus, controller, unit = re.fullmatch(
                    r"([a-z]+)(\d+):(\d+)", device
                ).groups()
                return (
                    order.index(device) if device in order else len(order),
                    int(controller),
                    int(unit),
                    ("scsi", "sata", "nvme", "ide").index(bus),
                )

            disks = [attached[d] for d in sorted(attached, key=priority)]
        else:
            require(
                not any(
                    k.endswith(".filename") and v.lower().endswith(".vmdk")
                    for k, v in props.items()
                ),
                "No active VMware disk attachments; specify --disk explicitly",
            )
            disks = [
                p for p in disks if not re.search(r"-s\d{3,}\.vmdk$", p.name, re.I)
            ]
            require(
                len(disks) == 1 and sum(p.suffix.lower() == ".vmx" for p in files) == 1,
                "No VMX disk list; expected one VMDK or explicit --disk arguments",
            )
    require(
        1 <= len(disks) <= 37 and len(set(disks)) == len(disks),
        "Select 1–37 distinct disks",
    )
    for p in disks:
        require(
            p.parent == folder
            and p.is_file()
            and not p.is_symlink()
            and p.suffix.lower() == ".vmdk"
            and not re.search(r"-s\d{3,}\.vmdk$", p.name, re.I),
            f"Expected a local VMDK descriptor, not a missing file, symlink or extent: {p.name!r}",
        )
    return disks


def disk_slot(index):
    return f"sata{index}" if index < 6 else f"scsi{index - 6}"


def password(args):
    if args.password_stdin:
        require(
            not sys.stdin.isatty(),
            "Use a protected pipe for --password-stdin or omit this option",
        )
        value = sys.stdin.readline()
        require(value, "Missing password on stdin")
        return value.rstrip("\r\n")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass("VMware encryption password: ")


def capture(*cmd):
    return subprocess.check_output(cmd, text=True, stdin=subprocess.DEVNULL).strip()


def free_id(requested):
    args = ["--vmid", str(requested)] if requested is not None else []
    result = int(
        json.loads(
            capture("pvesh", "get", "/cluster/nextid", *args, "--output-format", "json")
        )
    )
    require(
        100 <= result <= 999999999 and (requested is None or requested == result),
        "Unexpected VM ID from pvesh",
    )
    return result


def preflight(args):
    require(os.geteuid() == 0, "Run as root on the Proxmox node")
    for cmd in ("pvesh", "pvesm", "qm", "qemu-img"):
        require(shutil.which(cmd), f"Missing {cmd}; run on Proxmox VE")
    require(
        re.fullmatch(r"[a-zA-Z][a-zA-Z0-9._-]*", args.storage), "Invalid storage ID"
    )
    require(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", args.name),
        "Use a VM name with letters, digits and internal hyphens (max 63)",
    )
    require(
        1 <= args.cores <= 128 and 256 <= args.memory <= 4194304,
        "Check --cores (1–128) and --memory (256–4194304 MiB)",
    )
    require(args.vmid is None or 100 <= args.vmid <= 999999999, "Invalid VM ID")
    args.work_dir = args.work_dir.resolve(strict=True)
    require(
        args.work_dir.is_dir()
        and re.fullmatch(r"/[A-Za-z0-9_./-]*", str(args.work_dir)),
        "Use a staging directory without spaces, commas or special characters",
    )
    status = capture(
        "pvesm", "status", "--content", "images", "--storage", args.storage
    )
    require(
        any(
            len(row) >= 3 and row[0] == args.storage and row[2] == "active"
            for row in map(str.split, status.splitlines())
        ),
        "Storage not active or not enabled for VM images",
    )
    print(status)
    return free_id(args.vmid)


def create(args, vmid, bios, images):
    cmd = [
        "qm",
        "create",
        str(vmid),
        "--name",
        args.name,
        "--memory",
        str(args.memory),
        "--cores",
        str(args.cores),
        "--bios",
        bios,
        "--boot",
        "order=sata0",
    ]
    if bios == "ovmf":
        cmd.extend(
            [
                "--machine",
                "q35",
                "--efidisk0",
                f"{args.storage}:1,efitype=4m,pre-enrolled-keys=0",
            ]
        )
    if len(images) > 6:
        cmd.extend(["--scsihw", "virtio-scsi-single"])
    for index, image in enumerate(images):
        cmd.extend([f"--{disk_slot(index)}", f"{args.storage}:0,import-from={image}"])
    free_id(vmid)
    print(f"Creating VM {vmid} and importing {len(images)} disk(s)…", flush=True)
    try:
        subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL)
        config = capture("qm", "config", str(vmid))
        for index in range(len(images)):
            require(
                re.search(
                    rf"(?m)^{disk_slot(index)}:\s*(?:file=)?{re.escape(args.storage)}:",
                    config,
                ),
                f"Could not verify {disk_slot(index)}",
            )
        require(
            capture("qm", "status", str(vmid)) == "status: stopped",
            "Unexpected VM state",
        )
    except (Exception, KeyboardInterrupt):
        print(
            f"Inspect VM {vmid} and storage before retrying. No automatic VM deletion.",
            file=sys.stderr,
        )
        raise


def encrypted_split(disk):
    with disk.open("rb") as stream:
        return stream.read(4) != b"KDMV"


def empty_split_size(disk, vm_key):
    # External encrypted descriptor: three length-prefixed fields. The
    # keySafe length includes a trailing NUL. No sector key is needed when
    # every grain is unallocated, but the VM and descriptor must unlock.
    require(0 < disk.stat().st_size <= 2**20, "Invalid external descriptor size")
    with disk.open("rb") as stream:

        def block():
            (size,) = struct.unpack("<I", read_at(stream, stream.tell(), 4))
            require(0 < size <= 2**20, "Invalid encrypted descriptor field")
            return read_at(stream, stream.tell(), size)

        block()
        wrapping = descriptor_key(block(), vm_key)
        blob = block()
        require(not stream.read(1), "Unexpected trailing VMDK metadata")
    desc = unwrap(wrapping, blob, True)
    require("Descriptor" in desc, "Failed to unlock external disk descriptor")
    desc = desc.split("\x00", 1)[0].rstrip("".join(chr(i) for i in range(1, 33)))
    size, used = inspect_split(disk, desc)
    require(
        used == 0,
        "Encrypted split disk contains data; nonempty encrypted split disks are not supported",
    )
    return size


def inspect_split(disk, decrypted=None):
    require(disk.stat().st_size <= 2**20, "Expected a small split VMDK descriptor")
    desc = disk.read_text("latin1") if decrypted is None else decrypted
    require(
        re.search(r'(?im)^createType\s*=\s*"twoGbMaxExtentSparse"\s*$', desc)
        and re.search(r"(?im)^parentCID\s*=\s*ffffffff\s*$", desc)
        and not re.search(r"(?im)parentFileNameHint", desc)
        and (decrypted is not None or not re.search(r"(?im)keySafe|encrypt", desc)),
        "Expected a standalone twoGbMaxExtentSparse descriptor",
    )
    size = 0
    used = 0
    for line in desc.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if re.fullmatch(r"[\w.]+\s*=\s*[^\x00\r\n]*", line):
            continue
        match = re.fullmatch(
            r'RW\s+(\d+)\s+SPARSE\s+"([^/\\:\x00"]+-s\d{3,}\.vmdk)"', line, re.I
        )
        require(match, "Invalid split extent or path")
        extent = disk.parent / match[2]
        require(
            not extent.is_symlink() and extent.is_file(),
            "Missing or linked VMDK extent",
        )
        with extent.open("rb") as stream:
            header, capacity, grain, entries, directory = geometry(stream)
            require(
                capacity == int(match[1])
                and b"keySafe" not in header
                and b"HMAC" not in header,
                "Unexpected or encrypted split extent",
            )
            for lba, physical in allocated(stream, capacity, grain, entries, directory):
                used += min(grain, capacity - lba) * SECTOR
        size += capacity * SECTOR
    require(size > 0, "No split extents")
    if decrypted is not None:
        return size, used
    info = json.loads(
        capture("qemu-img", "info", "-f", "vmdk", "--output=json", str(disk))
    )
    require(
        info.get("virtual-size") == size
        and not info.get("backing-filename")
        and not info.get("encrypted"),
        "Unexpected VMDK layout",
    )
    return size, used


def convert_split(source, raw):
    subprocess.run(
        ["qemu-img", "convert", "-f", "vmdk", "-O", "raw", str(source), str(raw)],
        check=True,
    )
    subprocess.run(
        ["qemu-img", "compare", "-f", "vmdk", "-F", "raw", str(source), str(raw)],
        check=True,
    )


def migrate(args):
    vmx = source_vmx(args.source, args.offline_copy)
    vmid = preflight(args)
    config = vmx.read_text(encoding="latin1")
    split = bool(re.search(r'(?im)^\s*vmx\.encryptionType\s*=\s*"partial"', config))
    if split:
        print(
            "Partial VM encryption: checking plain split disks only. No vTPM or secret state imported."
        )
        detected = (
            "ovmf" if re.search(r'(?im)^\s*firmware\s*=\s*"efi"', config) else "seabios"
        )
    else:
        password_parameters(config)
        key, detected, unlocked = unlock(config, password(args))
        config += "\n" + unlocked
    disks = attached_disks(vmx, config, args.disk)
    bios = detected if args.bios == "auto" else args.bios
    print(
        f"VM {vmid} ({args.name}), {bios}, {args.cores} cores, {args.memory} MiB, no NIC"
    )
    estimate = 0
    empty_sizes = {}
    for index, disk in enumerate(disks):
        if split:
            size, staging = inspect_split(disk)
        elif encrypted_split(disk):
            size = empty_split_size(disk, key)
            staging = 0
            empty_sizes[disk] = size
            print("VMX and split descriptor unlocked. No allocated data grains.")
        else:
            try:
                size, staging = inspect_disk(disk, key, index == 0)
            except ValueError as exc:
                raise ValueError(f"{disk.name}: {exc}") from exc
        estimate += staging
        print(f"{disk_slot(index)}: {disk.name} ({size / 2**30:.2f} GiB virtual)")
    free = shutil.disk_usage(args.work_dir).free
    print(
        f"Staging: {args.work_dir} (~{estimate / 2**30:.2f} GiB needed, {free / 2**30:.1f} GiB free)"
    )
    require(
        free >= estimate + max(2**30, estimate // 10),
        "Insufficient staging space including safety margin; select --work-dir on a larger filesystem",
    )
    if args.check:
        print(
            "Checks passed. No files written or VM created. Use --verify to stage only or omit --check to import."
        )
        return
    with tempfile.TemporaryDirectory(prefix="vmware2pve-", dir=args.work_dir) as tmp:
        print(f"Temporary plaintext directory: {tmp}", flush=True)
        images = []
        for index, disk in enumerate(disks):
            raw = Path(tmp) / f"disk{index}.raw"
            if disk in empty_sizes:
                require(
                    empty_split_size(disk, key) == empty_sizes[disk],
                    "Disk changed during staging",
                )
                with raw.open("xb") as empty:
                    empty.truncate(empty_sizes[disk])
            elif split:
                print(f"Converting and comparing {disk.name}…", flush=True)
                convert_split(disk, raw)
            else:
                print(f"Decrypting {disk.name}…", flush=True)
                decrypt(
                    disk,
                    raw,
                    key,
                    index == 0,
                    lambda pct: print(
                        f"\rVirtual disk position: {pct}%", end="", flush=True
                    ),
                )
                print()
            info = json.loads(capture("qemu-img", "info", "--output=json", str(raw)))
            require(
                info.get("format") == "raw"
                and info.get("virtual-size") == raw.stat().st_size,
                "Unexpected QEMU image format or size; import cancelled",
            )
            images.append(raw)
        if args.verify:
            print("Staging verified. No VM created.")
            return
        create(args, vmid, bios, images)
    print(
        f"Verified VM {vmid}: stopped, {len(images)} disk(s) attached. Review before starting."
    )


def parse(argv=None):
    parser = argparse.ArgumentParser(
        description="Decrypt all attached VMware disks and import a new stopped VM by default."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="inspect metadata only; do not stage or import",
    )
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password line from a trusted pipe instead of prompting",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help="stage and check disks, then clean up without creating a VM",
    )
    parser.add_argument("source", type=Path, help="directory or .vmx file on this node")
    parser.add_argument(
        "--offline-copy",
        action="store_true",
        help="confirm isolated copy made after shutdown with no writers; ignore .lck markers",
    )
    parser.add_argument(
        "--disk",
        action="append",
        help="VMDK filename relative to VMX; repeat, boot first",
    )
    parser.add_argument(
        "--storage", default="local-zfs", help="target storage ID (default: local-zfs)"
    )
    parser.add_argument(
        "--vmid", type=int, help="unused VM ID (default: next available)"
    )
    parser.add_argument("--name", default="vmware-import")
    parser.add_argument("--cores", type=int, default=2)
    parser.add_argument("--memory", type=int, default=4096, help="MiB")
    parser.add_argument("--bios", choices=["auto", "seabios", "ovmf"], default="auto")
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path("/var/tmp"),
        help="private raw staging parent",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="explicitly request the default import behavior",
    )
    return parser.parse_args(argv)


def interrupt(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        migrate(parse())
    except KeyboardInterrupt:
        sys.exit("Interrupted. Check staging and VM state.")
    except (
        OSError,
        EOFError,
        ValueError,
        getpass.GetPassWarning,
        subprocess.CalledProcessError,
    ) as error:
        sys.exit(f"Stopped: {error}")
