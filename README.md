# vmware2pve

Run **on the Proxmox VE node**, as root, against a trusted offline copy. Only
vmware2pve.py is needed. No web service, Mac, SSH, VMware installation, pip or
upstream checkout required. Targets PVE 8/9 with qm's import-from option.

## Run

**Default action: import.** Point the script at one VM folder or VMX.
It creates a stopped VM, using local-zfs and the next free VM ID by default.
Use --storage to override the destination. Examples:

    apt install python3-cryptography
    pvesm status --content images
    python3 -I vmware2pve.py /mnt/incoming/lab --name lab --check
    python3 -I vmware2pve.py /mnt/incoming/lab --name lab --verify
    python3 -I vmware2pve.py /mnt/incoming/lab --name lab

--check inspects metadata; --verify also stages all disks, without creating
a VM. Omit both to import. --apply is retained for compatibility. Repeating
an import creates another VM unless you pin --vmid. For unattended imports
use --password-stdin with one UTF-8 line piped from a trusted secret manager.
Never put the password in arguments, environment variables or scripts.

If the script reports VMware lock markers, confirm the source was shut down
before copying and nothing can write to this isolated copy. Only then add
--offline-copy to the command. This leaves .lck files and directories intact.
If the VM was running or suspended when copied, make a fresh copy after a
full shutdown. Ignoring markers cannot repair an inconsistent copy.

One VM per invocation. You can supply a specific .vmx instead of a folder.
The importer selects the active VMDKs referenced by the decrypted VMX.
It honors bios.hddOrder when provided, then uses controller and unit order.
It excludes loose backups, disabled devices and individual split extents.
If the VMX lists no disks, automatic fallback requires one unambiguous disk.
Use --disk repeatedly to override the selection and order, boot disk first.
All chosen disks must stage successfully before qm create runs.

    /usr/bin/python3 -I vmware2pve.py "/mnt/incoming/My VM/test.vmx" \
      --disk "System.vmdk" --disk "Data.vmdk" --vmid 230 --name lab \
      --cores 4 --memory 8192 --storage local-lvm --work-dir /mnt/scratch --apply

- Enter the **VMware encryption password**, not the guest login. The tool does
  not save passwords or keys to files, arguments or environment variables.
- Checks include VM ID availability, active image storage, disk keys, boot
  signature, grain bounds and estimated staging space. This is not a full
  integrity test. Both --verify and --apply stage all disks. --verify removes staging without creating a VM.
- Default staging: /var/tmp. Use a trusted sparse-capable filesystem. Budget
  space for all allocated grains plus at least 1 GiB or 10% extra, whichever
  is larger. Check target capacity separately, especially when staging and
  destination share storage. Thick volumes may need the full virtual sizes.
- Temporary raw images are **plaintext** inside a mode-0700 directory. Normal
  exits and handled failures remove them, not securely erase them. After a
  crash inspect the printed vmware2pve-* directory. Use encrypted storage for
  confidentiality. Imported volumes no longer have VMware encryption.
- Creates one new stopped VM using qm create with SATA import-from. Does not
  edit the source disks, overwrite a VM, start a guest, or add a NIC. Check
  qm config VMID before first boot. Add networking manually after review.
  BIOS defaults to SeaBIOS unless firmware="efi" is detected. Override with
  --bios ovmf or --bios seabios. OVMF gets new EFI variables without enrolled
  keys. Boot entries, drivers or network configuration may need repairs.
- On import failure inspect the VM ID and storage for partial volumes before
  retrying. The script never destroys VMs or deletes destination volumes.

## Scope

Independent reader based on the layout used by
[VirtualMachines-On-Mac](https://github.com/LouisBrunetLecomte/VirtualMachines-On-Mac/tree/7744a567502d284db6885667533f233a7086ac2b/scripts)
(dec.py, getkey.py, conv2.py). Uses [qm](https://pve.proxmox.com/pve-docs/qm.1.html)
for native imports.

For VMware partial encryption with plain twoGbMaxExtentSparse disks, supply
the descriptor, not individual -s001.vmdk extents. QEMU converts and compares
the disk without opening VMware secrets. No VMware password is needed for
these plain disks. Empty disks are allowed. To test conversion only:

    /usr/bin/python3 -I vmware2pve.py /root/test-vm --storage local-zfs --offline-copy --verify

Fully encrypted target: password-protected VMX, standalone fully encrypted
monolithicSparse XTS-AES-256 VMDKs, 512-byte sectors, x86 guests and at most
37 disks per VM. The first six use SATA. Additional disks use VirtIO SCSI and require guest drivers. VMX keySafe labels AES-256 and XTS-AES-256 are accepted. For encrypted
twoGbMaxExtentSparse disks, only empty disks are supported: the password
unlocks the VMX and descriptor, and every extent must have zero allocated
grains. This tests metadata decryption, not encrypted data sectors.
No snapshot chains, nonempty encrypted split extents, compressed images,
vTPM migration, guest BitLocker/LUKS decryption or password recovery.
Consolidate in VMware first if needed. Keep recovery keys and backups.
Like upstream, the reader does not authenticate VMware envelope MACs.
The compressibility heuristic rejects suspicious grains instead of guessing
a plaintext boundary. It cannot detect all damage or mixed encryption.
Only process trusted files. Verify guest data before retiring the originals.

## Tests

With Python cryptography installed and qemu-img on PATH, run:

    python3 -m unittest -v

Synthetic fixtures exercise the key chain, non-contiguous grains, holes, both
firmware modes, checks and failures. qemu-img is real. Proxmox commands are
mocked. Separately, --verify passed on PVE 9.2 with an empty 8 GiB split VMDK. No live VM creation or real fully encrypted VMware disk was tested.
