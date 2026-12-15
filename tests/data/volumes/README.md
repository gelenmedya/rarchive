Multi-volume RAR 5 sets built by the `rars` crate (64 KB volumes) and checked against the
official UnRAR when generated; `src/` holds the original files.
- `vol.partN.rar`: new-style names, not solid
- `vol-solid.rar`, `.r00`, `.r01`: old-style names, solid
- `vol-enc.partN.rar`: solid, encrypted names and data, password `parça şifresi`

Built by WinRAR 7.12 (`Rar.exe -v64k -p`) with the same password and the names not encrypted;
only the last part of a split file says that its checksum is mixed with the password:
- `vol-pw.partN.rar`: not solid, CRC32
- `vol-pw-b2.partN.rar`: solid, BLAKE2sp (`-htb`)
