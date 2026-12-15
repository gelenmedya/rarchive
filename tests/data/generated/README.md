Encrypted RAR 5 archives built by the `rars` crate (password `şifre 123`) and checked
against the official UnRAR when generated; `src/` holds the original files.
- `enc-files.rar`: per-file encryption, names visible, not solid
- `enc-solid-headers.rar`: solid, file names (headers) encrypted too

`many-blocks.rar` is from WinRAR 7.12: solid, a short text and then one file (4,000,000 bytes of a 16-bit stereo ramp) in
245 blocks.
