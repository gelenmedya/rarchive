//! Many small members between a few big ones, extracted in parallel: the workers take the small
//! ones several at a time, and every member has to arrive, once.
use std::sync::Mutex;

struct Collect<'a>(&'a Mutex<Vec<(String, Vec<u8>)>>, Vec<u8>);
impl rarchive::Sink for Collect<'_> {
    fn begin(&mut self, _: &rarchive::Entry) -> std::io::Result<bool> {
        self.1.clear();
        Ok(true)
    }
    fn data(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.1.extend_from_slice(b);
        Ok(())
    }
    fn end(&mut self, e: &rarchive::Entry) -> std::io::Result<()> {
        self.0.lock().unwrap().push((e.name.clone(), self.1.clone()));
        Ok(())
    }
}

/// A ZIP with every member stored.
fn zip(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let (mut out, mut dir) = (Vec::new(), Vec::new());
    for (name, data) in members {
        let (at, size) = (out.len() as u32, (data.len() as u32).to_le_bytes());
        // version, flags, method, time; CRC32, sizes; name and extra field lengths
        let mut head = vec![20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        head.extend([crc32fast::hash(data).to_le_bytes(), size, size].concat());
        head.extend([name.len() as u8, 0, 0, 0]);
        out.extend([b"PK\x03\x04", &head[..], name.as_bytes(), data].concat());
        // (version made by; comment length, disk, attributes)
        dir.extend([b"PK\x01\x02\x14\x00", &head[..], &[0; 10], &at.to_le_bytes(), name.as_bytes()].concat());
    }
    let n = (members.len() as u16).to_le_bytes();
    let (at, len) = ((out.len() as u32).to_le_bytes(), (dir.len() as u32).to_le_bytes());
    out.extend(dir);
    out.extend([b"PK\x05\x06\0\0\0\0", &n[..], &n, &len, &at, &[0; 2]].concat());
    out
}

#[test]
fn every_member_arrives_once() {
    let member = |i: usize| {
        let size = if i % 400 == 7 { 300_000 + i * 100 } else { i * 37 % 5_000 };
        (format!("{i:04}.bin"), (0..size).map(|k| (k * 31 + i) as u8).collect())
    };
    let members: Vec<(String, Vec<u8>)> = (0..1_500).map(member).collect();
    let path = std::env::temp_dir().join(format!("rarchive-many-{}.zip", std::process::id()));
    std::fs::write(&path, zip(&members)).unwrap();
    let a = rarchive::Archive::open(&path).unwrap();
    for threads in [1, 3, 16] {
        let got = Mutex::new(Vec::new());
        a.extract_parallel(threads, || Collect(&got, Vec::new())).unwrap();
        let mut got = got.into_inner().unwrap();
        got.sort();
        assert!(got == members, "{threads} threads: {} members of {}", got.len(), members.len());
    }
    let _ = std::fs::remove_file(&path);
}
