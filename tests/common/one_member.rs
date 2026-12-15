//! Sinks that want only some of the members.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// What a sink was told of each member: its name, its data, and whether its end came.
pub type Log = Vec<(String, Vec<u8>, bool)>;

struct Pick<'a> {
    want: &'a (dyn Fn(&str) -> bool + Sync),
    log: Log,
    all: &'a Mutex<Log>,
}

impl rarchive::Sink for Pick<'_> {
    fn begin(&mut self, e: &rarchive::Entry) -> std::io::Result<bool> {
        self.log.push((e.name.clone(), Vec::new(), false));
        Ok(!e.is_dir && (self.want)(&e.name))
    }
    fn data(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.log.last_mut().unwrap().1.extend_from_slice(b);
        Ok(())
    }
    fn end(&mut self, e: &rarchive::Entry) -> std::io::Result<()> {
        let last = self.log.last_mut().unwrap();
        assert_eq!(last.0, e.name);
        last.2 = true;
        Ok(())
    }
}

impl Drop for Pick<'_> {
    fn drop(&mut self) {
        self.all.lock().unwrap().append(&mut self.log);
    }
}

pub fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)
}

/// `threads` 0: in archive order.
pub fn extract(a: &rarchive::Archive, threads: usize, want: &(dyn Fn(&str) -> bool + Sync)) -> rarchive::Result<Log> {
    let all = Mutex::new(Log::new());
    let sink = || Pick { want, log: Log::new(), all: &all };
    if threads == 0 { a.extract(&mut sink())? } else { a.extract_parallel(threads, sink)? }
    Ok(all.into_inner().unwrap())
}

/// Each member on its own, the first with the last, and none: the sink is still asked about every
/// member once, in order, and the wanted ones come out as in a full extraction.
pub fn check() {
    for (name, password) in [
        ("generated/enc-files.rar", Some("şifre 123")),
        ("generated/enc-solid-headers.rar", Some("şifre 123")),
        ("rar4/lz.rar", None),
        ("rar4/lz-solid.rar", None),
        ("7z/lzma2.7z", None),
        ("7z/nonsolid.7z", None),
        ("7z/pieces.7z", None),
    ] {
        let a = rarchive::Archive::open_with_password(data(name), password).unwrap_or_else(|e| panic!("{name}: {e}"));
        let full = extract(&a, 0, &|_| true).unwrap();
        let files: Vec<&str> = a.entries().iter().filter(|e| !e.is_dir).map(|e| e.name.as_str()).collect();
        let mut sets: Vec<Vec<&str>> = files.iter().map(|f| vec![*f]).collect();
        sets.push(vec![files[0], files[files.len() - 1]]);
        sets.push(Vec::new());
        for set in sets {
            let mut want = full.clone();
            for (e, w) in a.entries().iter().zip(&mut want) {
                assert_eq!(e.name, w.0);
                if !e.is_dir && !set.contains(&w.0.as_str()) {
                    (w.1, w.2) = (Vec::new(), false);
                }
            }
            let got = extract(&a, 0, &|n| set.contains(&n)).unwrap_or_else(|e| panic!("{name} {set:?}: {e}"));
            assert!(got == want, "{name} {set:?}");
            let mut got = extract(&a, 3, &|n| set.contains(&n)).unwrap_or_else(|e| panic!("{name} {set:?}: {e}"));
            got.sort();
            want.sort();
            assert!(got == want, "{name} {set:?}, in parallel");
        }
    }
}

/// Wants one member, and cancels while the ones in front of it are decoded.
struct Cancel(&'static str);

impl rarchive::Sink for Cancel {
    fn begin(&mut self, e: &rarchive::Entry) -> std::io::Result<bool> {
        Ok(e.name == self.0)
    }
    fn data(&mut self, b: &[u8]) -> std::io::Result<()> {
        if b.is_empty() { Err(std::io::Error::other("cancelled")) } else { Ok(()) }
    }
    fn end(&mut self, _: &rarchive::Entry) -> std::io::Result<()> {
        Ok(())
    }
}

/// A sink can stop a solid archive before its member's turn.
pub fn check_cancel() {
    for (name, password, member) in [
        ("generated/enc-solid-headers.rar", Some("şifre 123"), "klasör/b.bin"),
        ("rar4/lz-solid.rar", None, "kayıt.bin"),
        ("7z/lzma2.7z", None, "metin.txt"),
        ("7z/pieces.7z", None, "metin.txt"),
    ] {
        let a = rarchive::Archive::open_with_password(data(name), password).unwrap();
        assert!(a.entries().iter().any(|e| e.name == member), "{name}");
        let r = a.extract_parallel(3, || Cancel(member));
        assert!(r.is_err_and(|e| e.to_string().contains("cancelled")), "{name}");
    }
}
