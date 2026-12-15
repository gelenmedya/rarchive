//! An error while the block-parallel decoder runs (a full disk, a cancel, a damaged member): the
//! call has to come back with it (forced on with a zero size threshold, in its own single-test
//! binary so the setting can't race other tests).
use std::path::Path;
use std::time::Duration;

/// Takes this many bytes, then fails; `None` fails before the first one.
struct Full(Option<usize>);

fn full() -> std::io::Error {
    std::io::Error::other("disk full")
}

impl rarchive::Sink for Full {
    fn begin(&mut self, _: &rarchive::Entry) -> std::io::Result<bool> {
        self.0.map(|_| true).ok_or_else(full)
    }
    fn data(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0 = Some(self.0.and_then(|room| room.checked_sub(b.len())).ok_or_else(full)?);
        Ok(())
    }
    fn end(&mut self, _: &rarchive::Entry) -> std::io::Result<()> {
        Ok(())
    }
}

/// The error of extracting `path` into a sink with this much room.
fn error_of(path: &Path, room: Option<usize>) -> rarchive::Error {
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.to_path_buf();
    std::thread::spawn(move || {
        let a = rarchive::Archive::open(p).unwrap();
        let _ = tx.send(a.extract_parallel(2, || Full(room)));
    });
    let r = rx.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| panic!("room for {room:?}: extraction hangs"));
    r.unwrap_err()
}

#[test]
fn an_error_stops_the_decoder() {
    // SAFETY: set before any archive is opened, in a single-test binary
    unsafe { std::env::set_var("RARCHIVE_PIPE_MIN", "0") };
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/generated/many-blocks.rar");
    for room in [None, Some(0), Some(1_000_000), Some(3_000_000)].into_iter().cycle().take(40) {
        assert!(error_of(&p, room).to_string().contains("disk full"), "room for {room:?}");
    }
    // one wrong byte in the short first member, with nearly all blocks still to come
    let mut b = std::fs::read(&p).unwrap();
    b[130] ^= 1;
    let damaged = std::env::temp_dir().join(format!("rarchive-damaged-{}.rar", std::process::id()));
    std::fs::write(&damaged, b).unwrap();
    for _ in 0..10 {
        let e = error_of(&damaged, Some(usize::MAX));
        assert!(matches!(&e, rarchive::Error::BadChecksum(n) if n == "a.txt"), "{e}");
    }
    let _ = std::fs::remove_file(&damaged);
}
