//! What a RAR 5 link points to: written by hand here (7-Zip reads these archives the same way).
use rarchive::{Archive, LinkKind};

fn vint(mut n: u64) -> Vec<u8> {
    let mut o = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        o.push(if n == 0 { b } else { b | 0x80 });
        if n == 0 {
            return o;
        }
    }
}

fn block(body: &[u8]) -> Vec<u8> {
    let sized = [vint(body.len() as u64), body.to_vec()].concat();
    [crc32fast::hash(&sized).to_le_bytes().to_vec(), sized].concat()
}

/// A member without data, with this redirection record.
fn link(name: &str, record: &[u8]) -> Vec<u8> {
    let record = [vint(5), record.to_vec()].concat();
    let extra = [vint(record.len() as u64), record].concat();
    let mut b = [vint(2), vint(1), vint(extra.len() as u64)].concat(); // file header, extra area
    for n in [0, 0, 0o120777, 0, 1, name.len() as u64] {
        b.extend(vint(n)); // file flags, size, mode, compression, Unix, name
    }
    b.extend_from_slice(name.as_bytes());
    b.extend(extra);
    block(&b)
}

fn to(kind: u64, target: &[u8]) -> Vec<u8> {
    [vint(kind), vint(0), vint(target.len() as u64), target.to_vec()].concat()
}

fn open(tag: &str, members: &[Vec<u8>]) -> Archive {
    let path = std::env::temp_dir().join(format!("rarchive-links-{tag}-{}.rar", std::process::id()));
    let head = [b"Rar!\x1a\x07\x01\x00".to_vec(), block(&[1, 0, 0])].concat();
    std::fs::write(&path, [head, members.concat(), block(&[5, 0, 0])].concat()).unwrap();
    let a = Archive::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    a
}

#[test]
fn a_rar_5_link_says_where_it_points() {
    let long = "a/".repeat(300);
    let kinds = [
        (1, LinkKind::UnixSymlink, "Versions/Current/Lib"),
        (1, LinkKind::UnixSymlink, long.as_str()),
        (2, LinkKind::WindowsSymlink, "..\\çalışma"),
        (3, LinkKind::Junction, "\\??\\C:\\x"),
        (4, LinkKind::HardLink, "app/run.sh"),
        (5, LinkKind::FileCopy, "app/run.sh"),
    ];
    let a = open("kinds", &kinds.map(|(n, _, target)| link("app/link", &to(n, target.as_bytes()))));
    assert_eq!(a.entries().len(), kinds.len());
    for (e, (_, kind, target)) in a.entries().iter().zip(kinds) {
        let l = e.link.as_ref().expect("a target");
        assert!(e.is_link && e.name == "app/link");
        assert_eq!((l.kind, l.target.as_str()), (kind, target));
    }
}

/// A damaged record is still a link, one that points nowhere, and the members after it are read.
#[test]
fn a_damaged_link_record_has_no_target() {
    let mut cut = to(1, b"run.sh");
    cut.pop();
    let huge = [vint(1), vint(0), vint(u64::MAX)].concat();
    let bad = [cut, huge, vec![1], vec![1, 0], to(9, b"x"), to(1, b"\xff\xfe"), Vec::new()];
    let mut members: Vec<_> = bad.iter().map(|r| link("bad", r)).collect();
    members.push(link("good", &to(1, b"run.sh")));
    let a = open("damaged", &members);
    let (good, bad) = a.entries().split_last().unwrap();
    assert_eq!(bad.len(), 7);
    assert!(bad.iter().all(|e| e.is_link && e.link.is_none()));
    assert_eq!(good.link.as_ref().unwrap().target, "run.sh");
}
