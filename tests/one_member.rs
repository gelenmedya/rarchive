//! Taking single members out of an archive.
#[path = "common/one_member.rs"]
mod one_member;

#[test]
fn only_the_wanted_members_come_out() {
    one_member::check();
    one_member::check_cancel();
}

/// The last member is damaged: the ones in front of it still come out, as decoding stops there.
#[test]
fn nothing_after_the_last_wanted_member_is_decoded() {
    let dir = std::env::temp_dir().join(format!("rarchive-one-member-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, password) in
        [("generated/enc-solid-headers.rar", Some("şifre 123")), ("rar4/lz-solid.rar", None), ("7z/lzma2.7z", None), ("7z/nonsolid.7z", None)]
    {
        let good = std::fs::read(one_member::data(name)).unwrap();
        let p = dir.join(name.replace('/', "-"));
        let all = |a: &rarchive::Archive| one_member::extract(a, 0, &|_| true);
        // the last byte that can be wrong without the headers noticing
        let a = (0..good.len()).rev().step_by(16).find_map(|at| {
            let mut b = good.clone();
            b[at] ^= 0x55;
            std::fs::write(&p, &b).unwrap();
            rarchive::Archive::open_with_password(&p, password).ok().filter(|a| all(a).is_err())
        });
        let a = a.unwrap_or_else(|| panic!("{name}: no spot found"));
        let first = a.entries().iter().find(|e| e.size > 0).unwrap().name.clone();
        for threads in [0, 3] {
            let got = one_member::extract(&a, threads, &|n| n == first).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(got.iter().any(|g| g.0 == first && g.2), "{name}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
