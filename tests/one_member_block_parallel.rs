//! The same through the block- and piece-parallel decoders (forced on with a zero size threshold;
//! own test binary so the setting can't race other tests).
#[path = "common/one_member.rs"]
mod one_member;

#[test]
fn only_the_wanted_members_come_out() {
    // SAFETY: set before any archive is opened, in a single-test binary
    unsafe { std::env::set_var("RARCHIVE_PIPE_MIN", "0") };
    one_member::check();
    one_member::check_cancel();
}
