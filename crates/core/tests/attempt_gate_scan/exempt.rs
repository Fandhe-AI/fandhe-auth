//! G3 の例外が 1 件（読み出しのメソッド）だけに効くことの変異の試験（#7982・`D-2026-12-27-1` の (3)(f)）。

use super::selftest::{expect, mutated};

#[test]
fn host26_scan_exempts_only_the_one_reader_of_the_result() {
    let file = "core/src/invitation.rs";
    let head = "impl VerifiedInvitation {";
    // 例外の型に 2 つ目のメソッドを足すと違反。
    let bad = mutated(
        file,
        head,
        "impl VerifiedInvitation { pub fn duplicate(&self) -> Ticket {}",
    );
    assert!(
        bad.iter()
            .any(|b| b.contains("takes VerifiedInvitation duplicate")),
        "{bad:?}"
    );
    // 改名した読み出しも違反。
    let bad = mutated(file, "pub fn invitation(&self)", "pub fn secret_of(&self)");
    assert!(
        bad.iter()
            .any(|b| b.contains("takes VerifiedInvitation secret_of")),
        "{bad:?}"
    );
    // 戻り値の型か受け方が変われば違反。
    for to in [
        "pub fn invitation(&self) -> &SecretString",
        "pub fn invitation(self) -> &PresentedInvitation",
    ] {
        let bad = mutated(file, "pub fn invitation(&self) -> &PresentedInvitation", to);
        assert!(
            bad.iter()
                .any(|b| b.contains("takes VerifiedInvitation invitation")),
            "{bad:?}"
        );
    }
    // 別のファイルの同じ型名・同じメソッド名は例外にしない。
    expect(
        "impl VerifiedInvitation { pub fn invitation(&self) -> Ticket {} }",
        "G3",
    );
}
