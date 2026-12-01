//! 招待の開始の入口 `redeem_invite_start` の契約の試験（#6264・`TASK-246`。`LIFE-4`・`THRT-25`・`AVLB-22`・`AUDB-16`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない（`SECR-23`）。
//! 照会の実装は試験用で、書き込みの口を持たない。
//! 入口が `pub(crate)` になったため crate の中の単体試験にした（利用者の決定 2026-12-01。期待は変えていない）。
// TODO(TASK-718): LIFE-4 のケース表を、組込み先が dev-dependencies で流せる契約テストとして db-tests へ移す（LIB-11・LIB-12）。

use std::cell::{Cell, RefCell};

use crate::invitation::{
    InviteInvalid, InviteLookup, InviteLookupFailed, InviteRecord, InviteRecordView,
    InviteRedeemError, InviteUseState, InviteValueFormat, redeem_invite_start,
};
use fandhe_auth_secret::SecretString;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const N: usize = 100;
const NOW: i64 = 1_000;

fn format() -> InviteValueFormat {
    InviteValueFormat::new(16, 64).unwrap()
}

fn valid_value(i: usize) -> SecretString {
    let len = 16 + (i % 40);
    SecretString::new(
        (0..len)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect::<String>(),
    )
}

/// 試験用の照会。種は「値 → 見え方」。呼び出しの数と受けた値を記録する。
struct FakeLookup {
    seed: Vec<(SecretString, InviteRecordView)>,
    fail: bool,
    calls: Cell<usize>,
    received: RefCell<Vec<SecretString>>,
}

// SECR-11・SECR-13: 手書きの Debug は固定の文字列だけを出す（seed・received の値を出さない）。
impl std::fmt::Debug for FakeLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeLookup")
    }
}

impl FakeLookup {
    fn new(seed: Vec<(SecretString, InviteRecordView)>, fail: bool) -> Self {
        Self {
            seed,
            fail,
            calls: Cell::new(0),
            received: RefCell::new(Vec::new()),
        }
    }
}

impl InviteLookup for FakeLookup {
    fn find(&self, presented: &SecretString) -> Result<InviteRecord, InviteLookupFailed> {
        self.calls.set(self.calls.get() + 1);
        self.received.borrow_mut().push(presented.clone());
        if self.fail {
            return Err(InviteLookupFailed);
        }
        Ok(self
            .seed
            .iter()
            .find(|(k, _)| k.expose() == presented.expose())
            .map_or(InviteRecord::NotFound, |(_, v)| InviteRecord::Found(*v)))
    }
}

fn seeded(i: usize, state: InviteUseState, exp: i64, fail: bool) -> FakeLookup {
    FakeLookup::new(
        vec![(valid_value(i), InviteRecordView::new(exp, state))],
        fail,
    )
}

const INVALID: Option<InviteRedeemError> = Some(InviteRedeemError::Invalid(InviteInvalid));

// LIFE-4: 招待なしでは成立 0 件で、照会も呼ばない。
#[test]
fn missing_never_starts_and_never_looks_up() {
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, i64::MAX, false);
        let r = redeem_invite_start(None, &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls.get(), 0);
    }
}

// LIFE-4: 不正な形は成立 0 件で、照会も呼ばない。
#[test]
fn malformed_never_starts_and_never_looks_up() {
    let mut bad: Vec<SecretString> = vec![
        SecretString::new(String::new()),
        SecretString::new("a".repeat(15)),
        SecretString::new("a".repeat(65)),
    ];
    for i in 0..N {
        let mut s = valid_value(i).expose().to_string();
        let pos = i % s.len();
        let ch = ["+", "/", "=", " ", "\u{3042}", "\u{0}", "\n", "\u{7f}"][i % 8];
        s.replace_range(pos..=pos, ch);
        bad.push(SecretString::new(s));
    }
    for b in bad {
        let l = seeded(0, InviteUseState::Unused, i64::MAX, false);
        let r = redeem_invite_start(Some(&b), &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls.get(), 0);
    }
}

// LIFE-4・THRT-25: 不明な値は成立 0 件。照会の失敗とは区別され、Invalid になる。
#[test]
fn unknown_never_starts() {
    for i in 0..N {
        let l = seeded(i + 1000, InviteUseState::Unused, i64::MAX, false);
        let v = valid_value(i);
        let r = redeem_invite_start(Some(&v), &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls.get(), 1);
    }
}

// LIFE-4: 使用済み・失効・期限切れ（exp ちょうども）は成立 0 件（AUDB-16）。
#[test]
fn consumed_revoked_expired_never_start() {
    for i in 0..N {
        let v = valid_value(i);
        for (state, exp) in [
            (InviteUseState::Consumed, i64::MAX),
            (InviteUseState::Revoked, i64::MAX),
            (InviteUseState::Unused, NOW),
            (InviteUseState::Unused, NOW - 1),
        ] {
            let l = seeded(i, state, exp, false);
            let r = redeem_invite_start(Some(&v), &format(), &l, NOW);
            assert_eq!(r.err(), INVALID);
        }
    }
}

// AVLB-22: 照会の失敗は、種が有効でも成立 0 件で LookupFailed。
#[test]
fn lookup_failure_never_starts() {
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, i64::MAX, true);
        let v = valid_value(i);
        let r = redeem_invite_start(Some(&v), &format(), &l, NOW);
        assert_eq!(r.err(), Some(InviteRedeemError::LookupFailed));
    }
}

// 陽性対照: 未使用・now < exp の正しい値は 100/100 成立する。照会に渡る値は提示した値と等しい。
#[test]
fn valid_invitation_starts_with_same_value() {
    let mut ok = 0;
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, NOW + 1, false);
        let v = valid_value(i);
        if redeem_invite_start(Some(&v), &format(), &l, NOW).is_ok() {
            ok += 1;
        }
        assert_eq!(l.calls.get(), 1);
        // SECR-23: 値を panic 出力に載せないよう、比較式だけを assert! に渡す。
        assert!(
            l.received.borrow()[0].expose() == v.expose(),
            "presented value was not passed through unchanged"
        );
    }
    assert_eq!(ok, N);
}

// THRT-25・SECR-11: 拒否の Debug は固定で、値・理由を含まない。
#[test]
fn error_debug_is_fixed() {
    let v = valid_value(1);
    let l = seeded(1, InviteUseState::Consumed, i64::MAX, false);
    let e = redeem_invite_start(Some(&v), &format(), &l, NOW)
        .err()
        .unwrap();
    assert_eq!(format!("{e:?}"), "InviteRedeemError");
    assert!(!format!("{e:#?}").contains(v.expose()));
}

// SECR-13・SECR-21・SECR-30: 秘密値を持つ試験の入れ物の Debug（{:?}・{:#?}）は seed・received の値を含まない。
#[test]
fn fake_lookup_debug_hides_values() {
    let v = valid_value(3);
    let l = seeded(3, InviteUseState::Consumed, i64::MAX, false);
    let _ = redeem_invite_start(Some(&v), &format(), &l, NOW);
    assert_eq!(l.received.borrow().len(), 1);
    for out in [format!("{l:?}"), format!("{l:#?}")] {
        assert_eq!(out, "FakeLookup");
        assert!(!out.contains(v.expose()));
    }
}

// LIFE-4: 読み取りの口だけなので、拒否の後で種が変わらない。
#[test]
fn rejection_leaves_seed_unchanged() {
    let l = seeded(2, InviteUseState::Consumed, i64::MAX, false);
    let before = l.seed.len();
    let _ = redeem_invite_start(Some(&valid_value(2)), &format(), &l, NOW);
    assert_eq!(l.seed.len(), before);
}
