//! 招待の照会のケースを、試験専用の偽の実装で確かめる（#7982。`LIFE-4`・`IDLK-26`・`AUDB-16`）。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationReadBack, InvitationSeed, RedemptionEffects,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 常に `NotFound`。
    AlwaysNotFound,
    /// 無い値も未使用と返す。
    UnknownIsUnused,
    /// 照会で消費する。
    ConsumesOnFind,
    /// 保存先が期限を判定して、過ぎた招待を `NotFound` にする。
    JudgesExpiry,
    /// 消費の後も未使用と返す。
    UnusedAfterRedeem,
    /// 連絡先の無い招待も返す。
    FindsWithoutContact,
    /// 成否不明を返す。
    Unknown,
    /// 使用済みを「未使用・期限 +1」で返す。
    ConsumedAsUnusedLater,
    /// 使用済みの行の期限を違う値で返す。
    ConsumedWrongExpiry,
    /// 照会が使用済みの印を消し、再び消費できる（返す行は使用済みのまま）。
    ReopensOnFind,
    /// 再消費は拒むが、本人の行を書く。
    WritesOnRejectedRedeem,
    /// 該当があると、最後に置いた別の招待の行を返す。
    LastRow,
    /// 該当があると、最初に置いた別の招待の行を返す。
    FirstRow,
    /// 値の先頭 8 文字だけで引く。
    PrefixOnly,
    /// 一致が無いとき、先頭 8 文字の一致で返す。
    PrefixFallback,
    /// 未使用の行の期限を違う値で返す。
    WrongExpiry,
    /// 同じ招待の 2 回目の照会は `NotFound`。
    ForgetsAfterFirstFind,
    /// 照会が検証済みの印を付け、消費はその印があると期限を見ない。
    VerifiedSkipsExpiry,
    /// 照会が消費に使う期限を縮める（返す値は元のまま）。
    ShortensOnFind,
    /// 照会だけ、大小を区別せずに引く。
    LowercasesOnFind,
    /// 消費だけ、大小を区別せずに引く。
    LowercasesOnRedeem,
    /// 消費だけ、値の先頭 8 文字で引く。
    PrefixOnRedeem,
    /// 使用済みの行の 2 回目の照会だけ、未使用を返す。
    UnusedOnSecondConsumedFind,
    /// 連絡先の無い行の 2 回目の照会だけ、行を返す。
    FindsNoContactOnSecondFind,
    /// 未使用のときに照会した行は、消費が使用済みを見ない。
    UnusedFindSkipsConsumedCheck,
    /// 行ごとに最初の照会の結果を返し続ける。
    CachesFind,
    /// 消費が連絡先の無い招待を受け付ける。
    RedeemsWithoutContact,
    /// 提示値の `_` を任意の 1 文字と読む。
    UnderscoreWildcard,
    /// 値の末尾 8 文字だけで引く。
    SuffixOnly,
    /// `-` と `_` を除いて比べる。
    StripsSeparators,
    /// 先頭 64 文字で切り捨てて比べる。
    Truncates64,
    /// 事前に照会していない行は、使用済みでも未使用を返す。
    UnusedWithoutPriorFind,
    /// 値の先頭 8 文字と末尾 8 文字だけで引く。
    EndsOnly,
    /// 置いた値の `_` を任意の 1 文字と読む。
    StoredUnderscoreWildcard,
}

/// 置いた値と提示値が一致するか。`finding` は照会の側。
fn same(mode: Mode, finding: bool, stored: &str, value: &str) -> bool {
    let prefix = || stored.get(..8) == value.get(..8);
    let suffix = |s: &str| s.len().checked_sub(8).map(|at| s[at..].to_owned());
    let strip = |s: &str| s.replace(['-', '_'], "");
    let cut = |s: &str| s.chars().take(64).collect::<String>();
    match mode {
        Mode::LowercasesOnFind if finding => stored.eq_ignore_ascii_case(value),
        Mode::LowercasesOnRedeem if !finding => stored.eq_ignore_ascii_case(value),
        Mode::PrefixOnly if finding => prefix(),
        Mode::PrefixOnRedeem if !finding => prefix(),
        Mode::SuffixOnly => suffix(stored) == suffix(value),
        Mode::EndsOnly => prefix() && suffix(stored) == suffix(value),
        Mode::StoredUnderscoreWildcard => {
            stored.len() == value.len()
                && stored
                    .bytes()
                    .zip(value.bytes())
                    .all(|(s, v)| s == b'_' || s == v)
        }
        Mode::StripsSeparators => strip(stored) == strip(value),
        Mode::Truncates64 => cut(stored) == cut(value),
        Mode::UnderscoreWildcard => {
            stored.len() == value.len()
                && stored
                    .bytes()
                    .zip(value.bytes())
                    .all(|(s, v)| v == b'_' || s == v)
        }
        _ => stored == value,
    }
}

struct Invitation {
    secret: SecretString,
    expires_at_ms: i64,
    consumed: bool,
    contact: bool,
    finds: usize,
    reopened: bool,
    verified: bool,
    consumed_finds: usize,
    seen_unused: bool,
    cached: Option<InviteRecord>,
}

#[derive(Default)]
struct Tables {
    invitations: Vec<Invitation>,
    principals: Vec<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
}

impl Fake {
    fn put(&self, invitation: &PresentedInvitation, contact: bool, expires_at_ms: i64) {
        self.tables.lock().unwrap().invitations.push(Invitation {
            secret: invitation.secret().clone(),
            expires_at_ms,
            consumed: false,
            contact,
            finds: 0,
            reopened: false,
            verified: false,
            consumed_finds: 0,
            seen_unused: false,
            cached: None,
        });
    }
}

impl InvitationStore for Fake {
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (change, _records) = redemption.into_parts();
        let secret = change.invitation().secret();
        let mut t = self.tables.lock().unwrap();
        let mode = self.mode;
        let Some(row) = t.invitations.iter_mut().find(|i| {
            same(mode, false, i.secret.expose(), secret.expose())
                && (i.contact || mode == Mode::RedeemsWithoutContact)
                && (!i.consumed
                    || i.reopened
                    || (mode == Mode::UnusedFindSkipsConsumedCheck && i.seen_unused))
        }) else {
            if mode == Mode::WritesOnRejectedRedeem {
                t.principals.push(change.principal().as_bytes().to_vec());
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        let limit = if mode == Mode::ShortensOnFind && row.verified {
            row.expires_at_ms - 100
        } else {
            row.expires_at_ms
        };
        if now_ms >= limit && !(mode == Mode::VerifiedSkipsExpiry && row.verified) {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        row.reopened = false;
        row.consumed = true;
        t.principals.push(change.principal().as_bytes().to_vec());
        Ok(())
    }

    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        let mode = self.mode;
        if mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        if mode == Mode::AlwaysNotFound {
            return Ok(InviteRecord::NotFound);
        }
        let value = invitation.secret().expose();
        let mut t = self.tables.lock().unwrap();
        let prefix = |a: &str, b: &str| a.get(..8) == b.get(..8);
        let mut hit = t
            .invitations
            .iter()
            .position(|i| same(mode, true, i.secret.expose(), value));
        if hit.is_none() && mode == Mode::PrefixFallback {
            hit = t
                .invitations
                .iter()
                .position(|i| prefix(i.secret.expose(), value));
        }
        let Some(mut at) = hit else {
            return Ok(match mode {
                Mode::UnknownIsUnused => {
                    InviteRecord::Found(InviteRecordView::new(1_000_000, InviteUseState::Unused))
                }
                _ => InviteRecord::NotFound,
            });
        };
        t.invitations[at].finds += 1;
        t.invitations[at].verified = true;
        let again = mode == Mode::FindsNoContactOnSecondFind && t.invitations[at].finds > 1;
        let hidden = !t.invitations[at].contact && mode != Mode::FindsWithoutContact && !again;
        if hidden {
            return Ok(InviteRecord::NotFound);
        }
        if mode == Mode::LastRow {
            at = t.invitations.len() - 1;
        }
        if mode == Mode::FirstRow {
            at = 0;
        }
        let row = &mut t.invitations[at];
        if mode == Mode::CachesFind
            && let Some(cached) = row.cached
        {
            return Ok(cached);
        }
        row.seen_unused |= !row.consumed;
        row.consumed_finds += usize::from(row.consumed);
        // 試験の固定の時刻（契約の表の `NOW`）で判定する誤り。
        if (mode == Mode::JudgesExpiry && row.expires_at_ms <= 1_000)
            || (mode == Mode::ForgetsAfterFirstFind && row.finds > 1)
        {
            return Ok(InviteRecord::NotFound);
        }
        let mut expires_at_ms = row.expires_at_ms;
        let mut state = if row.consumed && mode != Mode::UnusedAfterRedeem {
            InviteUseState::Consumed
        } else {
            InviteUseState::Unused
        };
        if row.consumed && !row.seen_unused && mode == Mode::UnusedWithoutPriorFind {
            state = InviteUseState::Unused;
        }
        if row.consumed && mode == Mode::ConsumedAsUnusedLater {
            (expires_at_ms, state) = (expires_at_ms + 1, InviteUseState::Unused);
        }
        if row.consumed_finds > 1 && mode == Mode::UnusedOnSecondConsumedFind {
            state = InviteUseState::Unused;
        }
        if (row.consumed && mode == Mode::ConsumedWrongExpiry)
            || (!row.consumed && mode == Mode::WrongExpiry)
        {
            expires_at_ms += 1;
        }
        if mode == Mode::ConsumesOnFind {
            row.consumed = true;
        }
        if row.consumed && mode == Mode::ReopensOnFind {
            row.reopened = true;
        }
        let record = InviteRecord::Found(InviteRecordView::new(expires_at_ms, state));
        row.cached = Some(record);
        Ok(record)
    }
}

impl InvitationSeed for Fake {
    async fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.put(invitation, false, expires_at_ms);
        Ok(())
    }
}

impl InvitationContactSeed for Fake {
    async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        _: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.put(invitation, true, expires_at_ms);
        Ok(())
    }
}

impl InvitationReadBack for Fake {
    async fn read_redeemed_contact(&self, _: &PrincipalId) -> Result<Option<String>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<RedemptionEffects, StoreError> {
        let t = self.tables.lock().unwrap();
        let n = t
            .principals
            .iter()
            .filter(|p| principals.iter().any(|q| q.as_bytes() == p.as_slice()))
            .count();
        // 偽の実装は本人 1 件につき、残りの行も 1 件ずつ持つ。
        Ok(RedemptionEffects {
            principals: n,
            credentials: n,
            records: n,
            contacts: n,
            roles: n,
            attempts: n,
        })
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &contract::invitation::lookup::lookup_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）と理由。
fn failures(mode: Mode) -> Vec<(usize, String)> {
    let r = run(mode);
    assert_eq!(r.executed(), 5, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter_map(|(i, o)| o.failure().map(|f| (i, f.to_owned())))
        .collect()
}

/// `mode` が、挙げた位置だけで、それぞれ挙げた段の理由で落ちる。
fn assert_fails(mode: Mode, want: &[(usize, &str)]) {
    let got = failures(mode);
    let matched = got.len() == want.len()
        && got
            .iter()
            .zip(want)
            .all(|((i, reason), (j, step))| i == j && reason.contains(step));
    assert!(matched, "{got:?} != {want:?}");
}

#[test]
fn correct_store_passes_all_cases() {
    assert_fails(Mode::Correct, &[]);
}

#[test]
fn each_mistake_is_detected() {
    let neighbor = ": neighbor before: unexpected record";
    assert_fails(
        Mode::AlwaysNotFound,
        &[
            (0, ": seeded: unexpected record"),
            (1, ": expired: unexpected record"),
            (2, ": before redeem: unexpected record"),
            (3, neighbor),
            (4, ": exact: unexpected record"),
        ],
    );
    assert_fails(
        Mode::UnknownIsUnused,
        &[(0, ": unknown: "), (4, ": near: unexpected record")],
    );
    let second = [
        (0, ": seeded again: unexpected record"),
        (1, ": expired again: unexpected record"),
        (4, ": still unused: unexpected record"),
    ];
    assert_fails(
        Mode::ConsumesOnFind,
        &[
            second[0],
            second[1],
            (2, ": setup: redeem failed"),
            second[2],
        ],
    );
    assert_fails(Mode::ForgetsAfterFirstFind, &second);
    assert_fails(Mode::JudgesExpiry, &[(1, ": expired: unexpected record")]);
    assert_fails(Mode::FindsWithoutContact, &[(3, ": no contact: ")]);
    let failed = ": find failed";
    assert_fails(Mode::Unknown, &[0, 1, 2, 3, 4].map(|i| (i, failed)));
}

#[test]
fn other_rows_and_expiries_are_detected() {
    let any = ": unexpected record";
    let all = [0, 1, 2, 3, 4].map(|i| (i, any));
    assert_fails(Mode::LastRow, &all);
    assert_fails(Mode::FirstRow, &all);
    assert_fails(Mode::WrongExpiry, &all);
    assert_fails(Mode::PrefixOnly, &[(4, ": exact: unexpected record")]);
    assert_fails(Mode::PrefixFallback, &[(4, ": near: unexpected record")]);
}

#[test]
fn consumed_rows_are_checked_strictly() {
    let found = [(2, ": consumed: unexpected record")];
    assert_fails(Mode::UnusedAfterRedeem, &found);
    assert_fails(Mode::ConsumedAsUnusedLater, &found);
    assert_fails(Mode::ConsumedWrongExpiry, &found);
}

#[test]
fn second_finds_of_hidden_rows_are_checked() {
    assert_fails(
        Mode::UnusedOnSecondConsumedFind,
        &[(2, ": consumed again: unexpected record")],
    );
    assert_fails(
        Mode::FindsNoContactOnSecondFind,
        &[(3, ": no contact again: unexpected record")],
    );
}

#[test]
fn consume_after_find_keeps_expiry_and_whole_value() {
    assert_fails(
        Mode::VerifiedSkipsExpiry,
        &[(1, "expired redeem: not expired")],
    );
    assert_fails(Mode::ShortensOnFind, &[(0, "redeem after find failed")]);
    assert_fails(Mode::LowercasesOnFind, &[(4, ": case: unexpected record")]);
    assert_fails(
        Mode::LowercasesOnRedeem,
        &[(4, ": case redeem: not rejected")],
    );
    assert_fails(Mode::PrefixOnRedeem, &[(4, ": near redeem: not rejected")]);
}

#[test]
fn order_of_find_and_consume_is_checked() {
    assert_fails(
        Mode::UnusedFindSkipsConsumedCheck,
        &[(2, "reconsume: not rejected")],
    );
    assert_fails(Mode::CachesFind, &[(2, ": consumed: unexpected record")]);
    // 事前の照会を省く試行（1 回目）で落ちる。
    assert_fails(
        Mode::UnusedWithoutPriorFind,
        &[(2, "attempt 1: consumed: unexpected record")],
    );
    assert_fails(
        Mode::RedeemsWithoutContact,
        &[(3, "no contact redeem: not rejected")],
    );
}

#[test]
fn values_are_compared_as_written() {
    assert_fails(Mode::EndsOnly, &[(4, ": middle: unexpected record")]);
    assert_fails(
        Mode::StoredUnderscoreWildcard,
        &[(4, ": underscore: unexpected record")],
    );
    assert_fails(
        Mode::UnderscoreWildcard,
        &[(4, ": wildcard: unexpected record")],
    );
    assert_fails(Mode::SuffixOnly, &[(4, ": head: unexpected record")]);
    assert_fails(
        Mode::StripsSeparators,
        &[(4, ": separator: unexpected record")],
    );
    assert_fails(Mode::Truncates64, &[(4, ": tail: unexpected record")]);
}

#[test]
fn reconsume_after_find_is_checked() {
    assert_fails(Mode::ReopensOnFind, &[(2, "reconsume: not rejected")]);
    assert_fails(
        Mode::WritesOnRejectedRedeem,
        &[
            (2, "rows after reconsume"),
            (3, "rows after no contact redeem"),
            (4, "rows after near redeem"),
        ],
    );
}
