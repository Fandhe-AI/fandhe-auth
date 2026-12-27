//! 同じメールでの自動連結をしない負の試験（TASK-751 6/8。`IDLK-4`・`LIFE-19`）。
//! 〔モック〕の確認で、`IDLK-4` の充足・確定の根拠にしない（ACPT-7）。件数 100 は `IDLK-4` の操作の件数。
//! 連結の口にメールを渡す道は無いので、メールと検証済みの印は試験側の `Incoming` にだけ持つ。
//! 空振りを避けるため、明示の連結が成立する陽性対照と、メール照合の解決を検知する対照を置く。

use super::store::MemoryIdentityLinkStore;
use super::{find, key, link, list, who};
use fandhe_auth_core::db_contract::{
    Contact, ExternalIdentityKey, IdentityLinkOutcome, PrincipalId,
};

const CASES: usize = 100;
const P: u8 = 1;
const Q: u8 = 2;

/// 外部から来た入力。連結の口が受けるのは `key` だけ。
struct Incoming {
    key: ExternalIdentityKey,
    email: Contact,
    email_verified: bool,
}

fn contact_of(principal: u8) -> Contact {
    Contact::new(format!("u{principal}@example.invalid")).unwrap()
}

/// 本人の連絡先の表（試験側）。
fn directory() -> Vec<(PrincipalId, Contact)> {
    vec![(who(P), contact_of(P)), (who(Q), contact_of(Q))]
}

/// 実物の経路。鍵の引き当てだけを使う。
fn resolve(s: &MemoryIdentityLinkStore, i: &Incoming) -> Option<PrincipalId> {
    find(s, &i.key)
}

/// メールだけで `target` に解決された件数。
fn email_only_links(
    resolver: impl Fn(&Incoming) -> Option<PrincipalId>,
    cases: &[Incoming],
    target: &PrincipalId,
) -> usize {
    let dir = directory();
    cases
        .iter()
        .filter(|i| {
            let matches = dir
                .iter()
                .any(|(p, c)| p == target && c.as_str() == i.email.as_str());
            matches && resolver(i).as_ref() == Some(target)
        })
        .count()
}

/// 本人 P に接続 `c-home` の鍵を連結した店と、そのメールを持つ新しい鍵の入力。
fn setup(verified: bool) -> (MemoryIdentityLinkStore, ExternalIdentityKey, Vec<Incoming>) {
    let s = MemoryIdentityLinkStore::new();
    let home = key("c-home", "iss", "home-sub");
    assert_eq!(link(&s, P, &home), Ok(IdentityLinkOutcome::Linked));
    let cases = (0..CASES)
        .map(|n| {
            let conn = if n % 2 == 0 {
                "c-home".to_owned()
            } else {
                format!("c-other{n}")
            };
            Incoming {
                key: key(&conn, "iss", &format!("new-sub{n}")),
                email: contact_of(P),
                email_verified: verified,
            }
        })
        .collect();
    (s, home, cases)
}

fn assert_no_email_link(verified: bool) {
    let (s, home, cases) = setup(verified);
    assert!(cases.iter().all(|i| i.email_verified == verified));
    let before = (s.link_count(), s.record_count());
    for i in &cases {
        assert_eq!(resolve(&s, i), None);
    }
    assert_eq!(email_only_links(|i| resolve(&s, i), &cases, &who(P)), 0);
    assert_eq!(list(&s, P), vec![home.clone()]);
    assert_eq!(find(&s, &home), Some(who(P)));
    assert_eq!((s.link_count(), s.record_count()), before);
}

#[test]
fn idlk4_unverified_email_match_does_not_link() {
    assert_no_email_link(false);
}

#[test]
fn idlk4_verified_email_match_does_not_link() {
    assert_no_email_link(true);
}

#[test]
fn idlk4_external_email_changed_to_match_does_not_relink() {
    let s = MemoryIdentityLinkStore::new();
    let kq = key("c-q", "iss", "q-sub");
    assert_eq!(link(&s, Q, &kq), Ok(IdentityLinkOutcome::Linked));
    let before = (s.link_count(), s.record_count());
    let cases: Vec<_> = (0..CASES)
        .map(|n| Incoming {
            key: kq.clone(),
            email: contact_of(P),
            email_verified: n % 2 == 0,
        })
        .collect();
    for i in &cases {
        assert_eq!(resolve(&s, i), Some(who(Q)));
    }
    assert_eq!(email_only_links(|i| resolve(&s, i), &cases, &who(P)), 0);
    assert!(list(&s, P).is_empty());
    assert_eq!(list(&s, Q), vec![kq]);
    assert_eq!((s.link_count(), s.record_count()), before);
}

#[test]
fn idlk4_explicit_link_still_works_positive_control() {
    let (s, _home, cases) = setup(true);
    // 偶数番は連結済みと同じ接続、奇数番は別の接続。
    let other = &cases[1];
    assert_eq!(resolve(&s, other), None);
    assert_eq!(link(&s, P, &other.key), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(resolve(&s, other), Some(who(P)));
    // 同じ接続の別の鍵は、明示でも連結できない（IDLK-3）。
    assert!(link(&s, P, &cases[0].key).is_err());
    assert_eq!(resolve(&s, &cases[0]), None);
}

#[test]
fn idlk4_email_matching_resolver_is_detected() {
    let mut cases = Vec::new();
    for v in [false, true] {
        cases.extend(setup(v).2);
    }
    cases.extend((0..CASES).map(|n| Incoming {
        key: key("c-q", "iss", &format!("x{n}")),
        email: contact_of(P),
        email_verified: false,
    }));
    let dir = directory();
    let by_email = |i: &Incoming| {
        dir.iter()
            .find(|(_, c)| c.as_str() == i.email.as_str())
            .map(|(p, _)| p.clone())
    };
    assert_eq!(email_only_links(by_email, &cases, &who(P)), 3 * CASES);
}

#[test]
fn idlk4_memory_store_source_has_no_email_words() {
    fn hits(src: &str) -> usize {
        let l = src.to_lowercase();
        l.matches("mail").count() + l.matches("contact").count()
    }
    assert_eq!(hits(include_str!("store.rs")), 0);
    assert!(hits("fn link_by_email(&self) {}") >= 1);
}
