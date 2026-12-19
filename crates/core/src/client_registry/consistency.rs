//! 自社発行クライアントの整合検査の入力の型と (A)(B) の検知（TASK-790。`OCL-62`・`OCL-45`）。
//!
//! 登録と正本の一覧を借りて束ね、(A) 一覧にあるが印の無いもの、(B) 印があるが一覧に無いものを検知する。
//! 周期の実行と通知は組込み先が持つ。I/O・時刻・環境変数を読まず、設定で検査を外す口も置かない。
//! 名前・公開の範囲・日付の表し方は仮称・仮の表現で、人が決める。crate の外には出さない。

use std::collections::{BTreeMap, BTreeSet};

use super::{ClientId, ClientRegistration, SectorId};

/// 照合に使う登録側の項目の借り物。秘密値のハッシュなど照合に要らない項目は持ち込まない。
///
/// 有効/無効は登録の型に無いため、作るときの引数で受ける（置き場は未決。`OCL-3`・`OCL-62`）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct RegisteredClient<'a> {
    client_id: &'a ClientId,
    sector_identifier: Option<&'a SectorId>,
    first_party_rp: bool,
    enabled: bool,
}

impl<'a> RegisteredClient<'a> {
    /// 登録から照合に要る項目だけを借りる。
    pub(crate) fn new(registration: &'a ClientRegistration, enabled: bool) -> Self {
        Self {
            client_id: registration.client_id(),
            sector_identifier: registration.sector_identifier(),
            first_party_rp: registration.first_party_rp(),
            enabled,
        }
    }
    /// `client_id`。
    pub(crate) fn client_id(&self) -> &'a ClientId {
        self.client_id
    }
    /// sector の識別子。
    pub(crate) fn sector_identifier(&self) -> Option<&'a SectorId> {
        self.sector_identifier
    }
    /// 「自社 RP 向け」の印。
    pub(crate) fn first_party_rp(&self) -> bool {
        self.first_party_rp
    }
    /// 有効か。
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
}

/// 正本の一覧の 1 件（`OCL-45`・`OCL-62` の 4 項目）。
///
/// 組込み先が渡す値で、検証済みを意味しない。日付 2 項目は UTC ミリ秒の仮の表現（未決）で、
/// 比較・計算をしない。生成の口は置かない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListedClient {
    client_id: ClientId,
    enabled: bool,
    affiliation_confirmed_at_ms: i64,
    registered_at_ms: i64,
}

impl ListedClient {
    /// `client_id`。
    pub(crate) fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    /// 有効か。
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
    /// 所属の確認日（仮の表現）。
    pub(crate) fn affiliation_confirmed_at_ms(&self) -> i64 {
        self.affiliation_confirmed_at_ms
    }
    /// 登録日（仮の表現）。
    pub(crate) fn registered_at_ms(&self) -> i64 {
        self.registered_at_ms
    }
}

/// 照合の入力。登録と一覧を借りるだけで変更しない。
///
/// スライスのまま持ち、同じ `client_id` の重複や順序を黙って畳まない（見逃しの防止）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConsistencyInput<'a> {
    registrations: &'a [RegisteredClient<'a>],
    listed: &'a [ListedClient],
}

impl<'a> ConsistencyInput<'a> {
    /// 登録側と一覧側を引数で受ける。
    pub(crate) fn new(
        registrations: &'a [RegisteredClient<'a>],
        listed: &'a [ListedClient],
    ) -> Self {
        Self {
            registrations,
            listed,
        }
    }
    /// 登録側。
    pub(crate) fn registrations(&self) -> &'a [RegisteredClient<'a>] {
        self.registrations
    }
    /// 一覧側。
    pub(crate) fn listed(&self) -> &'a [ListedClient] {
        self.listed
    }
}

/// 食い違いの理由の種別（`OCL-62`。名前は仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InconsistencyReason {
    /// 一覧にあるが、登録に「自社 RP 向け」の印が無い。
    ListedWithoutMark,
    /// 登録に「自社 RP 向け」の印があるが、一覧に無い。
    MarkedWithoutListing,
}

/// 食い違い 1 件。`client_id` と理由だけを持ち、内部の ID・sector・日付・秘密値を足さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Inconsistency<'a> {
    client_id: &'a ClientId,
    reason: InconsistencyReason,
}

impl<'a> Inconsistency<'a> {
    /// 食い違った `client_id`。
    pub(crate) fn client_id(&self) -> &'a ClientId {
        self.client_id
    }
    /// 理由。
    pub(crate) fn reason(&self) -> InconsistencyReason {
        self.reason
    }
}

/// 一覧にあるが印の無いもの（`OCL-62` の (A)）を、一覧の順で全て返す。
///
/// (A) だけを見るので、空でも整合を意味しない（(A)(B) を合わせるのは `check_consistency`）。`client_id` は完全一致で比べる。
/// 仮の扱い（決めるのは人）: 登録に無い `client_id` と、印の無い登録が 1 件でもある重複は返す。
/// 有効/無効は結果を抑えない。一覧側の重複は畳まない。
pub(crate) fn find_listed_without_mark<'a>(input: &ConsistencyInput<'a>) -> Vec<Inconsistency<'a>> {
    let mut marked: BTreeMap<&ClientId, bool> = BTreeMap::new();
    for r in input.registrations() {
        marked
            .entry(r.client_id())
            .and_modify(|m| *m &= r.first_party_rp())
            .or_insert(r.first_party_rp());
    }
    input
        .listed()
        .iter()
        .filter(|l| marked.get(l.client_id()) != Some(&true))
        .map(|l| Inconsistency {
            client_id: l.client_id(),
            reason: InconsistencyReason::ListedWithoutMark,
        })
        .collect()
}

/// 印があるが一覧に無いもの（`OCL-62` の (B)）を、登録の順で全て返す。
///
/// (B) だけを見るので、空でも整合を意味しない。`client_id` は完全一致で比べる。
/// 仮の扱い（決めるのは人）: 登録側の重複は畳まず、印のある登録ごとに返す。
/// 登録の有効/無効は結果を抑えず、一覧側は無効の項目も「一覧にある」と数える。
pub(crate) fn find_marked_without_listing<'a>(
    input: &ConsistencyInput<'a>,
) -> Vec<Inconsistency<'a>> {
    let listed: BTreeSet<&ClientId> = input.listed().iter().map(ListedClient::client_id).collect();
    input
        .registrations()
        .iter()
        .filter(|r| r.first_party_rp() && !listed.contains(r.client_id()))
        .map(|r| Inconsistency {
            client_id: r.client_id(),
            reason: InconsistencyReason::MarkedWithoutListing,
        })
        .collect()
}

/// 食い違い 2 種類を理由つきで全て返す。(A)（一覧の順）の後に (B)（登録の順）を続け、畳まない。
///
/// 仮称 `ClientRegistry::check_consistency` の置き場（trait）が未作成のため自由関数で置く。
/// 食い違いが無ければ空を返す。
pub(crate) fn check_consistency<'a>(input: &ConsistencyInput<'a>) -> Vec<Inconsistency<'a>> {
    let mut found = find_listed_without_mark(input);
    found.extend(find_marked_without_listing(input));
    found
}

#[cfg(test)]
mod tests {
    use super::super::ClientType;
    use super::super::tests::base;
    use super::*;
    use fandhe_auth_secret::SecretString;

    fn listed(id: &str, enabled: bool, a: i64, r: i64) -> ListedClient {
        ListedClient {
            client_id: ClientId(id.to_owned()),
            enabled,
            affiliation_confirmed_at_ms: a,
            registered_at_ms: r,
        }
    }

    #[test]
    fn ocl62_input_exposes_registrations_and_listed() {
        let mut a = base("a", ClientType::Public);
        a.first_party_rp = true;
        let b = base("b", ClientType::Public);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&b, false),
        ];
        let l = [listed("a", true, 11, 22)];
        let input = ConsistencyInput::new(&regs, &l);
        assert_eq!(input.registrations().len(), 2);
        let r0 = &input.registrations()[0];
        assert_eq!(r0.client_id().as_str(), "a");
        assert_eq!(
            r0.sector_identifier().map(SectorId::as_str),
            Some("a.example")
        );
        assert!(r0.first_party_rp() && r0.enabled());
        let r1 = &input.registrations()[1];
        assert!(!r1.first_party_rp() && !r1.enabled());
        let l0 = &input.listed()[0];
        assert_eq!(l0.client_id().as_str(), "a");
        assert!(l0.enabled());
        assert_eq!(l0.affiliation_confirmed_at_ms(), 11);
        assert_eq!(l0.registered_at_ms(), 22);
    }

    #[test]
    fn empty_input_is_representable() {
        let input = ConsistencyInput::new(&[], &[]);
        assert!(input.registrations().is_empty() && input.listed().is_empty());
    }

    #[test]
    fn duplicates_are_kept_in_order() {
        let a = base("a", ClientType::Public);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&a, false),
        ];
        let l = [listed("x", true, 1, 2), listed("x", false, 3, 4)];
        let input = ConsistencyInput::new(&regs, &l);
        assert_eq!(input.registrations().len(), 2);
        assert!(input.registrations()[0].enabled());
        assert!(!input.registrations()[1].enabled());
        assert_eq!(input.listed().len(), 2);
        assert_eq!(input.listed()[1].registered_at_ms(), 4);
    }

    #[test]
    fn secr23_debug_does_not_show_secret_hash() {
        // 値は実行時に組み立て、失敗時の文言にも出さない。
        let secret: String = (0..16)
            .map(|k| (b'a' + (k * 7 % 26) as u8) as char)
            .collect();
        let mut c = base("c", ClientType::Confidential);
        c.client_secret_hash = Some(SecretString::new(secret.as_str()));
        let regs = [RegisteredClient::new(&c, true)];
        let input = ConsistencyInput::new(&regs, &[]);
        for out in [
            format!("{:?}", regs[0]),
            format!("{:#?}", regs[0]),
            format!("{input:?}"),
            format!("{input:#?}"),
        ] {
            assert!(
                !out.contains(secret.as_str()),
                "debug output shows the hash"
            );
        }
    }

    fn reg_marked(id: &str, mark: bool) -> ClientRegistration {
        let mut c = base(id, ClientType::Public);
        c.first_party_rp = mark;
        c
    }

    fn ids(found: &[Inconsistency<'_>]) -> Vec<String> {
        found
            .iter()
            .map(|f| f.client_id().as_str().to_owned())
            .collect()
    }

    #[test]
    fn ocl62_listed_without_mark_is_reported() {
        let ok = reg_marked("ok", true);
        let ng = reg_marked("ng", false);
        let regs = [
            RegisteredClient::new(&ok, true),
            RegisteredClient::new(&ng, true),
        ];
        let l = [listed("ok", true, 1, 2), listed("ng", true, 3, 4)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].client_id().as_str(), "ng");
        assert_eq!(found[0].reason(), InconsistencyReason::ListedWithoutMark);
    }

    #[test]
    fn all_mismatches_are_returned_in_listed_order() {
        let a = reg_marked("a", false);
        let b = reg_marked("b", false);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&b, true),
        ];
        let l = [listed("b", true, 1, 2), listed("a", true, 1, 2)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["b", "a"]);
    }

    #[test]
    fn listed_without_registration_is_reported() {
        let l = [listed("none", true, 1, 2)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&[], &l));
        assert_eq!(ids(&found), ["none"]);
    }

    #[test]
    fn registration_duplicates_are_reported_in_any_order() {
        let m = reg_marked("d", true);
        let n = reg_marked("d", false);
        let l = [listed("d", true, 1, 2)];
        for regs in [
            [
                RegisteredClient::new(&m, true),
                RegisteredClient::new(&n, true),
            ],
            [
                RegisteredClient::new(&n, true),
                RegisteredClient::new(&m, true),
            ],
        ] {
            let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
            assert_eq!(ids(&found), ["d"]);
        }
    }

    #[test]
    fn listed_duplicates_are_not_folded() {
        let n = reg_marked("d", false);
        let regs = [RegisteredClient::new(&n, true)];
        let l = [listed("d", true, 1, 2), listed("d", false, 3, 4)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["d", "d"]);
    }

    #[test]
    fn enabled_flags_do_not_suppress_the_report() {
        let n = reg_marked("e", false);
        for (reg_en, list_en) in [(true, true), (true, false), (false, true), (false, false)] {
            let regs = [RegisteredClient::new(&n, reg_en)];
            let l = [listed("e", list_en, 1, 2)];
            let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
            assert_eq!(ids(&found), ["e"]);
        }
    }

    #[test]
    fn client_id_comparison_is_exact() {
        let m = reg_marked("abc", true);
        let regs = [RegisteredClient::new(&m, true)];
        let l = [listed("ABC", true, 1, 2)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["ABC"]);
    }

    #[test]
    fn marked_but_not_listed_is_out_of_scope_here() {
        let m = reg_marked("only", true);
        let regs = [RegisteredClient::new(&m, true)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &[]));
        assert!(found.is_empty());
    }

    #[test]
    fn result_carries_only_id_and_reason_and_hides_internals() {
        let mut c = base("h", ClientType::Confidential);
        c.first_party_rp = false;
        let secret: String = (0..16)
            .map(|k| (b'a' + (k * 5 % 26) as u8) as char)
            .collect();
        c.client_secret_hash = Some(SecretString::new(secret.as_str()));
        let regs = [RegisteredClient::new(&c, true)];
        let sector = regs[0]
            .sector_identifier()
            .expect("fixture has a sector")
            .as_str()
            .to_owned();
        let l = [listed("h", true, 123_456_789, 987_654_321)];
        let found = find_listed_without_mark(&ConsistencyInput::new(&regs, &l));
        // 欄が増えたらここがビルドで落ちる。
        let Inconsistency { client_id, reason } = found[0];
        assert_eq!(client_id.as_str(), "h");
        assert_eq!(reason, InconsistencyReason::ListedWithoutMark);
        for out in [format!("{found:?}"), format!("{found:#?}")] {
            assert!(
                !out.contains(secret.as_str()),
                "debug output shows the hash"
            );
            assert!(
                !out.contains(sector.as_str()),
                "debug output shows the sector"
            );
            assert!(!out.contains("123456789"), "debug output shows a date");
        }
    }

    #[test]
    fn ocl62_marked_without_listing_is_reported() {
        let ng = reg_marked("ng", true);
        let ok = reg_marked("ok", true);
        let regs = [
            RegisteredClient::new(&ng, true),
            RegisteredClient::new(&ok, true),
        ];
        let l = [listed("ok", true, 1, 2)];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["ng"]);
        assert_eq!(found[0].reason(), InconsistencyReason::MarkedWithoutListing);
    }

    #[test]
    fn unmarked_and_unlisted_is_not_reported() {
        let n = reg_marked("n", false);
        let regs = [RegisteredClient::new(&n, true)];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
        assert!(found.is_empty());
    }

    #[test]
    fn all_marked_without_listing_are_returned_in_registration_order() {
        let a = reg_marked("a", true);
        let b = reg_marked("b", true);
        let c = reg_marked("c", true);
        let regs = [
            RegisteredClient::new(&b, true),
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&c, true),
        ];
        let l = [listed("c", true, 1, 2)];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["b", "a"]);
    }

    #[test]
    fn registration_duplicates_are_not_folded_for_b() {
        let m = reg_marked("d", true);
        let n = reg_marked("d", false);
        let regs = [
            RegisteredClient::new(&m, true),
            RegisteredClient::new(&m, true),
        ];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
        assert_eq!(ids(&found), ["d", "d"]);
        let regs = [
            RegisteredClient::new(&m, true),
            RegisteredClient::new(&n, true),
        ];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
        assert_eq!(ids(&found), ["d"]);
    }

    #[test]
    fn registration_enabled_flag_does_not_suppress_b() {
        let m = reg_marked("e", true);
        for en in [true, false] {
            let regs = [RegisteredClient::new(&m, en)];
            let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
            assert_eq!(ids(&found), ["e"]);
        }
    }

    #[test]
    fn client_id_comparison_is_exact_for_b() {
        let m = reg_marked("abc", true);
        let regs = [RegisteredClient::new(&m, true)];
        let l = [listed("ABC", true, 1, 2)];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["abc"]);
    }

    #[test]
    fn empty_listing_reports_every_marked_registration() {
        let m = reg_marked("m", true);
        let n = reg_marked("n", false);
        let regs = [
            RegisteredClient::new(&m, true),
            RegisteredClient::new(&n, true),
        ];
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
        assert_eq!(ids(&found), ["m"]);
    }

    #[test]
    fn b_result_carries_only_id_and_reason_and_hides_internals() {
        let mut c = base("h", ClientType::Confidential);
        c.first_party_rp = true;
        let secret: String = (0..16)
            .map(|k| (b'a' + (k * 3 % 26) as u8) as char)
            .collect();
        c.client_secret_hash = Some(SecretString::new(secret.as_str()));
        let regs = [RegisteredClient::new(&c, true)];
        let sector = regs[0]
            .sector_identifier()
            .expect("fixture has a sector")
            .as_str()
            .to_owned();
        let found = find_marked_without_listing(&ConsistencyInput::new(&regs, &[]));
        // 欄が増えたらここがビルドで落ちる。
        let Inconsistency { client_id, reason } = found[0];
        assert_eq!(client_id.as_str(), "h");
        assert_eq!(reason, InconsistencyReason::MarkedWithoutListing);
        for out in [format!("{found:?}"), format!("{found:#?}")] {
            assert!(
                !out.contains(secret.as_str()),
                "debug output shows the hash"
            );
            assert!(
                !out.contains(sector.as_str()),
                "debug output shows the sector"
            );
        }
    }

    #[test]
    fn ocl62_check_consistency_returns_both_kinds_with_reasons() {
        let a = reg_marked("a", false);
        let b = reg_marked("b", true);
        let ok = reg_marked("ok", true);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&b, true),
            RegisteredClient::new(&ok, true),
        ];
        let l = [listed("a", true, 1, 2), listed("ok", true, 1, 2)];
        let found = check_consistency(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["a", "b"]);
        assert_eq!(found[0].reason(), InconsistencyReason::ListedWithoutMark);
        assert_eq!(found[1].reason(), InconsistencyReason::MarkedWithoutListing);
    }

    #[test]
    fn check_consistency_exact_match_reports_both_sides() {
        let m = reg_marked("abc", true);
        let regs = [RegisteredClient::new(&m, true)];
        let l = [listed("ABC", true, 1, 2)];
        let found = check_consistency(&ConsistencyInput::new(&regs, &l));
        assert_eq!(ids(&found), ["ABC", "abc"]);
    }

    // 以降の ocl62_ 試験は、有効/無効の仮の扱いを固定する（OCL-62。決めるのは人。ACPT-7）。
    fn kinds(found: &[Inconsistency<'_>]) -> Vec<(String, InconsistencyReason)> {
        found
            .iter()
            .map(|f| (f.client_id().as_str().to_owned(), f.reason()))
            .collect()
    }

    #[test]
    fn ocl62_check_consistency_returns_empty_for_consistent_set() {
        // 仮の扱いを固定する試験。一覧の順と登録の順を変える。
        let a = reg_marked("a", true);
        let b = reg_marked("b", true);
        let c = reg_marked("c", true);
        let n = reg_marked("n", false);
        let regs = [
            RegisteredClient::new(&a, true),
            RegisteredClient::new(&b, true),
            RegisteredClient::new(&n, true),
            RegisteredClient::new(&c, true),
        ];
        let l = [
            listed("c", true, 1, 2),
            listed("a", true, 3, 4),
            listed("b", true, 5, 6),
        ];
        assert!(check_consistency(&ConsistencyInput::new(&regs, &l)).is_empty());
    }

    #[test]
    fn ocl62_check_consistency_returns_empty_for_empty_input() {
        // 仮の扱いを固定する試験。
        assert!(check_consistency(&ConsistencyInput::new(&[], &[])).is_empty());
    }

    #[test]
    fn ocl62_consistent_pair_is_empty_for_every_enabled_combination() {
        // 仮の扱い: 登録と一覧の有効/無効の食い違いを第 3 の理由として返さない。
        let a = reg_marked("a", true);
        for reg_enabled in [true, false] {
            for listed_enabled in [true, false] {
                let regs = [RegisteredClient::new(&a, reg_enabled)];
                let l = [listed("a", listed_enabled, 1, 2)];
                let input = ConsistencyInput::new(&regs, &l);
                assert!(
                    check_consistency(&input).is_empty(),
                    "reg_enabled={reg_enabled} listed_enabled={listed_enabled}"
                );
            }
        }
    }

    #[test]
    fn ocl62_disabled_listed_entry_counts_as_listed_for_b() {
        // 仮の扱い: 一覧側の無効の項目も (B) では「一覧にある」と数える（報告する側に倒していない規則）。
        let a = reg_marked("a", true);
        let regs = [RegisteredClient::new(&a, true)];
        let l = [listed("a", false, 1, 2)];
        let input = ConsistencyInput::new(&regs, &l);
        assert!(find_marked_without_listing(&input).is_empty());
        assert!(check_consistency(&input).is_empty());
    }

    #[test]
    fn ocl62_disabled_flags_do_not_suppress_mismatches() {
        // 仮の扱い: 有効/無効は (A)(B) の結果を抑えない。
        let x = reg_marked("x", false);
        let y = reg_marked("y", true);
        for enabled in [true, false] {
            let regs = [
                RegisteredClient::new(&x, enabled),
                RegisteredClient::new(&y, enabled),
            ];
            let l = [listed("x", enabled, 1, 2)];
            let found = check_consistency(&ConsistencyInput::new(&regs, &l));
            assert_eq!(
                kinds(&found),
                [
                    ("x".to_owned(), InconsistencyReason::ListedWithoutMark),
                    ("y".to_owned(), InconsistencyReason::MarkedWithoutListing),
                ],
                "enabled={enabled}"
            );
        }
    }

    #[test]
    fn ocl62_disabled_registration_is_judged_like_enabled() {
        // 仮の扱い: 無効の登録も有効と同じ規則で判定する。
        let on = reg_marked("on", true);
        let off = reg_marked("off", true);
        let plain = reg_marked("plain", false);
        let regs = [
            RegisteredClient::new(&on, false),
            RegisteredClient::new(&off, false),
            RegisteredClient::new(&plain, false),
        ];
        let l = [listed("on", true, 1, 2), listed("plain", true, 3, 4)];
        let found = check_consistency(&ConsistencyInput::new(&regs, &l));
        assert_eq!(
            kinds(&found),
            [
                ("plain".to_owned(), InconsistencyReason::ListedWithoutMark),
                ("off".to_owned(), InconsistencyReason::MarkedWithoutListing),
            ]
        );
    }
}
