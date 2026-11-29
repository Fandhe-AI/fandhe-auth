//! 画面ごとの到達の規則の型と、到達の条件の検査関数（TASK-770 の 1/8・2/8）。
//!
//! 責務表の区分は「画面」（`D-2026-11-21-7`）。利用者ごとに変わる画面は、認証セッションが
//! 有効なときだけ描画に進み、他の状態はログインの誘導へ送る（`UISF-1`・`SESS-44`）。
//! 本モジュールは、その判定の意味を表す型と、規則と状態から判定の意味を返す関数を持つ。
//!
//! 画面の描画・稼働、状態コードと `Location` の出力、文言は組込み先（Hub の `ASCR`）が行う。
//! 本体は判定の意味だけを返す（`A-2026-10-30-11`・`D-2026-10-30-1`・`LIB-3`）。
//! HTTP の型・Hub の型・DB の型は出さず、時刻・乱数も読まない（`DPOL-1`）。
//!
//! 状態の判別（Cookie の解析・DB の照会。同名の Cookie が 2 つある要求を含む）は、
//! `SESS-4` の本体の部分（仮称 `SessionResolver::resolve`）で扱い、本モジュールでは行わない
//! （TODO(TASK-217): resolver の結果型との関係を決める）。応答の実行は Hub（`ARUN-36`）。
//! 同名の Cookie が 2 つある要求は、値が有効でも「セッション値なし」として扱う
//! （`SESS-4`。fail-closed）。
//!
//! ステータス: `UISF-1` の確定の範囲は PoC-12 の SSR の 3 画面 x 5 状態の応答の検査で、
//! ブラウザの描画の確認ではない。根拠は旧構成の PoC の証拠で、新しい構成では未確認で、
//! 確認は `PoC-15` または Hub の `PoC-38` 以降（`D-2026-10-30-2`）。確定のまま残す扱いは
//! `Q-2026-10-30-4` の推奨で、`D-2026-10-30-3` の (3)(ア) で決まっている。
//! PoC の絶対期限切れは `SESS-4`・`SESS-44` の確定の範囲に含み、24 時間・無操作の期限と
//! 新しい `sid` の経路は `SESS-21`（検討中）。
//!
//! 到達の条件の検査関数 [`ScreenAccessRule::decide`] は #5787（2/8）で実装済み。
//!
//! # 区分の一覧（#5788。3/8）
//!
//! 一覧の正は型 [`Screen`] と [`Screen::access_rule`] で、下の表は同じ内容の文書である。
//! 試験が表と型の一致を確かめる。経路の文字列は持たない（経路名の最終は持ち越し。
//! `D-2026-10-17-54`・Hub `ASCR-71`）。名前は仮称。
//!
//! | 画面 | 規則 | 根拠 |
//! |---|---|---|
//! | `Screen::Home` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//! | `Screen::Passkeys` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//! | `Screen::Sessions` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//! | `Screen::DirectLogin` | `SessionNotRequired` | `ASCR-8`・`UISF-6` |
//! | `Screen::PendingAuthorizationLogin` | `SessionNotRequired` | `LGUI-5` |
//! | `Screen::Recovery` | `SessionNotRequired` | `UISF-16`・`UISF-26` |
//! | `Screen::InviteAcceptance` | `SessionNotRequired` | `IRUI-6`・`UISF-28` |
//! | `Screen::ReinviteAcceptance` | `SessionNotRequired` | `IRUI-19` |
//!
//! ステータス: 確定の範囲は `UISF-1` の 3 画面（`Home`・`Passkeys`・`Sessions`）だけ。
//! 残りの行の根拠は検討中で、確定と読まない（`ACPT-7`）。`ASCR-8` は Hub の ID（値は写さない）。
//!
//! 一覧の外（2 値の規則に収まらず、人の判断が要る。この段で規則の列挙子を足さない）:
//! 入口（セッションの有無で振る舞いが変わる。Hub `ASCR-6`）、管理者の操作画面
//! （管理者かの認可の判定を持つ。`IRUI-21`・`HAPR-20`）、ユーザーコードの入力・承認の画面
//! （ログインを共通の画面へ任せる。`DVUI-2`・`UISF-6`）、エージェントの一覧の画面
//! （セッションが無いときの原文が無い。`DVUI-23`）、認可の誤りの画面（到達先の画面ではない。
//! `LGUI-14`）、状態を変える操作（画面ではなく Gate の対象。`CSRF-5`）。
//!
//! 組込み先は、一覧に無い画面と知らない列挙子を `RequiresSession` の側へ倒す（fail-closed）。
//! 画面の描画と状態コードの出力は Hub が行う（`ARUN-36`・`ASCR`）。
//!
//! 後続の sub-issue: 登録の導線の規則（#5789）、導線の列挙と走査（#5790）、負の試験（#5791）、
//! 契約テスト（#5792）、使い方の文書（#5793）。

/// 画面の要求時の認証セッションの状態（`UISF-1` の 5 状態）。
///
/// 状態の判別（Cookie の解析・DB の照会）は `SESS-4` の本体の部分（仮称
/// `SessionResolver::resolve`）で扱い、ここでは行わない。
/// 値は区分だけで、セッション値などの秘密値は持たない（`SECR-23`）。
///
/// 描画に至る状態は [`SessionState::Valid`] の 1 つだけである（`SESS-44`）。
/// 期限切れのうち PoC の絶対期限切れは `SESS-4` の範囲で、24 時間・無操作の期限は
/// `SESS-21`（検討中）。
///
/// 認証セッションを DB から引けない間（DB に届かない間）の状態は、この 5 状態に丸めない。
/// その間の拒否の形は `AVLB-22`（検討中）が持つ（`SESS-44` の確定の範囲の外）。
/// TODO(TASK-551): 拒否の形を実装するときに、この型との関係を決める。
///
/// TODO(TASK-217): resolver の結果型と本型の関係（結果型にまとめるか、変換を 1 か所に限るか）を
/// 決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionState {
    /// 有効な認証セッション。
    Valid,
    /// Cookie がない（同名 Cookie が 2 つある要求を含む。`SESS-4`）。
    NoCookie,
    /// 失効している。
    Revoked,
    /// 期限切れ。PoC の絶対期限切れは `SESS-4` の範囲で、24 時間・無操作の期限は
    /// `SESS-21`（検討中）。
    Expired,
    /// セッション値の形が不正。
    Malformed,
}

impl SessionState {
    /// 描画に進んでよい状態かを返す。`Valid` だけが `true`（`UISF-1`・`SESS-44`）。
    ///
    /// 判定の関数 [`ScreenAccessRule::decide`] は「その他は描画」の腕を書かず、この関数を起点に組む。
    #[must_use]
    pub const fn is_valid(self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// 画面ごとの到達の規則（型名は仮称）。
///
/// どの画面がどの規則かは [`Screen::access_rule`] が持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScreenAccessRule {
    /// 利用者ごとに変わる画面。描画は有効な認証セッションのときだけ（`UISF-1`・`SESS-44`）。
    RequiresSession,
    /// 利用者ごとに変わらない画面。セッションの状態を描画の条件にしない。
    SessionNotRequired,
}

impl ScreenAccessRule {
    /// 規則と要求時の状態から、到達の判定の意味を返す（`UISF-1`・`SESS-44`）。
    ///
    /// - [`ScreenAccessRule::RequiresSession`]: [`SessionState::Valid`] のときだけ
    ///   [`AccessDecision::Render`]、他の 4 状態は [`AccessDecision::RedirectToLogin`]。
    /// - [`ScreenAccessRule::SessionNotRequired`]: 常に [`AccessDecision::Render`]。
    ///
    /// 同じ入力には同じ出力を返す純粋関数で、時刻・乱数・I/O を読まない（`DPOL-1`）。
    /// 入力は規則と状態の 2 つだけで、全 10 通りは判定表の試験が持つ。
    /// 判定を外す feature・`cfg`・環境変数は持たない。`DPOL-28`（検討中）の CI の走査はまだ無い
    /// （TODO(TASK-676): 走査を作る）。`SessionState` の知らない列挙子は
    /// `is_valid()` が `false` になり、`RedirectToLogin` へ倒れる（fail-closed）。
    ///
    /// 返すのは判定の意味だけで、状態コード・`Location`・描画の実行は Hub が行う
    /// （`ARUN-36`・`ASCR`）。状態の判別（Cookie の解析・DB の照会）はこの関数の外（`SESS-4`。
    /// TODO(TASK-217)）。DB に届かない間は、この関数へ渡す前に 5 状態へ丸めない
    /// （`AVLB-22`。TODO(TASK-551)）。`Expired` の 24 時間・無操作の期限は `SESS-21`（検討中）で、
    /// 確定の範囲の外。
    ///
    /// `UISF-3` との関係（この段の範囲）: 返す値は `Render` と `RedirectToLogin` だけで、
    /// 登録の入口へ送る結果を持たない。登録の入口は招待の受け取りだけという規則は #5789、
    /// 他の導線が 0 件であることの列挙と走査は #5790、画面での確認は Hub の `ASCR-65` に残る。
    /// `UISF-3` は検討中である。
    #[must_use]
    pub const fn decide(self, state: SessionState) -> AccessDecision {
        match self {
            Self::RequiresSession => {
                if state.is_valid() {
                    AccessDecision::Render
                } else {
                    AccessDecision::RedirectToLogin
                }
            }
            Self::SessionNotRequired => AccessDecision::Render,
        }
    }
}

/// 画面の区分の一覧の 1 件（名前は仮称。`TASK-770` の 3/8）。
///
/// 経路の文字列・秘密値は持たない。列挙子を足すときは [`Screen::ALL`]・
/// [`Screen::access_rule`]・module doc の表・試験を一緒に直す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Screen {
    /// 利用者の home。確定の範囲（`UISF-1`・`SESS-44`・`CSRF-24`）。
    Home,
    /// passkey の一覧。確定の範囲（`UISF-1`・`SESS-44`・`CSRF-24`）。
    Passkeys,
    /// セッションの一覧。確定の範囲（`UISF-1`・`SESS-44`・`CSRF-24`）。
    Sessions,
    /// `req` なしのログイン（`ASCR-8`・`UISF-6`。検討中）。
    DirectLogin,
    /// `req` 付きのログイン・再認証（`LGUI-5`。検討中）。
    PendingAuthorizationLogin,
    /// 復旧の画面（`UISF-16`・`UISF-26`。検討中）。
    Recovery,
    /// 招待の受け取り（`IRUI-6`・`UISF-28`。検討中）。
    InviteAcceptance,
    /// 再招待の受け取り（`IRUI-19`。検討中）。
    ReinviteAcceptance,
}

impl Screen {
    /// 一覧の全件。
    pub const ALL: [Screen; 8] = [
        Self::Home,
        Self::Passkeys,
        Self::Sessions,
        Self::DirectLogin,
        Self::PendingAuthorizationLogin,
        Self::Recovery,
        Self::InviteAcceptance,
        Self::ReinviteAcceptance,
    ];

    /// 画面の到達の規則を返す。wildcard の腕は書かず、列挙子の追加は compile error で気づく。
    #[must_use]
    pub const fn access_rule(self) -> ScreenAccessRule {
        match self {
            Self::Home | Self::Passkeys | Self::Sessions => ScreenAccessRule::RequiresSession,
            Self::DirectLogin
            | Self::PendingAuthorizationLogin
            | Self::Recovery
            | Self::InviteAcceptance
            | Self::ReinviteAcceptance => ScreenAccessRule::SessionNotRequired,
        }
    }
}

/// 到達の判定の意味（`UISF-1`）。
///
/// 状態コード・経路の文字列は持たない。出力の実行は組込み先（Hub の `ASCR`）で、
/// 経路名の最終は持ち越し（`D-2026-10-17-54`）。
///
/// 組込み先は、知らない列挙子（`non_exhaustive` の wildcard の腕）を描画しない側へ倒す
/// （fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessDecision {
    /// 本人の画面を描画してよい。
    Render,
    /// ログインの誘導（既定の遷移先）へ送る。
    RedirectToLogin,
}

// DPOL-1: `decide`・`is_valid` を `const fn` に保つ見張り。`const` を外すとここで compile error になる。
const _: () = assert!(matches!(
    ScreenAccessRule::RequiresSession.decide(SessionState::Expired),
    AccessDecision::RedirectToLogin
));
const _: () = assert!(!SessionState::Expired.is_valid());
const _: () = assert!(matches!(
    Screen::Home.access_rule(),
    ScreenAccessRule::RequiresSession
));

#[cfg(test)]
mod tests {
    use super::*;

    const NON_VALID: [SessionState; 4] = [
        SessionState::NoCookie,
        SessionState::Revoked,
        SessionState::Expired,
        SessionState::Malformed,
    ];

    // UISF-1: 描画に至る状態は Valid の 1 つだけ。
    #[test]
    fn uisf_1_only_valid_is_valid() {
        assert!(SessionState::Valid.is_valid());
    }

    // UISF-1・SESS-4（SESS-44）: Expired を含む有効でない 4 状態は描画に進めない。
    #[test]
    fn sess_44_non_valid_states_are_not_valid() {
        for s in NON_VALID {
            assert!(!s.is_valid(), "{s:?}");
        }
    }

    // UISF-1: 規則・判定の意味の列挙子が区別できる。
    #[test]
    fn uisf_1_variants_are_distinct() {
        assert_ne!(
            ScreenAccessRule::RequiresSession,
            ScreenAccessRule::SessionNotRequired
        );
        assert_ne!(AccessDecision::Render, AccessDecision::RedirectToLogin);
    }

    const ALL_STATES: [SessionState; 5] = [
        SessionState::Valid,
        SessionState::NoCookie,
        SessionState::Revoked,
        SessionState::Expired,
        SessionState::Malformed,
    ];

    const ALL_RULES: [ScreenAccessRule; 2] = [
        ScreenAccessRule::RequiresSession,
        ScreenAccessRule::SessionNotRequired,
    ];

    // UISF-1: 認証の要る画面は Valid のときだけ描画する。
    #[test]
    fn uisf_1_requires_session_renders_only_when_valid() {
        assert_eq!(
            ScreenAccessRule::RequiresSession.decide(SessionState::Valid),
            AccessDecision::Render
        );
    }

    // SESS-44: 有効でない 4 状態の到達は拒否してログインの誘導へ送る。
    #[test]
    fn sess_44_requires_session_redirects_non_valid_states() {
        for s in NON_VALID {
            assert_eq!(
                ScreenAccessRule::RequiresSession.decide(s),
                AccessDecision::RedirectToLogin,
                "{s:?}"
            );
        }
    }

    // UISF-1: セッション不要の画面は状態を条件にしない。
    #[test]
    fn uisf_1_session_not_required_renders_in_all_states() {
        for s in ALL_STATES {
            assert_eq!(
                ScreenAccessRule::SessionNotRequired.decide(s),
                AccessDecision::Render,
                "{s:?}"
            );
        }
    }

    // UISF-1: 2 規則 x 5 状態の判定表が期待と全件一致する。
    #[test]
    fn uisf_1_decision_table_is_fixed() {
        use AccessDecision::{RedirectToLogin, Render};
        use ScreenAccessRule::{RequiresSession, SessionNotRequired};
        use SessionState::{Expired, Malformed, NoCookie, Revoked, Valid};
        let table = [
            (RequiresSession, Valid, Render),
            (RequiresSession, NoCookie, RedirectToLogin),
            (RequiresSession, Revoked, RedirectToLogin),
            (RequiresSession, Expired, RedirectToLogin),
            (RequiresSession, Malformed, RedirectToLogin),
            (SessionNotRequired, Valid, Render),
            (SessionNotRequired, NoCookie, Render),
            (SessionNotRequired, Revoked, Render),
            (SessionNotRequired, Expired, Render),
            (SessionNotRequired, Malformed, Render),
        ];
        assert_eq!(table.len(), ALL_RULES.len() * ALL_STATES.len());
        for (rule, state, want) in table {
            assert_eq!(rule.decide(state), want, "{rule:?} {state:?}");
        }
    }

    // 列挙子の追加のガード（UISF-3 を満たした根拠ではない）。AccessDecision に列挙子を足すと、
    // この match が（同じ crate 内では wildcard なしで網羅を強いられ）コンパイルできなくなり、
    // 足した者に UISF-3（登録の入口へ送る結果を持たない）の見直しを促す。
    // UISF-3 本体は #5789・#5790 と Hub の ASCR-65 に残る。
    #[test]
    fn access_decision_variants_are_reviewed_when_added() {
        for rule in ALL_RULES {
            for s in ALL_STATES {
                match rule.decide(s) {
                    AccessDecision::Render | AccessDecision::RedirectToLogin => {}
                }
            }
        }
    }

    // 区分の一覧: 位置の割り当て（wildcard なし）。列挙子を足すと compile error になる。
    // 足したら ALL・module doc の表・この関数・期待の表を一緒に直す。
    const fn index(s: Screen) -> usize {
        match s {
            Screen::Home => 0,
            Screen::Passkeys => 1,
            Screen::Sessions => 2,
            Screen::DirectLogin => 3,
            Screen::PendingAuthorizationLogin => 4,
            Screen::Recovery => 5,
            Screen::InviteAcceptance => 6,
            Screen::ReinviteAcceptance => 7,
        }
    }

    // UISF-1: ALL は全列挙子を重複なく網羅する。
    #[test]
    fn uisf_1_screen_all_is_exhaustive_and_unique() {
        for (i, s) in Screen::ALL.iter().enumerate() {
            assert_eq!(index(*s), i, "{s:?}");
        }
    }

    // UISF-1・SESS-44: 規則の固定（期待の表は別に持つ）。
    #[test]
    fn uisf_1_screen_rules_are_fixed() {
        use ScreenAccessRule::{RequiresSession as R, SessionNotRequired as N};
        let want = [R, R, R, N, N, N, N, N];
        for s in Screen::ALL {
            assert_eq!(s.access_rule(), want[index(s)], "{s:?}");
        }
        for s in [Screen::Home, Screen::Passkeys, Screen::Sessions] {
            for st in ALL_STATES {
                let d = s.access_rule().decide(st);
                if st == SessionState::Valid {
                    assert_eq!(d, AccessDecision::Render, "{s:?}");
                } else {
                    assert_eq!(d, AccessDecision::RedirectToLogin, "{s:?} {st:?}");
                }
            }
        }
        for s in &Screen::ALL[3..] {
            for st in ALL_STATES {
                assert_eq!(s.access_rule().decide(st), AccessDecision::Render, "{s:?}");
            }
        }
    }

    // 文書（module doc の表）と型の一致。表が 0 行なら失敗する。
    #[test]
    fn screen_doc_table_matches_code() {
        let src = include_str!("screen_access.rs");
        let mut rows = 0;
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("//! | `Screen::") else {
                continue;
            };
            let cols: Vec<&str> = rest.split('|').map(str::trim).collect();
            assert_eq!(cols.len(), 4, "{line}");
            let name = cols[0].trim_end_matches('`');
            let rule = cols[1].trim_matches('`');
            let screen = Screen::ALL
                .iter()
                .find(|s| format!("{s:?}") == name)
                .unwrap_or_else(|| panic!("unknown screen {name}"));
            assert_eq!(format!("{:?}", screen.access_rule()), rule, "{name}");
            let ids = cols[2];
            assert!(
                ids.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
                    .any(|t| t.split_once('-').is_some_and(|(a, b)| {
                        !a.is_empty()
                            && a.chars().all(|c| c.is_ascii_uppercase())
                            && !b.is_empty()
                            && b.chars().all(|c| c.is_ascii_digit())
                    })),
                "no spec id: {line}"
            );
            rows += 1;
        }
        assert_eq!(rows, Screen::ALL.len());
    }
}
