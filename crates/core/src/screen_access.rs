//! 画面ごとの到達の規則の型と、到達の条件の検査関数（TASK-770 の 1/8〜4/8）。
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
//! 一覧は `UISF-1` の 3 画面（利用者ごとに変わる画面）だけである。一覧の正は型 [`Screen`] と
//! [`Screen::access_rule`] で、下の表は同じ内容の文書である。試験が表と型の一致を確かめる。
//! 経路の文字列は持たない（経路名の最終は持ち越し。`D-2026-10-17-54`・Hub `ASCR-71`）。名前は仮称。
//!
//! | 画面 | 規則 | 根拠 |
//! |---|---|---|
//! | `Screen::Home` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//! | `Screen::Passkeys` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//! | `Screen::Sessions` | `RequiresSession` | `UISF-1`・`SESS-44`・`CSRF-24` |
//!
//! ステータス: 根拠の `UISF-1`・`SESS-44`・`CSRF-24` は原文で確定（確定の範囲は `UISF-1` の
//! 3 画面）。3 画面以外の区分は、spec に一覧として明記が無く、確定と読まない（`ACPT-7`）。
//!
//! `RequiresSession` は、この 3 画面では `Valid` が描画の条件を満たす。一覧の外の画面は、
//! この規則で「描画してよい」と読ませない（下の「一覧の外」）。画面の描画と状態コードの出力は
//! Hub が行う（`ARUN-36`・`ASCR`）。一覧に無い画面と知らない列挙子の既定は未定（#5788）。
//! 描画の側へは倒さない。
//!
//! # 一覧の外（#5788）
//!
//! 次は一覧に入れない。2 値の規則に収まらないか、有効なセッションのときの扱いが原文に無く、
//! 区分は人が決める（#5788）。この段で規則の列挙子を足さない。
//!
//! 前提が「セッション無し」の画面（有効なセッションのときの扱いは原文なし。区分は人が決める。#5788）:
//!
//! - ログイン（`req` なし）: 根拠 `UISF-6`（確定）・Hub `ASCR-8`（値・status は写さない）
//! - `req` 付きのログイン（`LGUI-5` の `login` モード）: 根拠 `LGUI-5`（確定。前提は
//!   「認証セッションがない本人」）
//! - 復旧コードの入力の画面: 根拠 `UISF-16`・`UISF-26`（検討中。前提は「ログアウトの状態」）
//! - 招待の受け取り: 根拠 `IRUI-6`・`UISF-28`（検討中。招待の値の検査は別に要る。`LIFE-4`）
//! - 再招待の受け取り: 根拠 `IRUI-19`（検討中）
//!
//! その他:
//!
//! - 再認証の画面（`LGUI-6` の `reauth` モード）: 本人の認証セッションが前提で、別の本人の
//!   passkey を受けない（`LGUI-10`）。区分は人が決める: 本人に結び付いた表示か、`CSRF-24` の
//!   対象か（#5788）
//! - 復旧コードを受理した後の画面（復旧セッションでの新しい passkey の登録）: 復旧セッションは
//!   新しい passkey の登録だけを許す（`IRUI-15`・`LIFE-29`）。区分は人が決める（#5788）
//! - 新しい復旧コードの表示: `IRUI-17`・`LIFE-27`。秘密値を一度だけ出す画面で、まだどの区分にも
//!   入っていない（#5788）
//! - 入口（セッションの有無で振る舞いが変わる。Hub `ASCR-6`）
//! - 管理者の操作画面: 管理者かの認可の判定を持つ（`IRUI-21`・`HAPR-20`）。有効なセッションが
//!   あっても別にサーバー側の拒否が要る
//! - ユーザーコードの入力・承認の画面（ログインを共通の画面へ任せる。`DVUI-2`・`UISF-6`）
//! - エージェントの一覧の画面（セッションが無いときの原文が無い。`DVUI-23`）
//! - 認可の誤りの画面（到達先の画面ではない。`LGUI-14`）
//! - 状態を変える操作（画面ではなく Gate の対象。`CSRF-5`）
//!
//! # 登録の導線（#5789。4/8。型の名前・置き場は仮称・提案）
//!
//! 「登録」は 2 つの意味に分けて読む（読みであり、spec の事実とは断定しない）。新しい本人を作る登録の
//! 入口は招待だけ（`UISF-3`・`UISF-28`・`LIFE-5`・`LIFE-10`・`IRUI-6`）。既存の本人の新しい passkey の
//! 登録は、復旧コードの受理の後の復旧セッションと再招待（`LIFE-29`・`IRUI-15`・`IRUI-19`・`LIFE-41`）。
//! 型 [`RegistrationEntry`] は導線を 3 種類に限り、規則 [`RegistrationEntryRule`] は導線を示せない
//! 出所を拒否する。承認画面を表す導線は型に無く、承認画面から [`RegistrationEntryDecision::Proceed`] を
//! 得る値を作れない（`UISF-27`）。承認画面に登録の操作が 0 個であることの確認は Hub の `ASCR` の
//! 画面の試験と #5790 の走査に残る。
//!
//! | 導線 | 本人を作るか | 根拠 |
//! | --- | --- | --- |
//! | `RegistrationEntry::Invitation` | 作る | `UISF-3`・`UISF-28`・`LIFE-10`・`IRUI-6` |
//! | `RegistrationEntry::Recovery` | 作らない（既存の本人） | `LIFE-29`・`IRUI-15` |
//! | `RegistrationEntry::Reinvite` | 作らない（既存の本人） | `IRUI-19`・`LIFE-41`・`LIFE-20` |
//!
//! 導線の一覧の外（列挙子に足さない。区分は人が決める。#5789・#5790）:
//!
//! - bootstrap による最初の管理者の登録（`LIFE-1`・`LIFE-5`。`IRUI-6` の前提との関係）
//! - 外部ログインで作られた本人の最初の passkey の登録（`IDLK-12`・`IDLK-13`・`IDLK-22`・`IDLK-23`・`PKEY-42`）
//! - ログイン済みの本人の passkey の追加（`PKEY-3`。追加のモードで、新しい登録の導線ではないという読み）
//!
//! spec の食い違い（解決しない。要対応）: `UISF-28` の「外部 IdP による登録の導線は 0 件」と
//! `IDLK-12`・`IDLK-13`・`LIFE-5`・`LIFE-20` の追記、および `UISF-3`・`UISF-28` の「入口は招待だけ」と
//! `TASK-770` の「招待・復旧・再招待」。ステータス: `UISF-3`・`UISF-27`・`UISF-28` は検討中で、
//! 満たしたとも確定とも書かない（`ACPT-7`）。
//!
//! 後続の sub-issue: 導線の列挙と走査（#5790）、負の試験（#5791）、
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
    ///
    /// 現在の一覧（`Screen`）のどの画面もこの規則を使わない（#5788 で区分を決めるまで）。
    /// #5787（2/8）で入った規則の判定として残す。
    ///
    /// セッションの条件だけを表す。招待の値（`UISF-28`・`LIFE-4`）や復旧コード（`UISF-16`）の
    /// 検査は、この規則とは別に要る。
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
    /// 登録の入口へ送る結果を持たない。登録の導線の規則は [`RegistrationEntryRule`]（#5789）、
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
/// `UISF-1` の 3 画面だけを持つ。一覧に入れない画面は module doc の「一覧の外」。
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
}

impl Screen {
    /// 一覧の全件。
    pub const ALL: [Screen; 3] = [Self::Home, Self::Passkeys, Self::Sessions];

    /// 画面の到達の規則を返す。wildcard の腕は書かず、列挙子の追加は compile error で気づく。
    #[must_use]
    pub const fn access_rule(self) -> ScreenAccessRule {
        match self {
            Self::Home | Self::Passkeys | Self::Sessions => ScreenAccessRule::RequiresSession,
        }
    }
}

/// 到達の判定の意味（`UISF-1`）。
///
/// 状態コード・経路の文字列は持たない。出力の実行は組込み先（Hub の `ASCR`）で、
/// 経路名の最終は持ち越し（`D-2026-10-17-54`）。
///
/// 組込み先が知らない列挙子を受けたときの扱いは未定（#5788）。描画の側へは倒さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessDecision {
    /// セッションの条件は満たす。描画してよい（`RequiresSession` では `Valid` のとき）。
    ///
    /// セッションの条件だけの結果で、招待の値（`UISF-28`・`LIFE-4`）や復旧コード（`UISF-16`）の
    /// 検査、管理者かの認可（`HAPR-20`）は含まない。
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
// DPOL-1: `RegistrationEntryRule::decide` を `const fn` に保つ見張り。
const _: () = assert!(matches!(
    RegistrationEntryRule::decide(None),
    RegistrationEntryDecision::Refuse
));
const _: () = assert!(matches!(
    Screen::Home.access_rule(),
    ScreenAccessRule::RequiresSession
));

/// 登録（passkey の新規登録）を始めてよい導線の種類（`UISF-3`・`UISF-28`。#5789。名前は仮称）。
///
/// 種類だけを持ち、招待の値・再招待の値・復旧コードは持たない（`SECR-23`）。
/// 画面の描画・遷移は組込み先（Hub の `ASCR`）で、本体は判定の意味だけを返す（`LIB-3`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationEntry {
    /// 招待の受け取り。新しい本人を作る（`UISF-3`・`UISF-28`・`LIFE-10`・`IRUI-6`）。
    Invitation,
    /// 復旧セッションでの新しい passkey の登録。既存の本人（`LIFE-29`・`IRUI-15`）。
    Recovery,
    /// 再招待の受け取り。既存の本人で、運用コマンドの再招待を含む（`IRUI-19`・`LIFE-41`・`LIFE-20`）。
    Reinvite,
}

impl RegistrationEntry {
    /// 全導線（3 種類）。
    pub const ALL: [Self; 3] = [Self::Invitation, Self::Recovery, Self::Reinvite];
}

/// 登録の導線の規則（`UISF-27`・`UISF-28`。#5789。名前は仮称）。
///
/// 導線は [`RegistrationEntry`] の 3 種類だけで、導線を示せない出所は拒否する（fail-closed）。
/// 判定を外す feature・`cfg`・環境変数は作らない（`DPOL-28`・`DPOL-30`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationEntryRule;

impl RegistrationEntryRule {
    /// 出所が導線なら [`RegistrationEntryDecision::Proceed`]、導線が無い（`None`）なら
    /// [`RegistrationEntryDecision::Refuse`] を返す。
    ///
    /// ログイン画面・承認画面・ホーム・外部 IdP・password・メールのリンクなど導線を示さない出所は、
    /// 呼び出し側（#5790）が `None` に写す想定である。時刻・乱数・I/O を読まない（`DPOL-1`）。
    #[must_use]
    pub const fn decide(entry: Option<RegistrationEntry>) -> RegistrationEntryDecision {
        match entry {
            Some(e) => RegistrationEntryDecision::Proceed(e),
            None => RegistrationEntryDecision::Refuse,
        }
    }
}

/// 登録の導線の判定の意味。状態コード・経路・文言は持たない（Hub の `ASCR`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationEntryDecision {
    /// 導線の条件だけを満たした。
    ///
    /// 招待の値の有無・形・使用済み・期限（`LIFE-4`・`UISF-31`）、復旧セッションの有効性
    /// （`LIFE-29`）、再招待の値（`LIFE-42`）の検査は含まない。
    Proceed(RegistrationEntry),
    /// 登録に進めない。入力欄を出さない表示にする（実行は Hub）。
    Refuse,
}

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
    // UISF-3 本体は RegistrationEntryRule（#5789）・#5790 と Hub の ASCR-65 に残る。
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
        }
    }

    // UISF-1: ALL は全列挙子を重複なく網羅する。
    #[test]
    fn uisf_1_screen_all_is_exhaustive_and_unique() {
        for (i, s) in Screen::ALL.iter().enumerate() {
            assert_eq!(index(*s), i, "{s:?}");
        }
    }

    // UISF-1: 一覧は 3 画面だけで、全て RequiresSession（期待の表は別に持つ）。
    #[test]
    fn uisf_1_list_is_three_screens_requiring_session() {
        use ScreenAccessRule::RequiresSession as R;
        let want = [R, R, R];
        assert_eq!(Screen::ALL.len(), want.len());
        for s in Screen::ALL {
            assert_eq!(s.access_rule(), want[index(s)], "{s:?}");
        }
    }

    // UISF-1・SESS-44: 3 画面（Home・Passkeys・Sessions）は Valid のときだけ描画する。
    #[test]
    fn uisf_1_three_screens_render_only_when_valid() {
        for s in Screen::ALL {
            for st in ALL_STATES {
                let d = s.access_rule().decide(st);
                if st == SessionState::Valid {
                    assert_eq!(d, AccessDecision::Render, "{s:?}");
                } else {
                    assert_eq!(d, AccessDecision::RedirectToLogin, "{s:?} {st:?}");
                }
            }
        }
    }

    // 文書（module doc の表）と型の一致。表が 0 行なら失敗する。
    #[test]
    fn screen_doc_table_matches_code() {
        let src = include_str!("screen_access.rs");
        let mut rows = 0;
        let mut names = std::collections::HashSet::new();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("//! | `Screen::") else {
                continue;
            };
            let cols: Vec<&str> = rest.split('|').map(str::trim).collect();
            assert_eq!(cols.len(), 4, "{line}");
            let name = cols[0].trim_end_matches('`');
            let rule = cols[1].trim_matches('`');
            assert!(names.insert(name.to_owned()), "duplicate doc row {name}");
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

    const fn entry_index(e: RegistrationEntry) -> usize {
        match e {
            RegistrationEntry::Invitation => 0,
            RegistrationEntry::Recovery => 1,
            RegistrationEntry::Reinvite => 2,
        }
    }

    // UISF-28: 導線は 3 種類だけで、ALL は重複なく網羅する。
    #[test]
    fn uisf_28_registration_entries_are_exactly_three() {
        assert_eq!(RegistrationEntry::ALL.len(), 3);
        for (i, e) in RegistrationEntry::ALL.iter().enumerate() {
            assert_eq!(entry_index(*e), i, "{e:?}");
        }
    }

    // UISF-27・UISF-28: 導線を示せない出所は拒否する（fail-closed）。
    #[test]
    fn uisf_28_no_entry_is_refused() {
        assert_eq!(
            RegistrationEntryRule::decide(None),
            RegistrationEntryDecision::Refuse
        );
    }

    // UISF-28: 3 種類のどれも、受けた導線のまま Proceed になる。
    #[test]
    fn uisf_28_each_entry_proceeds_with_itself() {
        for e in RegistrationEntry::ALL {
            assert_eq!(
                RegistrationEntryRule::decide(Some(e)),
                RegistrationEntryDecision::Proceed(e)
            );
        }
    }

    // 列挙子の追加のガード（UISF-27・UISF-28 を満たした根拠ではない）。足すと compile error になり見直しを促す。
    #[test]
    fn registration_entry_variants_are_reviewed_when_added() {
        for e in RegistrationEntry::ALL {
            match RegistrationEntryRule::decide(Some(e)) {
                RegistrationEntryDecision::Proceed(
                    RegistrationEntry::Invitation
                    | RegistrationEntry::Recovery
                    | RegistrationEntry::Reinvite,
                )
                | RegistrationEntryDecision::Refuse => {}
            }
        }
    }

    // 文書（module doc の表）と型の一致。表が 0 行なら失敗する。
    #[test]
    fn registration_entry_doc_table_matches_code() {
        let src = include_str!("screen_access.rs");
        let mut names = std::collections::HashSet::new();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("//! | `RegistrationEntry::") else {
                continue;
            };
            let cols: Vec<&str> = rest.split('|').map(str::trim).collect();
            assert_eq!(cols.len(), 4, "{line}");
            let name = cols[0].trim_end_matches('`');
            assert!(names.insert(name.to_owned()), "duplicate doc row {name}");
            assert!(
                RegistrationEntry::ALL
                    .iter()
                    .any(|e| format!("{e:?}") == name),
                "unknown entry {name}"
            );
            let has_id = cols[2].split(['`', '・', ' ']).any(|t| {
                t.split_once('-').is_some_and(|(a, b)| {
                    !a.is_empty()
                        && a.chars().all(|c| c.is_ascii_uppercase())
                        && !b.is_empty()
                        && b.chars().all(|c| c.is_ascii_digit())
                })
            });
            assert!(has_id, "no spec id: {line}");
        }
        assert_eq!(names.len(), RegistrationEntry::ALL.len());
    }
}
