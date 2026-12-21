//! エージェントの承認画面に出す要約（`ApprovalSummary`）の型と、要約の内容の規則。
//!
//! 呼び出し元: 組込み先が、Device Authorization の要求から要約を組み立てて画面へ渡す。
//! 表示側の TASK-175 がこの型の受け手になる（2 つ目の要約の型を作らない）。
//! 描画・文言・観察の実施は組込み先の担当で、本体は規則を表す型だけを持つ
//! （`LIB-1`・`LIB-3`・`D-2026-10-30-1`）。名前はすべて仮称で、人の確認待ち。
//!
//! # 要約の内容の規則
//!
//! 1. 要約は 5 項目: クライアント・scope・申告した環境・開始の時刻（UTC）・開始の送信元
//!    （`UISF-24`。[`SummaryItem::ALL`]）。
//! 2. 項目ごとに出所（[`Provenance`]）を持つ。「エージェントの申告で、検証されていない」のは申告した環境だけ。
//!    開始の時刻と送信元はサーバーが観測した値（`DGRT-4`）、scope は要求に記録した値（`DGRT-3`）。
//!    組込み先は申告の項目を観測の項目と別の欄に出し、検証されていないことを示すラベルを付ける（`UISF-12`）。
//! 3. ラベルの文言は本体に持たない（PoC の文言も定数にしない）。
//! 4. 申告した環境は表示専用の自由文で、判定（承認の可否・scope・有効期限）の入力にしない
//!    （`ADLG-7`・`HAPR-1`）。判定の関数はこの型を引数に取らず、観測の型との相互の変換も持たない。
//!    [`DeclaredEnvironment`] は値の検査を行わない。
//! 5. 申告した環境の検査（`DGRT-33`）は本体の `AgentEnv`（`TASK-412`・#3871）が行い、長さの上限の値は
//!    `DGRT-21`（`DeviceGrantPolicy`・`TASK-417`）の側に残る。文字の拒否の範囲は `DGRT-33` の (イ) と同行の
//!    2026-12-11 の追記・追記 2（追記は `D-2026-12-11-3` の (3)(表8)、追記 2 は `D-2026-12-11-4` の (3)(e)。範囲は `D-2026-12-11-3` の (4)(h) と同じ）による。広げた分は確定の範囲の外で未試験。
//!    残りは `D-2026-12-11-3` の (5)(c)、`DGRT-33` の行を変えないこと（`D-2026-12-11-1` の (3)(問5)(ii)）と食い違わないかは `D-2026-12-11-3` の (5)(e)。
//!    この crate に検査はまだ無い。
//!    **検査を通った値を受ける口（形は未定〔提案〕）を足すまで、crate の外から [`DeclaredEnvironment`]
//!    （したがって [`ApprovalSummary`]）を作れない**: 検査していない `String` が要約に入る経路を閉じるため、
//!    作る口は crate の中の試験だけに限る（`TODO(#3871)`）。
//!    クライアント（[`RegisteredClient`]）・scope（[`RecordedScopes`]）も出所つきの型で、作る口は同様に試験だけ。
//!    検査は持ち主の TASK が持つ（scope の記録は `DGRT-3`・#1289、許可の検査は `DGRT-32`・#1286）。
//!    client_id の検査（`OCL-41`・`TASK-315`・#2148）の範囲は読みが 2 通り: (i) `OCL-41` の分担と期待の欄は
//!    sector に限らない（全クライアントに掛かる）、(ii) 前提・根拠の欄と `TASK-315` は組込み先向けの sector の話。
//!    デバイス認可への適用は `04-behavior/` に見つけていない。決定は #6235（人が決める）で、決まるまでは
//!    広い読み（全クライアントに掛かる）を、公開の口を開ける条件にする。
//! 6. 要約は出力専用で、承認・拒否の能力を持たない。確認の手順の判定は `DVUI-12`・`DVUI-13`・`DVUI-15`・
//!    `HAPR-3` が正本で、画面は結果を受けるだけ（`UISF-14`）。契約と判定の置き場は `approval_confirmation`。
//! 7. ユーザーコードを URL に含む案内の項目を持たない（`UISF-13`・`DGRT-2`）。ユーザーコードを要約に載せるかは
//!    未決で、骨組みでは持たない。載せない既定として断定しない。根拠が割れている: 承認画面は表示を求め（`UISF-24`）、
//!    エージェント側の表示と照合する案内も求める（`UISF-37`）。一方、低エントロピーの秘密値の扱いの `SECR-7`・`SECR-34` は
//!    保存の形の行で、画面に出す可否を決めない。判断は人に預ける（`TODO(#5839)`）。
//! 8. HTML へ出すときは `SafeHtml` を返す口（`to_safe_html`・`name_html`・`id_html`・`to_safe_html_each`）を使い、生の値を HTML へ連結しない（`UISF-2`・`LGUI-14`）。
//!    書式文字（双方向の制御文字など）はエスケープでは消えず、拒否は `DGRT-33`（`TODO(#3871)`）の側にある。
//! 9. 観察（`UISF-37`）の実施は組込み先と人が行い、AI・自動処理に代えない（`D-2026-10-17-51` の (1)）。
//!    観察の仕様は `docs/records/task-776.md`、手順は `docs/human-evaluation/phishing.md`。
//! 10. `UISF-38`（交換専用の scope を含む要求の別表示）は規則としてだけ置き、項目は持たない。
//!     トークン交換は MS-12 に延期されている（`D-2026-11-06-4`）ので、今実装するかは人に伺う（`TODO(#5839)`）。
//! 11. ステータス: `UISF-12`・`UISF-13`・`UISF-14`・`UISF-37`・`UISF-38` は検討中、`UISF-24` は確定の範囲つき。
//!     型を置いても、どの行も満たしたことにはならない（`ACPT-7`）。
//! 12. I/O・時刻・乱数を持たず、HTTP・組込み先・DB の型を出さない（`DPOL-1`・`LIB-3`）。
//!
//! # 申告と観測を型で取り違えにくくする
//!
//! 安定版の rustdoc は `compile_fail` のエラーコードを照合しない。別の理由で落ちていないことは、
//! 下の陽性対照（通る doctest）で確かめる。
//!
//! 申告から観測への変換は無い。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::approval_summary::{DeclaredEnvironment, StartSource};
//! fn f(d: DeclaredEnvironment) {
//!     let _ = StartSource::from(d);
//! }
//! ```
//!
//! 観測から申告への変換も無い（送信元）。
//!
//! ```compile_fail,E0277
//! use std::net::{IpAddr, Ipv4Addr};
//! use fandhe_auth_core::approval_summary::{DeclaredEnvironment, StartSource};
//! let s = StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
//! let _ = DeclaredEnvironment::from(s);
//! ```
//!
//! 観測から申告への変換も無い（開始の時刻）。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::approval_summary::{DeclaredEnvironment, StartedAt};
//! let t = StartedAt::from_unix_millis_utc(0);
//! let _ = DeclaredEnvironment::from(t);
//! ```
//!
//! `Display` を持たない。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! fn f(d: DeclaredEnvironment) {
//!     let _ = format!("{}", d);
//! }
//! ```
//!
//! 検査を通さない `From<&str>` を持たない。
//!
//! ```compile_fail,E0277
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _ = DeclaredEnvironment::from("x");
//! ```
//!
//! 作る口が無いことの確認は次の 4 形（`from_unverified_declaration`・`From<String>`・`FromStr`・`Default`）だけで、
//! ほかの形は試験していない。4 形は口を一時的に足す変異（足すと FAILED になる）で確かめた。
//! `RegisteredClient`・`RecordedScopes` の `compile_fail`（6 件）は変異では確かめていない。
//! import・型名の誤りで落ちていないことは、直後の陽性対照で確かめる。
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _ = DeclaredEnvironment::from_unverified_declaration(String::new());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _ = DeclaredEnvironment::from(String::new());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _ = "x".parse::<DeclaredEnvironment>();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _ = DeclaredEnvironment::default();
//! ```
//!
//! 陽性対照（上の 4 件が import・型名の誤りで落ちていないことの確認）:
//!
//! ```
//! use fandhe_auth_core::approval_summary::DeclaredEnvironment;
//! let _: fn(&DeclaredEnvironment) -> &str = DeclaredEnvironment::as_unescaped_text;
//! let _ = DeclaredEnvironment::to_safe_html;
//! ```
//!
//! `#[non_exhaustive]` のため、wildcard なしの網羅的な match は通らない。
//!
//! ```compile_fail,E0004
//! use fandhe_auth_core::approval_summary::SummaryItem;
//! fn f(i: SummaryItem) -> u8 {
//!     match i {
//!         SummaryItem::Client => 0,
//!         SummaryItem::Scope => 1,
//!         SummaryItem::DeclaredEnvironment => 2,
//!         SummaryItem::StartedAt => 3,
//!         SummaryItem::StartSource => 4,
//!     }
//! }
//! ```
//!
//! クライアントと scope の型も、crate の外から作る口と変換を持たない。
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! let _ = RegisteredClient::from_registration(String::new(), String::new());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RecordedScopes;
//! let _ = RecordedScopes::from_recorded_request(vec![]);
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! let _ = RegisteredClient::from(String::new());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RecordedScopes;
//! let _ = RecordedScopes::default();
//! ```
//!
//! 境界の書き方の陽性対照（下の `needs_deref` と同じ形で、`Deref` を持つ型なら通る）:
//!
//! ```
//! fn needs_deref<T: std::ops::Deref>() {}
//! needs_deref::<Box<u8>>();
//! ```
//!
//! `RegisteredClient` は `FromStr`・`Default`・`Deref`・`Display` を持たない。
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! let _ = "x".parse::<RegisteredClient>();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! let _ = RegisteredClient::default();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! fn needs_deref<T: std::ops::Deref>() {}
//! needs_deref::<RegisteredClient>();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RegisteredClient;
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<RegisteredClient>();
//! ```
//!
//! `RecordedScopes` は `From<Vec<String>>`・`Deref` を持たない。
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RecordedScopes;
//! let _ = RecordedScopes::from(Vec::<String>::new());
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::RecordedScopes;
//! fn needs_deref<T: std::ops::Deref>() {}
//! needs_deref::<RecordedScopes>();
//! ```
//!
//! 申告した環境からクライアントへの変換も無い。
//!
//! ```compile_fail
//! use fandhe_auth_core::approval_summary::{DeclaredEnvironment, RegisteredClient};
//! fn f(d: DeclaredEnvironment) {
//!     let _ = RegisteredClient::from(d);
//! }
//! ```
//!
//! `SummaryValue` も `#[non_exhaustive]` で、wildcard なしの網羅的な match は通らない。
//!
//! ```compile_fail,E0004
//! use fandhe_auth_core::approval_summary::SummaryValue;
//! fn f(v: SummaryValue<'_>) -> u8 {
//!     match v {
//!         SummaryValue::Client(_) => 0,
//!         SummaryValue::Scopes(_) => 1,
//!         SummaryValue::DeclaredEnvironment(_) => 2,
//!         SummaryValue::StartedAt(_) => 3,
//!         SummaryValue::StartSource(_) => 4,
//!     }
//! }
//! ```
//!
//! 陽性対照（上の `compile_fail` が型名・import の誤りで落ちていないことの確認）:
//!
//! ```
//! use fandhe_auth_core::approval_summary::*;
//! let _: fn(&RegisteredClient) -> &str = RegisteredClient::name;
//! let _: fn(&RegisteredClient) -> &str = RegisteredClient::id;
//! let _: fn(&RecordedScopes) -> &[String] = RecordedScopes::as_slice;
//! let _ = RegisteredClient::name_html;
//! let _ = RegisteredClient::id_html;
//! let _ = RecordedScopes::to_safe_html_each;
//! let _: for<'a> fn(&'a ApprovalSummary, SummaryItem) -> SummaryValue<'a> = ApprovalSummary::value;
//! fn g(v: &SummaryValue<'_>) -> (SummaryItem, Provenance) {
//!     (v.item(), v.provenance())
//! }
//! let _ = g;
//! fn f(v: SummaryValue<'_>) -> u8 {
//!     match v {
//!         SummaryValue::Client(_) => 0,
//!         SummaryValue::Scopes(_) => 1,
//!         SummaryValue::DeclaredEnvironment(_) => 2,
//!         SummaryValue::StartedAt(_) => 3,
//!         SummaryValue::StartSource(_) => 4,
//!         _ => 255,
//!     }
//! }
//! let _ = f;
//! ```
//!
//! 陽性対照（上の各 `compile_fail` が綴りや import の誤りで落ちていないことの確認）。
//! 申告した環境は crate の外から作れないので、値は引数で受ける（組み立ての確認は crate の中の試験）:
//!
//! ```
//! use std::net::{IpAddr, Ipv4Addr};
//! use fandhe_auth_core::approval_summary::*;
//! fn g(d: &DeclaredEnvironment, s: StartSource, t: StartedAt, a: &ApprovalSummary) -> (String, IpAddr, i64, String) {
//!     // `Debug` はある（`Display` だけが無い）。値は出ない。
//!     (format!("{d:?}"), s.addr(), t.unix_millis_utc(), a.client_id().to_string())
//! }
//! let _ = g;
//! let _ = StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
//! let _ = StartedAt::from_unix_millis_utc(0);
//! // 列挙子に触れる。wildcard を付ければ通る（`#[non_exhaustive]`）。
//! fn f(i: SummaryItem) -> u8 {
//!     match i {
//!         SummaryItem::Client => 0,
//!         SummaryItem::Scope => 1,
//!         SummaryItem::DeclaredEnvironment => 2,
//!         SummaryItem::StartedAt => 3,
//!         SummaryItem::StartSource => 4,
//!         _ => 255,
//!     }
//! }
//! let got: Vec<u8> = SummaryItem::ALL.iter().map(|i| f(*i)).collect();
//! assert_eq!(got, [0, 1, 2, 3, 4]);
//! fn h(s: &ApprovalSummary) -> &str {
//!     s.client_id()
//! }
//! let _ = h;
//! ```
//!
//! # 組込み先の使い方
//!
//! 手順と読み違えの注意は `docs/records/task-776.md` にある。
//! 要約は crate の外からまだ作れないので、この例は読む側の型検査と出所の分け方だけを示す。
//! 時刻の表示形式（ISO 8601 の UTC）は組込み先が整形する。
//!
//! ```
//! use fandhe_auth_core::approval_summary::{ApprovalSummary, Provenance, SummaryItem, SummaryValue};
//! use fandhe_auth_core::ui_safety::SafeHtml;
//!
//! // 未知の出所は「検証されていない」側へ倒す（UISF-12）。
//! fn is_unverified(p: Provenance) -> bool {
//!     !matches!(
//!         p,
//!         Provenance::Registered | Provenance::ServerRecorded | Provenance::ServerObserved
//!     )
//! }
//!
//! // 未知の項目は None。組込み先は承認の操作を出さない側へ倒す〔提案〕。
//! fn cells(v: SummaryValue<'_>) -> Option<Vec<SafeHtml>> {
//!     Some(match v {
//!         SummaryValue::Client(c) => vec![c.name_html(), c.id_html()],
//!         SummaryValue::Scopes(s) => s.to_safe_html_each().collect(),
//!         SummaryValue::DeclaredEnvironment(d) => vec![d.to_safe_html()],
//!         SummaryValue::StartedAt(t) => vec![SafeHtml::escape_text(&t.unix_millis_utc().to_string())],
//!         SummaryValue::StartSource(s) => vec![SafeHtml::escape_text(&s.addr().to_string())],
//!         _ => return None,
//!     })
//! }
//!
//! fn rows(s: &ApprovalSummary) -> Option<Vec<(SummaryItem, bool, Vec<SafeHtml>)>> {
//!     SummaryItem::ALL
//!         .into_iter()
//!         .map(|i| {
//!             let v = s.value(i);
//!             Some((i, is_unverified(v.provenance()), cells(v)?))
//!         })
//!         .collect()
//! }
//! let _: fn(&ApprovalSummary) -> Option<Vec<(SummaryItem, bool, Vec<SafeHtml>)>> = rows;
//!
//! let unverified: Vec<_> = SummaryItem::ALL
//!     .into_iter()
//!     .filter(|i| is_unverified(i.provenance()))
//!     .collect();
//! assert_eq!(unverified, [SummaryItem::DeclaredEnvironment]);
//! ```

use std::net::IpAddr;

use crate::device_authorization::record::StartRecordedScope;
use crate::ui_safety::SafeHtml;

/// 要約の項目（`UISF-24`）。後続の走査・契約テストが [`SummaryItem::ALL`] で引く。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SummaryItem {
    /// クライアントの名前と ID。
    Client,
    /// 要求した scope。
    Scope,
    /// エージェントが申告した環境（検証されていない）。
    DeclaredEnvironment,
    /// 開始の時刻（UTC）。
    StartedAt,
    /// 開始の送信元。
    StartSource,
}

impl SummaryItem {
    /// 要約を構成する 5 項目（`UISF-24`）。
    pub const ALL: [Self; 5] = [
        Self::Client,
        Self::Scope,
        Self::DeclaredEnvironment,
        Self::StartedAt,
        Self::StartSource,
    ];

    /// 項目の出所。組込み先が欄の分け方とラベルを決める根拠（`UISF-12`）。
    pub const fn provenance(self) -> Provenance {
        match self {
            // 名前の出所は未定（#6235。`Registered` は client_id の出所。名前を含めてよいかは未定）。
            Self::Client => Provenance::Registered,
            Self::Scope => Provenance::ServerRecorded,
            Self::DeclaredEnvironment => Provenance::AgentDeclared,
            Self::StartedAt | Self::StartSource => Provenance::ServerObserved,
        }
    }
}

/// 項目の出所。
///
/// 組込み先は未知の列挙子を「検証済み」側へ倒さず、`AgentDeclared` と同じ扱い
/// （別の欄・検証されていない表示）に倒す（fail-closed）〔提案〕。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Provenance {
    /// クライアントの登録の値（`OCL-3`）。ID は登録の値で、名前の出所は未定（#6235。
    /// [`RegisteredClient`] の名前の出所の注）。
    Registered,
    /// 要求に記録した値（`DGRT-3`）。
    ServerRecorded,
    /// サーバーが観測した値（`DGRT-4`）。
    ServerObserved,
    /// エージェントの申告で、検証されていない値（`UISF-12`・`ADLG-7`）。
    AgentDeclared,
}

/// エージェントが申告した環境。表示専用の自由文で、判定に使わない（`ADLG-7`）。
///
/// 攻撃者が選べる値なので、HTML へ出す前に必ずエスケープする（`UISF-2`）。
/// `Display`・`FromStr`・`From<&str>`・`Default`・`Deref` は意図して持たない。
#[derive(Clone)]
pub struct DeclaredEnvironment(String);

impl DeclaredEnvironment {
    /// 申告の値を、検査せずにそのまま保って作る。crate の中の試験だけが使う。
    ///
    /// この関数は何も保証しない。`DGRT-33` の (イ) と同行の 2026-12-11 の追記・追記 2 の範囲（`D-2026-12-11-4` の (3)(e)）の
    /// 文字の拒否と、長さの上限（`DGRT-21`）は行わない。検査は本体の `AgentEnv`（`TASK-412`・#3871）が行うが、まだ無い。
    /// 検査していない `String` が要約に入る経路を閉じるため、公開せず試験にだけ限る
    /// （検査を通った値を受ける口〔形は未定〕を #3871 で足すまで、crate の外から作れない）。
    /// 型は「検証されていない申告」であることを示すだけで、安全な文字だけを持つことを示さない。
    // TODO(#3871): `AgentEnv` の検査を通った値を受ける口（形は未定〔提案〕）を足し、この試験用の口は置き換える。
    // client・scope は出所つきの型（[`RegisteredClient`]・[`RecordedScopes`]）で閉じた。公開の口を
    // 開けるときは、#2148・#1286 の検査と #1289 の記録を通った値を受ける口（形は未定〔提案〕）と同時に揃える
    // （client_id は攻撃者が選べる値。`LGUI-14`。client_id の検査の範囲の決定は #6235。決まるまでは広い読みを条件にする。
    // 公開の口を開ける条件は `RegisteredClient` の TODO と同じ）。
    #[cfg(test)]
    pub(crate) fn from_unverified_declaration(text: String) -> Self {
        Self(text)
    }

    /// HTML のテキストの文脈へ出すための、エスケープ済みの値（`UISF-2`・`UISF-12`・`ADLG-7`）。
    ///
    /// 書式文字は消さない（拒否は `DGRT-33` の検査の側。`TODO(#3871)`）。
    pub fn to_safe_html(&self) -> SafeHtml {
        SafeHtml::escape_text(&self.0)
    }

    /// エスケープ前の値を読む道。HTML へ出すときは [`Self::to_safe_html`] を使い、生の値を連結しない。
    pub fn as_unescaped_text(&self) -> &str {
        &self.0
    }
}

/// 値を出さない。自由文のログへの混入・改ざんを避ける（提案）。
impl std::fmt::Debug for DeclaredEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeclaredEnvironment(..)")
    }
}

/// サーバーが観測した開始の送信元（`DGRT-4`）。申告の型とは別で、相互の変換を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartSource(IpAddr);

impl StartSource {
    /// 組込み先が渡す、観測した接続元からだけ作る。転送ヘッダから取らない。
    // TODO(#3868): 型の形は仮。開始の送信元を観測した接続元だけにする作業（`TASK-412` の 1/8。`DGRT-4`）で
    // 観測した接続元の型（`PeerInfo`〔仮称〕）が決まったら合わせる。要約への組み立ては済み（[`ApprovalSummary::new`]）。
    pub fn from_observed_peer(addr: IpAddr) -> Self {
        Self(addr)
    }

    /// 観測した接続元のアドレス。
    pub fn addr(&self) -> IpAddr {
        self.0
    }
}

/// サーバーが記録した開始の時刻（UTC の Unix ミリ秒）。
// TODO(TASK-659): 時刻の受け渡しの型が決まったら置き換える。表示（ISO 8601）は組込み先。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartedAt(i64);

impl StartedAt {
    /// サーバーが記録した UTC のミリ秒から作る。
    pub fn from_unix_millis_utc(ms: i64) -> Self {
        Self(ms)
    }

    /// UTC の Unix ミリ秒。
    pub fn unix_millis_utc(&self) -> i64 {
        self.0
    }
}

/// クライアントの名前と ID。ID の出所は登録（`OCL-3`。[`Provenance::Registered`]）。
///
/// **名前の出所は `04-behavior/` に見つけていない**（`OCL-3` に表示名の項目は無く、名前を `Registered` として
/// 扱ってよいかが未定。人が決める。#6235）。`SummaryItem::Client` の出所が `Provenance::Registered` なのは
/// client_id の出所によるもので、名前を含めてよいかは未定。型の形（`name` を持つこと）も仮である。
///
/// 申告した環境・観測の型とは別の型で、相互の変換・`From<String>`・`FromStr`・`Default`・`Deref`・`Display` を
/// 持たない（`UISF-12`）。module doc の `compile_fail` で確かめた形: `RegisteredClient` は試験用の口
/// （`from_registration`）・`From<String>`・`FromStr`・`Default`・`Deref`・`Display`・`From<DeclaredEnvironment>`、
/// `RecordedScopes` は試験用の口（`from_recorded_request`）・`Default`・`From<Vec<String>>`・`Deref`。
/// 申告から観測（`StartSource`）、観測から申告（送信元・開始の時刻）の変換の不在も確かめた。
/// 確かめていないもの: `RecordedScopes` の `FromStr`・`Display`、`RegisteredClient`・`RecordedScopes` と
/// `StartSource`・`StartedAt` の間の変換、`RegisteredClient` と `RecordedScopes` の間の変換。
/// 値の検査は持たない（client_id の検査の範囲は module doc の規則 5 のとおり未決。#6235）。
/// 検査を通った値を受ける口の形は未定〔提案〕。この型は出所を分けるだけで、値の安全を示さない。
/// client_id は攻撃者が選べる値なので、HTML へ出す前に必ずエスケープする（`UISF-2`・`LGUI-14`）。
/// 型の名前は仮称で、人の確認待ち。
// TODO(#2148・#6235): 公開の口は、(1) client_id の検査（#2148。範囲の決定は #6235。決まるまでは広い読み）を通った値だけを受ける口、
// (2) 名前の出所の決定（#6235）、(3) 登録の型（TASK-296・#418）が揃うまで開けない。
// 揃ったらその口を足し、試験用の口は置き換える。
#[derive(Clone)]
pub struct RegisteredClient {
    name: String,
    id: String,
}

impl RegisteredClient {
    /// 登録の値から作る（関数名は仮称）。crate の中の試験だけが使う（検査を通った値を受ける口〔形は未定〕ができるまで公開しない）。
    #[cfg(test)]
    pub(crate) fn from_registration(name: String, id: String) -> Self {
        Self { name, id }
    }

    /// クライアントの名前の、エスケープ済みの値（`UISF-2`・`LGUI-14`）。
    pub fn name_html(&self) -> SafeHtml {
        SafeHtml::escape_text(&self.name)
    }

    /// クライアントの ID の、エスケープ済みの値（`UISF-2`・`LGUI-14`）。
    pub fn id_html(&self) -> SafeHtml {
        SafeHtml::escape_text(&self.id)
    }

    /// クライアントの名前（エスケープ前。HTML へ出すときは [`Self::name_html`] を使う）。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// クライアントの ID（エスケープ前。HTML へ出すときは [`Self::id_html`] を使う）。
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// UISF-24 の要約のクライアント。`Debug` の扱いは #6235 の利用者の決定（2026-11-30）。
///
/// 名前は固定の印にする（`D-2026-12-01-1` の (3) の付記。利用者の決定。ログに表示名を出す理由が無い）。名前の値・長さ・
/// ハッシュ・一部は出さない。ID は `str` の `Debug`（`{:?}`）で出すので、改行などはエスケープされる。
/// 外側の型（`ApprovalSummary`・`SummaryValue`）の `derive(Debug)` もこの実装を通るので、`Debug` の
/// 経路では名前は出ない。`name()`・`ApprovalSummary::client_name()` は生の値を返すため、ログに
/// 出すかは呼び出し側が決める。
// 表示名の検査の値は `D-2026-12-01-1`。検査は `OCL-63` の要求で、置き場は仮に検証関数（仮称。`OCL-63` の分担の欄。
// 仮の置き方であることは `D-2026-11-30-4` の (4)(a)・(5)(d)）。受ける TASK は未決（`D-2026-12-01-1` の (5)(c)）。
// この型は検査しない。
impl std::fmt::Debug for RegisteredClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredClient")
            .field("name", &format_args!("<name redacted>"))
            .field("id", &self.id)
            .finish()
    }
}

/// 要求に記録した scope（`DGRT-3`）。出所は [`Provenance::ServerRecorded`]。
///
/// 値の検査は持たない。scope の記録は `DGRT-3`、許可の検査は `DGRT-32` が持つ
/// （どちらも `TASK-411`。検査を持つ型は `ScopePolicy`〔spec の `library-boundary-map.md` の仮称〕）。
/// `Default`・`From<Vec<String>>`・`Deref` を持たない（`compile_fail` で確かめた。上の `RegisteredClient` の注に
/// 一覧がある）。型の名前は仮称で、人の確認待ち。
// crate 内の口は `from_device_start` だけ（検査を通った記録の型だけを受ける）。公開の口は、`DeclaredEnvironment`（#3871）・
// `RegisteredClient`（#2148・#6235）の検査と揃える条件が残るので、まだ開けない。
// TODO(#3871): 公開の口は上の条件が揃ってから開く（形は未定〔提案〕）。
#[derive(Debug, Clone)]
pub struct RecordedScopes(Vec<String>);

impl RecordedScopes {
    /// 要求の記録から作る（関数名は仮称）。crate の中の試験だけが使う（検査を通った値を受ける口〔形は未定〕ができるまで公開しない）。
    #[cfg(test)]
    pub(crate) fn from_recorded_request(scopes: Vec<String>) -> Self {
        Self(scopes)
    }

    /// 開始の要求に記録した scope から作る（`DGRT-3`）。辞書順で持つ。crate の中だけで、記録の型以外を受けない。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "crate-private until the public entry is opened (see the note above)"
        )
    )]
    pub(crate) fn from_device_start(record: &StartRecordedScope) -> Self {
        Self(record.iter().map(str::to_owned).collect())
    }

    /// 記録した順に 1 件ずつエスケープした scope（`UISF-2`）。区切り・連結はしない。
    pub fn to_safe_html_each(&self) -> impl Iterator<Item = SafeHtml> + '_ {
        self.0.iter().map(|s| SafeHtml::escape_text(s))
    }

    /// 記録した順の scope（エスケープ前。HTML へ出すときは [`Self::to_safe_html_each`] を使う）。
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

/// 要約の項目の値。項目（[`SummaryItem`]）と、出所つきの型の値を結ぶ（`UISF-24`・`UISF-12`）。
///
/// 申告の値は [`DeclaredEnvironment`] としてしか出ず、`&str` の列挙子を持たない。そのため
/// 「検証済み」の欄へ申告の自由文が入る取り違えをしにくくする（`as_unescaped_text()` は `&str` を返すので、
/// 経路を閉じるものではない）。組込み先は未知の列挙子を `AgentDeclared` 側（検証されていない表示）に
/// 倒す〔提案〕。名前は仮称で、人の確認待ち。
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum SummaryValue<'a> {
    /// クライアントの値。ID は登録の値、名前の出所は未定（#6235。`Registered` は client_id の出所）。
    Client(&'a RegisteredClient),
    /// 要求に記録した scope。
    Scopes(&'a RecordedScopes),
    /// エージェントの申告で、検証されていない値。
    DeclaredEnvironment(&'a DeclaredEnvironment),
    /// サーバーが記録した開始の時刻。
    StartedAt(StartedAt),
    /// サーバーが観測した開始の送信元。
    StartSource(StartSource),
}

impl SummaryValue<'_> {
    /// この値の項目。
    pub fn item(&self) -> SummaryItem {
        match self {
            Self::Client(_) => SummaryItem::Client,
            Self::Scopes(_) => SummaryItem::Scope,
            Self::DeclaredEnvironment(_) => SummaryItem::DeclaredEnvironment,
            Self::StartedAt(_) => SummaryItem::StartedAt,
            Self::StartSource(_) => SummaryItem::StartSource,
        }
    }

    /// この値の出所。項目の出所に委ねる（`UISF-12`）。
    pub fn provenance(&self) -> Provenance {
        self.item().provenance()
    }
}

/// 承認画面に出す要約。出力専用で、承認・拒否の能力を持たない（`UISF-14`）。
///
/// ユーザーコード・URL・`UISF-38` の項目は持たない（規則 7・10）。
#[derive(Debug, Clone)]
pub struct ApprovalSummary {
    client: RegisteredClient,
    scopes: RecordedScopes,
    declared_environment: DeclaredEnvironment,
    started_at: StartedAt,
    start_source: StartSource,
}

impl ApprovalSummary {
    /// 出所つきの型の部品から要約を組み立てる。生の `String` の引数を持たない。
    ///
    /// 検査を通った値を受ける口（形は未定〔提案〕）を #3871（`TASK-412`）で足すまで、crate の外は [`DeclaredEnvironment`] を作れない
    /// ので、この関数も crate の外からは呼べない（`DGRT-33`）。
    // TODO(#3868): 観測した接続元（`DGRT-4`）の型からの組み立てを、`TASK-412` の型ができたら足す。
    pub fn new(
        client: RegisteredClient,
        scopes: RecordedScopes,
        declared_environment: DeclaredEnvironment,
        started_at: StartedAt,
        start_source: StartSource,
    ) -> Self {
        Self {
            client,
            scopes,
            declared_environment,
            started_at,
            start_source,
        }
    }

    /// 項目の値を、出所つきの型で返す（`UISF-24`）。`match` は網羅で書き、項目を足すと
    /// コンパイルが通らなくなる。
    pub fn value(&self, item: SummaryItem) -> SummaryValue<'_> {
        match item {
            SummaryItem::Client => SummaryValue::Client(&self.client),
            SummaryItem::Scope => SummaryValue::Scopes(&self.scopes),
            SummaryItem::DeclaredEnvironment => {
                SummaryValue::DeclaredEnvironment(&self.declared_environment)
            }
            SummaryItem::StartedAt => SummaryValue::StartedAt(self.started_at),
            SummaryItem::StartSource => SummaryValue::StartSource(self.start_source),
        }
    }

    /// クライアント。ID は登録の値で、名前の出所は未定（#6235）。
    pub fn client(&self) -> &RegisteredClient {
        &self.client
    }

    /// クライアントの名前（エスケープ前。出すときはエスケープする）。
    pub fn client_name(&self) -> &str {
        self.client.name()
    }

    /// クライアントの ID（エスケープ前）。
    pub fn client_id(&self) -> &str {
        self.client.id()
    }

    /// 要求に記録した scope。
    pub fn scopes(&self) -> &[String] {
        self.scopes.as_slice()
    }

    /// 申告した環境（検証されていない）。
    pub fn declared_environment(&self) -> &DeclaredEnvironment {
        &self.declared_environment
    }

    /// 開始の時刻。
    pub fn started_at(&self) -> StartedAt {
        self.started_at
    }

    /// 開始の送信元。
    pub fn start_source(&self) -> StartSource {
        self.start_source
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    // 攻撃の形（UISF-2 の操作の欄）。試験の範囲の中だけに置く。
    const ATTACK: &str = "<img src=x onerror=alert(1)><script>a</script>\"'&";

    fn unesc(s: &str) -> String {
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#x27;", "'")
            .replace("&amp;", "&")
    }

    fn assert_escaped(h: &SafeHtml, raw: &str) {
        let out = h.as_str();
        for ch in ['<', '>', '"', '\''] {
            assert!(!out.contains(ch), "raw {ch:?} in {out}");
        }
        assert_eq!(unesc(out), raw);
        assert_eq!(*h, SafeHtml::escape_text(raw));
    }

    fn summary_with(name: &str, id: &str, scopes: Vec<String>, env: &str) -> ApprovalSummary {
        ApprovalSummary::new(
            RegisteredClient::from_registration(name.to_string(), id.to_string()),
            RecordedScopes::from_recorded_request(scopes),
            DeclaredEnvironment::from_unverified_declaration(env.to_string()),
            StartedAt::from_unix_millis_utc(0),
            StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )
    }

    #[test]
    fn declared_environment_is_escaped() {
        // UISF-2・UISF-12
        let e = DeclaredEnvironment::from_unverified_declaration(ATTACK.to_string());
        assert_escaped(&e.to_safe_html(), ATTACK);
    }

    #[test]
    fn client_name_and_id_are_escaped() {
        // UISF-2・LGUI-14
        let c = RegisteredClient::from_registration(ATTACK.to_string(), ATTACK.to_string());
        assert_escaped(&c.name_html(), ATTACK);
        assert_escaped(&c.id_html(), ATTACK);
    }

    #[test]
    fn each_scope_is_escaped_in_order() {
        // UISF-2: 1 件ずつ、記録した順
        let raw = vec![ATTACK.to_string(), "b".to_string(), "<a>".to_string()];
        let r = RecordedScopes::from_recorded_request(raw.clone());
        let out: Vec<_> = r.to_safe_html_each().collect();
        assert_eq!(out.len(), raw.len());
        for (h, r) in out.iter().zip(&raw) {
            assert_escaped(h, r);
        }
    }

    #[test]
    fn no_double_escape_in_summary_values() {
        let e = DeclaredEnvironment::from_unverified_declaration("&amp;".to_string());
        assert_eq!(e.to_safe_html().as_str(), "&amp;amp;");
        assert_eq!(unesc(e.to_safe_html().as_str()), "&amp;");
    }

    #[test]
    fn empty_and_non_ascii_values() {
        let e = DeclaredEnvironment::from_unverified_declaration(String::new());
        assert_eq!(e.to_safe_html().as_str(), "");
        let c = RegisteredClient::from_registration("名前😀<".to_string(), "id".to_string());
        assert_eq!(c.name_html().as_str(), "名前😀&lt;");
    }

    #[test]
    fn every_text_item_has_an_escaped_path() {
        // 列挙子が増えるとコンパイルが通らなくなり、口の漏れを固定する。
        let s = summary_with(ATTACK, ATTACK, vec![ATTACK.to_string()], ATTACK);
        for item in SummaryItem::ALL {
            match s.value(item) {
                SummaryValue::Client(c) => {
                    assert_escaped(&c.name_html(), ATTACK);
                    assert_escaped(&c.id_html(), ATTACK);
                }
                SummaryValue::Scopes(r) => {
                    assert_eq!(r.to_safe_html_each().count(), 1);
                    for h in r.to_safe_html_each() {
                        assert_escaped(&h, ATTACK);
                    }
                }
                SummaryValue::DeclaredEnvironment(e) => assert_escaped(&e.to_safe_html(), ATTACK),
                // 文字列ではない（観測した数値と IP）ので、エスケープの口は持たない。
                SummaryValue::StartedAt(_) | SummaryValue::StartSource(_) => {}
            }
        }
    }

    #[test]
    fn escape_path_adds_no_user_code_or_url_item() {
        // UISF-13・規則 7: 項目は 5 件のまま、口はテキストだけを返す。
        assert_eq!(SummaryItem::ALL.len(), 5);
        let e = DeclaredEnvironment::from_unverified_declaration(
            "https://example.invalid/device?user_code=ABCD-EFGH".to_string(),
        );
        let out = e.to_safe_html();
        assert!(!out.as_str().contains("<a"));
        assert!(!out.as_str().contains("href="));
    }

    #[test]
    fn client_debug_hides_name_and_shows_id() {
        // UISF-24 の要約のクライアント。固定の印は #6235 の決定。出力全体を完全一致で比べる。
        let name = "SECRET-NAME-xyz";
        let c = RegisteredClient::from_registration(name.to_string(), "client-id-1".to_string());
        let expected = r#"RegisteredClient { name: <name redacted>, id: "client-id-1" }"#;
        assert_eq!(format!("{c:?}"), expected);
        assert_eq!(
            format!("{c:#?}"),
            "RegisteredClient {\n    name: <name redacted>,\n    id: \"client-id-1\",\n}"
        );
        let s = ApprovalSummary::new(
            c.clone(),
            RecordedScopes::from_recorded_request(vec![]),
            DeclaredEnvironment::from_unverified_declaration(String::new()),
            StartedAt::from_unix_millis_utc(0),
            StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        // 外側の型の出力は、RegisteredClient の期待の文字列をそのまま含む。
        let flat = format!("{s:?}");
        assert!(flat.contains(expected));
        assert!(!flat.contains(name));
        assert_eq!(
            format!("{:?}", s.value(SummaryItem::Client)),
            format!("Client({expected})")
        );
        let pretty = format!("{s:#?}");
        assert!(pretty.contains(
            "client: RegisteredClient {\n        name: <name redacted>,\n        id: \"client-id-1\",\n    },"
        ));
        assert!(!pretty.contains(name));
    }

    #[test]
    fn client_debug_escapes_control_chars_in_id() {
        // ID の改行・CR・双方向制御（U+202E）・ゼロ幅（U+200B）は生の文字で出ない。
        let c = RegisteredClient::from_registration(
            "n".to_string(),
            "i\nd\r\u{202E}\u{200B}".to_string(),
        );
        let out = format!("{c:?}");
        for ch in ['\n', '\r', '\u{202E}', '\u{200B}'] {
            assert!(!out.contains(ch), "raw {ch:?} in output");
        }
        // エスケープした形で出る。
        assert!(out.contains(r"i\nd\r\u{202e}\u{200b}"), "{out}");
    }

    #[test]
    fn items_are_five_and_distinct() {
        // UISF-24: 項目は 5 件で互いに異なる。
        let set: HashSet<_> = SummaryItem::ALL.iter().collect();
        assert_eq!(SummaryItem::ALL.len(), 5);
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn only_declared_environment_is_agent_declared() {
        // UISF-12: 申告の出所は申告した環境の 1 件だけ。時刻・送信元は観測。
        let declared: Vec<_> = SummaryItem::ALL
            .iter()
            .filter(|i| i.provenance() == Provenance::AgentDeclared)
            .collect();
        assert_eq!(declared, [&SummaryItem::DeclaredEnvironment]);
        assert_eq!(
            SummaryItem::StartedAt.provenance(),
            Provenance::ServerObserved
        );
        assert_eq!(
            SummaryItem::StartSource.provenance(),
            Provenance::ServerObserved
        );
    }

    #[test]
    fn summary_holds_assembled_values() {
        // 組み立ての確認（doctest は申告した環境を作れないので、ここに置く）。
        let d = DeclaredEnvironment::from_unverified_declaration("env".to_string());
        let s = ApprovalSummary::new(
            RegisteredClient::from_registration("client".to_string(), "client-id".to_string()),
            RecordedScopes::from_recorded_request(vec!["read".to_string()]),
            d,
            StartedAt::from_unix_millis_utc(0),
            StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        assert_eq!(s.client_name(), "client");
        assert_eq!(s.client_id(), "client-id");
        assert_eq!(s.scopes(), ["read".to_string()]);
        assert_eq!(s.declared_environment().as_unescaped_text(), "env");
        assert_eq!(s.started_at().unix_millis_utc(), 0);
        assert_eq!(s.start_source().addr(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            format!("{:?}", s.declared_environment()),
            "DeclaredEnvironment(..)"
        );
    }

    #[test]
    fn debug_does_not_leak_declared_text() {
        // UISF-12・ADLG-7: Debug は申告の自由文を出さない。
        let marker = "sentinel-text-123";
        let d = DeclaredEnvironment::from_unverified_declaration(marker.to_string());
        assert!(!format!("{d:?}").contains(marker));
        assert!(!format!("{d:#?}").contains(marker));
        let s = ApprovalSummary::new(
            RegisteredClient::from_registration("n".to_string(), "i".to_string()),
            RecordedScopes::from_recorded_request(vec![]),
            d,
            StartedAt::from_unix_millis_utc(1),
            StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        assert!(!format!("{s:?}").contains(marker));
        assert!(!format!("{s:#?}").contains(marker));
    }

    fn sample(env: &str) -> ApprovalSummary {
        ApprovalSummary::new(
            RegisteredClient::from_registration("cname".to_string(), "cid".to_string()),
            RecordedScopes::from_recorded_request(vec!["b".to_string(), "a".to_string()]),
            DeclaredEnvironment::from_unverified_declaration(env.to_string()),
            StartedAt::from_unix_millis_utc(42),
            StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )
    }

    #[test]
    fn value_covers_all_items_in_order() {
        // UISF-24: 5 項目すべてに値があり、項目と値が対応する。
        let s = sample("env");
        let items: Vec<_> = SummaryItem::ALL
            .iter()
            .map(|i| s.value(*i).item())
            .collect();
        assert_eq!(items, SummaryItem::ALL);
    }

    #[test]
    fn declared_value_only_under_agent_declared() {
        // UISF-12・ADLG-7: 申告の値は申告の項目からだけ出て、出所は AgentDeclared の 1 件だけ。
        let s = sample("env");
        for item in SummaryItem::ALL {
            let v = s.value(item);
            assert_eq!(v.provenance(), item.provenance());
            let is_decl = matches!(v, SummaryValue::DeclaredEnvironment(_));
            assert_eq!(is_decl, item == SummaryItem::DeclaredEnvironment);
            assert_eq!(v.provenance() == Provenance::AgentDeclared, is_decl);
        }
        assert_eq!(
            s.value(SummaryItem::Client).provenance(),
            Provenance::Registered
        );
        assert_eq!(
            s.value(SummaryItem::Scope).provenance(),
            Provenance::ServerRecorded
        );
        assert_eq!(
            s.value(SummaryItem::StartedAt).provenance(),
            Provenance::ServerObserved
        );
        assert_eq!(
            s.value(SummaryItem::StartSource).provenance(),
            Provenance::ServerObserved
        );
    }

    #[test]
    fn summary_values_match_parts() {
        let s = sample("env");
        match s.value(SummaryItem::Client) {
            SummaryValue::Client(c) => assert_eq!((c.name(), c.id()), ("cname", "cid")),
            _ => panic!("wrong variant"),
        }
        match s.value(SummaryItem::Scope) {
            SummaryValue::Scopes(r) => assert_eq!(r.as_slice(), ["b", "a"]),
            _ => panic!("wrong variant"),
        }
        match s.value(SummaryItem::StartedAt) {
            SummaryValue::StartedAt(t) => assert_eq!(t.unix_millis_utc(), 42),
            _ => panic!("wrong variant"),
        }
        match s.value(SummaryItem::StartSource) {
            SummaryValue::StartSource(p) => assert_eq!(p.addr(), IpAddr::V4(Ipv4Addr::LOCALHOST)),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn declared_text_not_reachable_from_other_items() {
        // UISF-12: 申告の番兵が、他の 4 項目の値と Debug に出ない。
        let marker = "sentinel-decl-987";
        let s = sample(marker);
        for item in SummaryItem::ALL {
            if item == SummaryItem::DeclaredEnvironment {
                continue;
            }
            assert!(!format!("{:?}", s.value(item)).contains(marker));
        }
        assert!(!format!("{s:?}").contains(marker));
        assert_eq!(
            s.value(SummaryItem::DeclaredEnvironment).provenance(),
            Provenance::AgentDeclared
        );
    }
}
