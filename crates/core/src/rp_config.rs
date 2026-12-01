//! RP（登録済み自社クライアント）の設定の環境区分の型（TASK-197 の 1/8）。
//!
//! 本体が持つのは区分の型だけである。Hub の `ARUN-9` へ移したのは、プロファイルの設定値（`PKEY-17`）と、
//! 検査で拒否したときに起動しない実行（終了コード 2。`PKEY-17`〜`PKEY-19`）である
//! （`D-2026-10-30-1`）。本体は設定を自ら読み込まない（`PKEY-43`・`HOST-22`）。
//!
//! 不明な区分の値の扱い（設定の文字列の読み込みを組込み先に任せ、文字列からの変換と綴りを
//! 本体に置かない）は 2026-12-01 の利用者の決定で、spec に記録なし。
//!
//! 区分ごとの許可の幅（`localhost`・http の origin・公開サフィックス）の検査は、`PKEY-40` の
//! 検査関数（仮称 `RpConfig::validate(profile)`）が受け持つ。実装は #404（TASK-197 の 3/8。開発プロファイルでの本番 RP ID の拒否）と
//! TASK-781（#5445。区分の検査）が追う。
//!
//! 名前（`RpProfile`・`Development`・`Production`）は仮称で、spec に定めが無い（人が決める）。
//!
//! TODO(#5442): `RpConfig` の型を同じ module に置く。検査 `validate(profile)` は `PKEY-40`・TASK-781 の 4/8。
//!
//! ステータス: 根拠の行は検討中のものを含む。この型があることは各行を満たしたことを意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! // 全部の列挙子を書く。区分が増えると、この `match` を持つ組込み先のビルドが失敗する。
//! fn is_strict(p: RpProfile) -> bool {
//!     match p {
//!         RpProfile::Development => false,
//!         RpProfile::Production => true,
//!     }
//! }
//! assert!(is_strict(RpProfile::Production));
//! ```
//!
//! `Default` は持たない（区分の取り違えで検査が緩むのを防ぐための設計。spec に定め無し〔提案〕）。
//! 次の `compile_fail` は `Default` が無いことを確かめる意図だが、`compile_fail` は
//! 別の理由のコンパイルエラーでも通る。弱い確認であり、確実な保証ではない。
//!
//! ```compile_fail
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! let _ = RpProfile::default();
//! ```

/// RP の設定の環境区分（仮称）。
///
/// 組込み先が設定から 1 回決めて本体に渡し、本番と開発の許可の幅を切り替える検査
/// （`PKEY-40`。根拠 `PKEY-17`・`PKEY-18`・`PKEY-19`・`PKEY-24`）が使う。
///
/// `#[non_exhaustive]` は付けない。付ける理由が無く、付けない理由をここに書く（`LIB-22` が
/// 付けない型に求める。semver の観点。〔提案〕、spec に定めが無い設計の選び）。
/// 組込み先の `match` は全部の列挙子を書く形にする。区分を足す変更は破壊的変更で、組込み先の
/// ビルドが失敗して気づける。wildcard の腕で区分を取り違えて検査が緩むのを防ぐ。
///
/// `Default` は持たない（取り違えの防止。spec に定め無し〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpProfile {
    /// 開発。
    Development,
    /// 本番。
    Production,
}
