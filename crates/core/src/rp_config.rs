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
//! # 検査の結果の契約（TASK-197 の 2/8。`PKEY-17`・`PKEY-19`・`PKEY-40`）
//!
//! 起動時の検査の結果の形だけを本体が固定する〔提案。名前・形は仮称で人が決める〕。
//! 検査関数（`PKEY-40`。仮称 `RpConfig::validate(profile)`。型と関数は #5442）は
//! `Result<(), RpConfigRejected>` を返す想定である。`Ok(())` は受理、`Err(RpConfigRejected)` は拒否。
//! 組込み先は起動時に 1 回呼び、`Err` なら受付を始めない。受理を終了コード 0、拒否を 2 に対応づける実行と
//! 起動の停止は Hub の `ARUN-9`（Hub の `TASK-554`）が担う。本体は終了コードの値・プロセスの制御を持たない
//! （`DPOL-1`・`HOST-22`）。
//!
//! 呼べる検査関数は、最初の規則と一緒に入れる。規則 0 件のまま何でも受理する入口は作らない。
//!
//! TODO(#404): 最初の規則（`PKEY-17`）と一緒に、呼べる検査関数を `PKEY-40` の仮称の形で入れる。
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

/// RP の設定の検査（`PKEY-40`）が拒否したことを表す（仮称〔提案〕）。
///
/// 検査関数が `Err` で返す。組込み先は受付を始めずに終了する（終了コードの対応づけと起動の停止は
/// Hub の `ARUN-9`。根拠 `PKEY-17`・`PKEY-18`・`PKEY-19`・`D-2026-10-30-1`）。
/// `#[non_exhaustive]` のため crate の外では作れず、作れるのは本体の検査だけである。
/// `Display`・`Debug` は固定の文言で、設定の値（RP ID・origin）を載せない。
/// 拒否の理由の分類は、規則が入る #404〜#408 で非公開の欄として足す。
///
/// 次の `compile_fail` は crate の外で作れないことを確かめる意図だが、別の理由のエラーでも通る弱い確認である。
///
/// ```compile_fail
/// use fandhe_auth_core::rp_config::RpConfigRejected;
///
/// let _ = RpConfigRejected;
/// ```
///
/// ```
/// use fandhe_auth_core::rp_config::RpConfigRejected;
///
/// fn _takes(_: Result<(), RpConfigRejected>) {}
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RpConfigRejected;

impl core::fmt::Display for RpConfigRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("rp config rejected")
    }
}

impl std::error::Error for RpConfigRejected {}

#[cfg(test)]
mod tests {
    use super::RpConfigRejected;

    // Hub の `ARUN-9` の代役。契約の形を示すだけで、Hub の振る舞いの証明ではない。
    fn exit_status(r: Result<(), RpConfigRejected>) -> u8 {
        match r {
            Ok(()) => 0,
            Err(RpConfigRejected) => 2,
        }
    }

    #[test]
    fn accepted_maps_to_zero_and_rejected_to_two() {
        assert_eq!(exit_status(Ok(())), 0);
        assert_eq!(exit_status(Err(RpConfigRejected)), 2);
    }

    #[test]
    fn display_is_fixed_english_text() {
        assert_eq!(RpConfigRejected.to_string(), "rp config rejected");
    }

    #[test]
    fn debug_is_fixed() {
        assert_eq!(format!("{RpConfigRejected:?}"), "RpConfigRejected");
    }
}
