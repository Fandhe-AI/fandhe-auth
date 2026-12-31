//! `client` の開始した値の暗号の口の契約ケースを流す入口と報告（`OCL-49`・LIB-11・#8097。名前は仮称）。
//!
//! 8 件を流す。短い平文と 4,096 文字の平文の往復・暗号文の書き換え・関連データの書き換え・別の鍵・同じ鍵の
//! 別のインスタンス・平文が見えないこと・同じ値を繰り返し暗号化した結果の違い・別の組の関連データを見る
//! （`D-2026-12-30-11` の (3)(c)）。暗号文は全ての位置を書き換え、必ず `open` の失敗を求める
//! （`D-2026-12-30-3` の (3)(c)）。宣言と「確かめられない」は無い。
//!
//! 合格しても次は分からない（組込み先がコードや自分の試験で確かめる）。
//!
//! 暗号の方式と鍵:
//! - 認証つきの暗号でない作り。鍵なしで作り直せる検査値（CRC やハッシュ）、短い認証タグ、鍵を認証にだけ
//!   使い中身は戻せる形の符号化でも合格する。書き換えた後に検査値を作り直す攻撃は試さない。
//! - 弱い暗号（固定の鍵の XOR など）、圧縮・並べ替え・反転・ほかの符号化（区切りや改行を入れた 16 進や
//!   base64、base32 を含む）で平文が戻せる形。
//! - 鍵の長さ・乱数の質・鍵の置き場・用途の分離。鍵の入れ替え、古い鍵での復号の期間、古い鍵の破棄。
//! - nonce（IV）の使い回し。乱数などの別の部分が違えば結果は違って見える。200 回より後に出る重なり、
//!   再起動・別のプロセス・別の台での重なりも見ない。
//! - 暗号文に、包む前のデータ鍵や関連データがそのまま入っている形（鍵が入ると、鍵なしで平文が読める）。
//! - 区切って暗号化し、区切りの順番や所属を認証しない形（並べ替え、2 つの暗号文のつぎはぎ）。
//!
//! 書き換えと関連データ:
//! - 暗号文の表記だけの変化（英字の大小、base64 の末尾の余りのビット、空白や詰め文字の追加など）。
//!   各位置は別の 1 文字への置き換えだけで、途中への挿入や途中の欠けは試さない。
//! - 追加は前後の `0` の 1〜4 文字だけ。ほかの文字や、5 文字以上の追加だけを読み飛ばす形は見ない。
//! - 関連データを、短い要約や鍵なしで作れる検査値（切り詰めたハッシュ、CRC など）で結ぶ形。
//! - 大文字の 16 進だけを読む復号では、数字の位置の置き換えが読み取りの段で失敗し、認証を確かめられない。
//! - `==` で終わる base64 を厳しく読む復号では、末尾の追加が読み取りの段で失敗し、余ったバイトを読み捨てる形を
//!   見つけられない。
//! - 書き換えるのは平文 64 文字と 1,024 文字の暗号文だけ。それより長い値だけの欠陥は見ない。
//! - 関連データは 200 文字の合成値だけ。それより後ろや途中の欠け、大小の文字を同一視する正規化、
//!   本体が作る形の値だけで起きる欠陥は見ない。
//!
//! 平文:
//! - 断片（16 文字を 8 文字ずつずらす）より短い露出（23 文字未満は見逃しうる）。平文の長さが分かること。
//! - 4,096 文字を超える平文、空の平文、base64url でない文字を含む平文。
//!
//! 実行のしかた:
//! - 暗号をせず、平文をプロセス内や共有の場所に置いて番号を返す形は、全件に合格しうる。
//! - 環境が同じインスタンスや写しを返すと、同じ鍵の別のインスタンスの確かめにならない。別のプロセス・台で
//!   復号できること、同時の呼び出し。
//! - 断った後の開き直しは、開けることだけを見て、戻る平文は比べない。
//! - 時間がたった後や、まれに起きる失敗。比較の時間差（`open` の失敗の速さから中身が漏れること）。
//! - 平文・関連データ・鍵をログに出すこと、保持すること、失敗や `Debug` に載せること。
//! - 流した実装と鍵の扱いが本番と同じであること。
//!
//! 正しい暗号でも落ちる条件:
//! - 詰め文字の欠けや余った文字を許す復号（契約は、暗号文の変更をすべて失敗にする）。
//! - 失敗が続くと断る口や、呼び出しの回数を制限する口。16 進の実装では、1 回の実行で `open` を約 5,000 回
//!   （ほとんどが失敗する値）、`seal` を約 210 回呼ぶ。

use std::fmt;
use std::io::Write;

use crate::contract::pending_seal_port::{PendingSealEnvironment, seal_cases};
use crate::contract::session_token_store::Verdict;

/// 暗号の口の契約ケースの報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_db_tests::suite::PendingSealReport;
/// let r = PendingSealReport { implementation: "a", outcomes: Vec::new() };
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::PendingSealReport;
/// let r: Option<PendingSealReport> = None;
/// ```
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSealReport {
    implementation: &'static str,
    outcomes: Vec<(&'static str, Verdict)>,
}

impl PendingSealReport {
    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// ケース名と結果の組。
    pub fn outcomes(&self) -> &[(&'static str, Verdict)] {
        &self.outcomes
    }

    /// 流したケースの件数。
    pub fn executed(&self) -> usize {
        self.outcomes.len()
    }

    /// 不合格の件数。
    pub fn failed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
            .count()
    }

    /// 不合格か実行 0 件なら試験を失敗させる。合格を表す値は返さない（AUDB-6）。
    ///
    /// # Panics
    ///
    /// 上の条件のどれか。
    pub fn assert_clean(&self) {
        let passed =
            !self.outcomes.is_empty() && self.outcomes.iter().all(|(_, v)| *v == Verdict::Passed);
        assert!(passed, "{self}");
    }
}

impl fmt::Display for PendingSealReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "pending seal port contract for {}: executed={}, failed={}",
            self.implementation,
            self.executed(),
            self.failed(),
        )?;
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => writeln!(f, "  failed: {name}: {reason}")?,
                Verdict::Unconfirmed(reason) => {
                    writeln!(f, "  unconfirmed: {name}: {reason:?}")?;
                }
                Verdict::Passed => {}
            }
        }
        Ok(())
    }
}

/// 8 件の報告を、表示せずに作る。
pub(crate) fn pending_seal_report<E: PendingSealEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> PendingSealReport {
    let outcomes = seal_cases::<E>()
        .into_iter()
        .map(|(name, case)| {
            let verdict = match case(environment) {
                Ok(()) => Verdict::Passed,
                Err(reason) => Verdict::Failed(reason),
            };
            (name, verdict)
        })
        .collect();
    PendingSealReport {
        implementation,
        outcomes,
    }
}

/// 8 件を流して報告を返す。引数は [`pending_seal_port`] と同じ。
pub fn pending_seal_port_report<E: PendingSealEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> PendingSealReport {
    let report = pending_seal_report(implementation, environment);
    // 試験の出力の取り込みに隠れないように、報告を標準エラーへ直接書く。
    let _ = write!(std::io::stderr().lock(), "{report}");
    report
}

/// 組込み先の暗号の口に契約ケース 8 件を流し、問題があれば試験を失敗させる。
///
/// # Panics
///
/// [`PendingSealReport::assert_clean`] の条件。
pub fn pending_seal_port<E: PendingSealEnvironment>(implementation: &'static str, environment: &E) {
    pending_seal_port_report(implementation, environment).assert_clean();
}
