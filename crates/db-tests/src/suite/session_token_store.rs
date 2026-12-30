//! `client` の保存の口の契約ケースを流す入口と報告（TASK-325。OCL-56・AUDB-20・LIB-11。名前は仮称）。
//!
//! ログアウトの保存の口（`SessionLogoutStore`）は、別の入口 [`session_logout_store`] の 15 件で流す。
//! この口を実装する組込み先は、29 件に加えて流す義務がある。別の入口なので、流し忘れても
//! 機械では気付けない（下の「ログアウトの入口」）。
//!
//! [`session_token_store`] は実際の保存先に流せる 29 件、[`session_token_store_interleaved`] は
//! 割り込みの総当たり 3 件（poll の回数で進み方が決まる模擬専用）を流す。29 件のうち `overlap begin`・
//! `overlap store`・`overlap release`（`D-2026-12-29-2` の (3)(f)）は、違う操作を別の口と同じ口で重ねる。
//!
//! 見ない範囲: 割り込みの総当たり（実際の保存先）、別のプロセス、2 つの口が状態を共有していないこと
//! （型では防げない）、流した実装が本番と同じであること、失効の直後に値の欄を表にある別の値へ
//! 置き換える形、別の保存先に置いたアクセストークンの扱い（読み戻しが返すものだけを見る）。排他の確かめは時間に頼る確率的なもので、
//! 2 つの key の世代が違う保存先では、key を無視する解放の検出が弱くなる。順の実行は呼び出しが多く
//! （6,435 通りと 9,455 通りの手順を、組ごとに新しい記録で流す）、実際の保存先では時間が掛かる。
//!
//! `Err` の呼び出しは、効き（印・書き込み）が残ることも残らないこともあるとして照らす（型の doc。
//! この照らし方は Claude の読み）。同時の開始と保存は、成立を返すのが多くて 1 件で、`Err` があれば
//! 0 件も通し、後の記録で確かめる。同時の呼び出しは 2 つの口に分けるが、重なるかは保存先と進める
//! 関数によるので、実際の保存先では重ならない回がありうる（その回は、口ごとの lock だけの実装も通る）。
//!
//! 重ねる 3 件は、元の口の操作を 1〜8 回の poll で止め、その間に別の口と同じ口の操作（開始・保存・
//! 解放を 2 手まで、または失効か再ログインを 1 手）を流す。部品が止められるのは呼び出し側の進みだけで、
//! 保存先の側で実際に重なったかは確かめられない。合格は、重なった回の根拠にならない。1 回の poll で
//! 終わる口（同期の口を包んだ実装）では何も重ならない。poll の間で分かれない割れ（1 回の poll の中の
//! 複数の依頼、別のスレッドへ投げた処理）も見えない。応答が別の場所から届く口では、応答の速さや混み具合で
//! 重ならない回があり、同じ欠陥の実装が合格することがある。1 回の合格を、欠陥が無いことの根拠にしない。`Err` を返した呼び出しを含む組は、後で確定する
//! こともあるので順の結果とは照らさず、番号の使い直し、同じ refresh を返した数（解放に渡した別々の印の
//! 数 + 1 まで）、開始が返す refresh がありうる番号で、渡した世代や記録と食い違わないこと、失効した記録が戻らず値も
//! 変わらないこと、世代が下がらないこと、記録の組が効きうる書き込みの組であることだけを見る。`Err` の
//! 後に世代を確かめずに遅れて書く形（任意の入口の 5 件が別に見る）と、呼び出しの途中で契約に反する状態を作り後の確かめより前に戻す形は
//! 見ない。組込み先がコードで確かめる。保存の分は下の「遅れた確定の入口」（#8240）が見る。ログアウトの
//! 遅れた確定（`D-2026-12-30-7` の (3)(k)）と開始・解放の遅れた確定（`D-2026-12-30-7` の (3)(l)）は限界。29 件はログアウトを重ねない。重ねずに失効した記録とも比べるので、
//! 失効が値を消すかどうかは毎回同じであることと、`Err` を返した口を続けて使えることを前提にする。
//!
//! 同期の lock を保ったまま譲り、別の呼び出しが poll の中でその lock を待つ口は、試験が止まる（始めた
//! ケースの名前を標準エラーに出す）。待つ実装は、待った組ごとに応答の上限の 1/10 以上が掛かる。全ての
//! 組で待つと最大 1,120 回になり、上限 5 秒なら 9 分を超えうる。1 回も止められなかった組の数は、
//! 報告に出す（合否に使わない）。
//!
//! # ログアウトの入口
//!
//! 15 件は、返る refresh が失効の直前の値であること（印の付いた更新の途中・別の口の保存の後・再ログインの
//! 後を含む）、世代の加算と印の消去（排他の保持中を含む）、ログアウトの後の再ログインと時間の経過、
//! 呼び直し、記録の無い key、key ごと、排他を持つ口を待たないこと、開始・保存・解放・再ログイン・
//! ログアウトとの重なり（失効は 1 手）、別の key の操作との重なりを見る。重なりの合否と限界は上の
//! 3 件と同じで、重ならなかった組は何も確かめていない。
//!
//! ログアウトで失効させた記録は、refresh を記録の元の期限まで残す（`D-2026-12-30-3` の (3)(a)）。読み戻しに
//! 残ること、もう一度のログアウト（別の口と元の口。成功の後と `Err` の後）が同じ値を返すこと、時間を
//! 進めた後も失効のままであること、記録の元の期限を過ぎた後のログアウトが返さず、その後の記録に残らないこと、再ログインの後に前のセッションの値が返らず
//! 残らないことを見る（消すのは利用者の決定 `D-2026-12-30-7` の (3)(i)。期限の後に誰も呼んでいない時点で残っていることは
//! 不合格にしない。定期の片付けは見ない）。成功の後にも求めるのは、返事だけが失われた呼び出しを保存先が
//! 成功と区別できないことによる Claude の読み。ログアウト以外の経路（環境の失効）で失効させた記録には
//! 求めない。
//!
//! `Err` を返した組は順の結果と照らさず、後の記録だけを見る。ログアウトが `Err` の後に遅れて確定する形は
//! 見ない（保存の分は下の「遅れた確定の入口」）。
//!
//! # 遅れた確定の入口
//!
//! [`session_late_commit_store`] の 5 件は、保存の失敗と遅れを起こせる組込み先だけが使う（任意。
//! #8240）。上の「見ない範囲」のうち、`Err` の後の遅れた確定（保存の分）はこの入口が見る。
//!
//! # ログアウトの宣言
//!
//! `declared` で宣言できる組は（`logout holds over time`, `TimeNotPassed`）の 1 つだけ
//! （`D-2026-12-30-2` の (3)(h)。#8262。ケースの名前は仮称）。時間がたっても、ログアウトした記録が有効に
//! 戻らないことだけを見るケースで、宣言すれば失敗にしない。宣言した件は合格に数えず、名前と数は報告に出る。
//! 宣言した組込み先では、失効が時間で解ける不具合を見つけられない。時間だけで世代が戻る不具合も見つけ
//! られない（番号 138 の伺いでは示していない。Claude の読み）。期限の後を見る `logout after expiry` は
//! 宣言できない（時間を進められない環境は `pass_expiry` を上書きして期限だけを過ぎさせる）。排他（`SessionLock`）の解放を
//! 待つログアウトは不合格にする（`D-2026-12-30-2` の (3)(g)）。重ならなかった組の数には、止められなかった組と、最初の
//! 読み戻しの間に操作が終わった組を数える。
//!
//! 重ねる組は 332 で、待つ実装で全ての組が待つと最大 2,656 回（組の数 × 止める回数の 8）になり、上限
//! 5 秒なら 22 分を超えうる。

use std::fmt;
use std::io::Write;
use std::time::Duration;

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;

use crate::contract::session_token_store::{
    Case, Cx, Drive, POLL_BOUND, SessionLateCommitEnvironment, SessionLogoutStoreEnvironment,
    SessionTokenStoreEnvironment, Task, UnconfirmedReason, Unpaused, Verdict, interleaved_cases,
    late_cases, logout_cases, poll_advance, run, store_cases,
};

/// 宣言できる（ケース名, 理由）の組。
const DECLARABLE: [(&str, UnconfirmedReason); 6] = [
    ("held mark", UnconfirmedReason::HolderWaited),
    ("held store", UnconfirmedReason::HolderWaited),
    ("held revoke", UnconfirmedReason::HolderWaited),
    ("held mark over time", UnconfirmedReason::HolderWaited),
    ("marks over time", UnconfirmedReason::TimeNotPassed),
    ("held mark over time", UnconfirmedReason::TimeNotPassed),
];

/// ログアウトの入口で宣言できる組（`D-2026-12-30-2` の (3)(h)）。
const LOGOUT_DECLARABLE: [(&str, UnconfirmedReason); 1] =
    [("logout holds over time", UnconfirmedReason::TimeNotPassed)];

/// [`session_token_store`] が流さないケース。
const NOT_RUN: &[&str] = &[
    "interleaved begin",
    "interleaved store",
    "interleaved release",
];

/// 報告を作った入口の種類。表示の見出し・宣言できる組・数えの注をここで選ぶ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// 29 件と割り込みの 3 件。
    Store,
    /// ログアウトの 15 件。
    Logout,
    /// 遅れた確定の 5 件。
    LateCommit,
}

impl Entry {
    fn title(self) -> &'static str {
        match self {
            Entry::Store => "session token store",
            Entry::Logout => "session logout store",
            Entry::LateCommit => "session late commit store",
        }
    }

    /// ログアウトの入口は [`LOGOUT_DECLARABLE`] の 1 組だけ。遅れた確定の入口は宣言を受けない。
    fn declarable(self) -> &'static [(&'static str, UnconfirmedReason)] {
        match self {
            Entry::Store => &DECLARABLE,
            Entry::Logout => &LOGOUT_DECLARABLE,
            Entry::LateCommit => &[],
        }
    }

    /// 1 回も止められなかった組の数の行に足す注。
    fn unpaused_note(self) -> &'static str {
        match self {
            Entry::Logout => " (logout cases count runs ended during the first read-back)",
            Entry::Store | Entry::LateCommit => "",
        }
    }
}

/// 保存の口の契約ケースの報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_db_tests::suite::SessionTokenStoreReport;
/// let r = SessionTokenStoreReport { entry: todo!(), implementation: "a", outcomes: Vec::new(), declared: Vec::new(), not_run: &[], unpaused: Vec::new(), late_writes: (0, 0) };
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::SessionTokenStoreReport;
/// let r: Option<SessionTokenStoreReport> = None;
/// ```
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTokenStoreReport {
    entry: Entry,
    implementation: &'static str,
    outcomes: Vec<(&'static str, Verdict)>,
    declared: Vec<(&'static str, UnconfirmedReason)>,
    not_run: &'static [&'static str],
    unpaused: Vec<Unpaused>,
    /// 遅れた確定の入口だけが数える。（値を変えた数, 通した数）。
    late_writes: (usize, usize),
}

impl SessionTokenStoreReport {
    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// ケース名と結果の組。
    pub fn outcomes(&self) -> &[(&'static str, Verdict)] {
        &self.outcomes
    }

    /// この入口が流さなかったケース。
    pub fn not_run(&self) -> &[&'static str] {
        self.not_run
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

    /// 確かめられなかった件数（宣言の有無によらない。合格に数えない）。
    pub fn unconfirmed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Unconfirmed(_)))
            .count()
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.outcomes.is_empty() {
            problems.push("no case was executed".to_string());
        }
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => problems.push(format!("failed: {name}: {reason}")),
                Verdict::Unconfirmed(reason) if !self.declared.contains(&(name, reason)) => {
                    problems.push(format!("unconfirmed and not declared: {name}: {reason:?}"));
                }
                _ => {}
            }
        }
        let declarable = self.entry.declarable();
        for (i, pair) in self.declared.iter().enumerate() {
            let (name, reason) = pair;
            if !declarable.contains(pair) {
                problems.push(format!("cannot be declared: {name}: {reason:?}"));
            }
            if self.declared[..i].contains(pair) {
                problems.push(format!("declared twice: {name}: {reason:?}"));
            }
        }
        problems
    }

    /// 不合格・実行 0 件・宣言の無い「確かめられない」・誤った宣言のどれかがあれば試験を失敗させる。
    /// 合格を表す値は返さない（AUDB-6）。
    ///
    /// # Panics
    ///
    /// 上の条件のどれか。
    pub fn assert_clean(&self) {
        let problems = self.problems();
        assert!(problems.is_empty(), "{self}problems: {problems:#?}");
    }
}

impl fmt::Display for SessionTokenStoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} contract for {}: executed={}, failed={}, unconfirmed={}",
            self.entry.title(),
            self.implementation,
            self.executed(),
            self.failed(),
            self.unconfirmed(),
        )?;
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => writeln!(f, "  failed: {name}: {reason}")?,
                Verdict::Unconfirmed(reason) => {
                    let declared = self.declared.contains(&(name, reason));
                    writeln!(
                        f,
                        "  unconfirmed (not counted as passed): {name}: {reason:?}, declared={declared}"
                    )?;
                }
                Verdict::Passed => {}
            }
        }
        for &(name, reason) in &self.declared {
            if self.outcomes.contains(&(name, Verdict::Passed)) {
                writeln!(f, "  declared but confirmed: {name}: {reason:?}")?;
            }
        }
        for &Unpaused { case, never, total } in &self.unpaused {
            write!(f, "  never paused (information only, not a verdict): ")?;
            write!(f, "{case}: {never} of {total}")?;
            writeln!(f, "{}", self.entry.unpaused_note())?;
        }
        let (changed, total) = self.late_writes;
        if total > 0 {
            write!(
                f,
                "  late write observed in late store alone (information only, not a verdict): "
            )?;
            writeln!(f, "{changed} of {total}")?;
        }
        for name in self.not_run {
            writeln!(f, "  not run by this entry: {name}")?;
        }
        Ok(())
    }
}

/// ケースを流して報告を作る。
fn collect<E: SessionTokenStoreEnvironment>(
    entry: Entry,
    implementation: &'static str,
    cases: &[(&'static str, Case<E>)],
    cx: &Cx<'_, E>,
    declared: &[(&'static str, UnconfirmedReason)],
    not_run: &'static [&'static str],
) -> SessionTokenStoreReport {
    let outcomes = run(cases, cx);
    SessionTokenStoreReport {
        entry,
        implementation,
        outcomes,
        declared: declared.to_vec(),
        not_run,
        unpaused: cx.unpaused.take(),
        late_writes: cx.late_writes.take(),
    }
}

/// 試験の出力の取り込みに隠れないように、報告を標準エラーへ直接書く。
fn shown(report: SessionTokenStoreReport) -> SessionTokenStoreReport {
    let _ = write!(std::io::stderr().lock(), "{report}");
    report
}

/// 0 件の扱いの試験にだけ使う、ケースを流していない報告。
#[cfg(test)]
pub(crate) fn empty_report() -> SessionTokenStoreReport {
    SessionTokenStoreReport {
        entry: Entry::Store,
        implementation: "none",
        outcomes: Vec::new(),
        declared: Vec::new(),
        not_run: &[],
        unpaused: Vec::new(),
        late_writes: (0, 0),
    }
}

/// 29 件の報告を、表示せずに作る。
pub(crate) fn store_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
    announce: bool,
) -> SessionTokenStoreReport {
    let drive = Drive {
        advance,
        limit: response_limit,
    };
    let mut cx = Cx::new(environment, drive);
    cx.announce = announce;
    collect(
        Entry::Store,
        implementation,
        &store_cases(),
        &cx,
        declared,
        NOT_RUN,
    )
}

/// 割り込み 3 件の報告を、表示せずに作る。
pub(crate) fn interleaved_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> SessionTokenStoreReport {
    let drive = Drive {
        advance: &poll_advance,
        limit: POLL_BOUND,
    };
    let cx = Cx::new(environment, drive);
    collect(
        Entry::Store,
        implementation,
        &interleaved_cases(),
        &cx,
        &[],
        &[],
    )
}

/// 29 件を流して報告を返す。引数は [`session_token_store`] と同じ。
pub fn session_token_store_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) -> SessionTokenStoreReport {
    shown(store_report(
        implementation,
        environment,
        &advance,
        response_limit,
        declared,
        true,
    ))
}

/// 組込み先の保存の口に契約ケース 29 件を流し、問題があれば試験を失敗させる。
///
/// - `advance`: future を、完了するか渡した時間が過ぎるまで進める関数（例: ランタイムの
///   `block_on` と時間切れ）。
/// - `response_limit`: 応答 1 回の上限。超えた呼び出しは不合格。排他の確かめはこの 4 倍待つ。
///   環境の非同期の操作（記録の作成・口を開く・読み戻し・失効・再ログイン・時間を進める）にも掛かる。
///   実時間で待つ `pass_time` は、上限を超えれば不合格。
/// - `declared`: 「確かめられない」を受け入れる（ケース名, 理由）。宣言できるのは、保持者を待った
///   `held mark`・`held store`・`held revoke`・`held mark over time` と、時間を進められない
///   `marks over time`・`held mark over time` だけ。
///
/// 合格しても、2 者が同じ refresh を送りうる実装は残る。違う操作（保存と開始、解放と開始など）を
/// 重ねるのは `overlap` の 3 件だけで、重ならなかった回は何も確かめていない（限界はこの module の
/// 説明と `docs/records/t325-store-overlap.md`）。同時の呼び出しが重ならない回は、口ごとの lock だけの
/// 実装も通る。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_token_store<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) {
    session_token_store_report(
        implementation,
        environment,
        advance,
        response_limit,
        declared,
    )
    .assert_clean();
}

/// 割り込みの総当たり 3 件を流して報告を返す。poll の回数で進むので、模擬専用。
/// `Err` で返った呼び出しは、実行した場合と実行しない場合の両方と照らす。後の呼び出しで確定する
/// 形は通さない。
pub fn session_token_store_interleaved_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> SessionTokenStoreReport {
    shown(interleaved_report(implementation, environment))
}

/// 割り込みの総当たり 3 件を流し、問題があれば試験を失敗させる（模擬専用）。
/// `Err` で返った呼び出しは、実行した場合と実行しない場合の両方と照らす。後の呼び出しで確定する
/// 形は通さない。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_token_store_interleaved<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) {
    session_token_store_interleaved_report(implementation, environment).assert_clean();
}

/// ログアウトの 15 件の報告を、表示せずに作る。
pub(crate) fn logout_report<E>(
    implementation: &'static str,
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
    announce: bool,
) -> SessionTokenStoreReport
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let drive = Drive {
        advance,
        limit: response_limit,
    };
    let mut cx = Cx::new(environment, drive);
    cx.announce = announce;
    collect(
        Entry::Logout,
        implementation,
        &logout_cases(),
        &cx,
        declared,
        &[],
    )
}

/// ログアウトの 15 件を流して報告を返す。引数は [`session_logout_store`] と同じ。
pub fn session_logout_store_report<E>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) -> SessionTokenStoreReport
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    shown(logout_report(
        implementation,
        environment,
        &advance,
        response_limit,
        declared,
        true,
    ))
}

/// 組込み先のログアウトの保存の口に契約ケース 15 件を流し、問題があれば試験を失敗させる。
///
/// **`SessionLogoutStore` を実装する組込み先は、[`session_token_store`] に加えてこの入口を流す義務がある。**
/// 別の入口なので、流し忘れても機械では気付けない（29 件の合格は、ログアウトの口を何も確かめない）。
///
/// 引数は [`session_token_store`] と同じ。`declared` で宣言できるのは（`logout holds over time`,
/// `TimeNotPassed`）の 1 組だけで、ほかを渡せば「宣言できない」誤りになる。
/// 合格しても、重ならなかった
/// 組と遅れた確定は確かめていない（この module の説明の「ログアウトの入口」）。
/// 合格は確定の根拠にしない（ACPT-7）。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_logout_store<E>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    session_logout_store_report(
        implementation,
        environment,
        advance,
        response_limit,
        declared,
    )
    .assert_clean();
}

/// 遅れた確定の 5 件の報告を、表示せずに作る。
pub(crate) fn late_report<E: SessionLateCommitEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    response_limit: Duration,
    announce: bool,
) -> SessionTokenStoreReport {
    let drive = Drive {
        advance,
        limit: response_limit,
    };
    let mut cx = Cx::new(environment, drive);
    cx.announce = announce;
    collect(
        Entry::LateCommit,
        implementation,
        &late_cases(),
        &cx,
        &[],
        &[],
    )
}

/// 遅れた確定の 5 件を流して報告を返す。引数は [`session_late_commit_store`] と同じ。
pub fn session_late_commit_store_report<E: SessionLateCommitEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) -> SessionTokenStoreReport {
    shown(late_report(
        implementation,
        environment,
        &advance,
        response_limit,
        true,
    ))
}

/// `Err` を返した保存が後から遅れて確定する場面の 5 件を流し、問題があれば試験を失敗させる
/// （任意の入口。#8240）。
///
/// 保存の失敗と遅れを起こせる組込み先だけが使う。流さない組込み先の欠けはここでは見つからないので、
/// `docs/records/t325-store-usage.md` の 11 章の項目をコードで確かめる。引数は [`session_token_store`] の
/// 前の 4 つと同じ。「確かめられない」は宣言できず、あれば失敗する。
///
/// 合格しても、次は確かめていない。失敗した保存が世代だけを余分に進める形、呼び出しの途中で契約に
/// 反する状態を作り後の確かめより前に戻す形（どちらも見ないと決めた）。ログアウトの遅れた確定、
/// 環境の口が実際には送らずに [`LateCommit::Sent`](crate::contract::session_token_store::LateCommit)
/// を返す形。最後の形は、報告の `late write observed in late store alone` が `0 of 1` かで疑う（後から
/// 何も書かない保存先も 0 になる。`1 of 1` でも、ほかの 4 件で送ったことは示さない）。別の者の排他を
/// 解く形も見ない。開始と解放の遅れた確定も見ない（限界。`D-2026-12-30-7` の (3)(l)。組込み先がコードで確かめる）。合格は確定の根拠にしない（ACPT-7）。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_late_commit_store<E: SessionLateCommitEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) {
    session_late_commit_store_report(implementation, environment, advance, response_limit)
        .assert_clean();
}
