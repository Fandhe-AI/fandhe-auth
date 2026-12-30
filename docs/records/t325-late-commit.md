# TASK-325: 失敗を返した保存の遅れた確定を見る任意の入口（#8240）

対象は `client` の保存の口 `SessionTokenStore` の `store_renewed`（`OCL-56`・`AUDB-20`・`LIB-12`）。起点は利用者の決定 `D-2026-12-30-1` の (3)(f) で、失敗と遅れを起こせる組込み先だけが使う任意の契約テストを別の入口で足し、起こせない組込み先にはコードで確かめる項目を示す。名前・ケース・合否の形は Claude の案で、合格は確定の根拠にしない（ACPT-7）。

## 入口と環境の口

入口は `suite` の `session_late_commit_store`（報告を返す `session_late_commit_store_report`）。引数は環境・進める関数・応答の上限で、宣言は受けない。環境は 29 件と同じ trait に加えて、試験の型で `SessionLateCommitEnvironment` を実装する。本番の保存の口には何も足さない。

| 口 | 守ること |
|---|---|
| `fail_next` | その口の次の 1 回の保存を `Err` にし、書き込みは保存先に届く前で止める。行の lock やトランザクションを持ったまま止めない |
| `commit_held` | 止めた書き込みを実際に送り、保存先の処理が終わってから「送った」を返す。止めたものが無ければ「無い」を返す |

遅らせる操作は列挙 `LateOperation`（今は保存の 1 つ。後から増やせる）。

## ケース（5 件）

どのケースも、別の key にも印を置いてから保存を失敗させ、世代が下がっていないことと印が残ることを見て、間の操作を流した後に止めた書き込みを通す。失敗の直後と通した後に、別の key の記録（世代まで）と印が変わらないことと、記録の無い key に記録ができないことを見る。`after retry`・`after newer store`・`after login` は、最後に失敗の前の世代の開始が `Superseded` で、同じ引数の保存が成立せず記録が変わらないことを見る。`alone` で書けたときも、同じ引数の呼び直しが成立しないことを見る（呼び直しの `Err` は許す）。

| ケース | 間の操作 | 合格の条件 | そのケースだけで落ちる模擬 |
|---|---|---|---|
| `late store alone` | なし | 失敗の前の組なら印が残る。保存しようとした組なら世代が進み（数は見ない）、その組の refresh で印を置ける | HalfWritten、CommitOnlyUnmarks、CommitOnlyAdvances、CommitKeepsGeneration、CommitKeepsMark、WrittenRetryAccepted |
| `late store after retry` | 同じ組の呼び直し（成立）と次の印 | 値と印が変わらない | WritesSameValueAgain |
| `late store after newer store` | 別の口の後の保存と次の印 | 同上 | OverwritesLaterStore |
| `late store after revoke` | 失効 | 有効に戻らず、値は失効の直後のままか「なし」。失敗の時点の世代と今の世代で、開始は `Missing`、保存は `Superseded`（別の組の保存なので `Err` は不合格）。保存のたびに有効でなく値と世代が変わらず、最後の開始も `Missing` | RevivesRevoked、WritesIntoRevoked、RevokedBeginWorksAgain、RevokedStoreWorksAgain、RevokedRefusedSaveWrites、RevokedSecondSaveRevives、RevokedSaveReopensBegin |
| `late store after login` | 再ログインと次の印 | 値と印が変わらない | OverwritesLogin |

世代を確かめない形（Unchecked）は後ろの 4 件で、条件に合わない書き込みが印だけを解く形（RefusedClearsMark）は呼び直し・後の保存・再ログインの 3 件で落ちる。拒んだ後に古い世代の開始か保存が通る形（StaleBeginWorksAgain、StaleStoreWorksAgain、StaleStoreWritesButRefuses）は呼び直し・後の保存・再ログインの 3 件で落ちる。失敗した保存が世代だけを戻し、次の書き込みで追いつく形（FailureRewindsGeneration）と、失敗の時点で印が消える形（FailureClearsMark）と、別の key か記録の無い key に触る形（TouchesOtherKey、FailureClearsOtherMark、CommitClearsOtherMark、CommitCreatesAbsent）は 5 件とも落ちる。29 件は失敗を仕掛けず壊した所が動かないので、29 件を通ることは代表の 1 形（Unchecked）だけを流して確かめる。通る対照は、世代を確かめて遅れて確定する、失効で値を消してから同じく確かめる、後から何も書かない、同じ値は書かないの 4 形と、下の「見ない」の 2 形。模擬〔モック〕は `contract/session_token_store/mocks/late.rs`。

## 合格にしない組（「確かめられない」）

宣言できないので、入口は失敗する。

- 何も仕掛けていない `commit_held` が「送った」と返す、または仕掛けた後の保存が `Err` にならない（`FailureNotInduced`。模擬 AlwaysSent、NeverArmed）
- 通す前に記録がもう変わっている、または `commit_held` が「無い」と返す（`LateCommitNotHeld`。模擬 CommitsBeforeFailing、NothingKept）

限界: 仕掛けた後にだけ「送った」と返し、実際には送らない環境（模擬 SentWithoutSending）は、後から何も書かない保存先と区別できず合格する。試験用に条件の違う文を送る環境も見つけられない。どちらも環境のコードで確かめる。

## 環境の口を疑う手掛かり

- 報告の `late write observed in late store alone (information only, not a verdict): N of 1` は、`late store alone` で止めた書き込みが値を変えた数である。合否に使わない。`0 of 1` なら、後から何も書かない保存先か、送っていない環境かを疑う。`1 of 1` でも、ほかの 4 件で送ったことは示さない。
- 世代の条件を外した試験用の口（本番の型ではない）で 1 度流し、後ろの件（`after retry`・`after newer store`・`after login`。有効の条件も外せば `after revoke`）が落ちることを確かめる。落ちなければ、止めた書き込みは保存先に届いていない。

## 見ないと決めた形

利用者の決定（`D-2026-12-30-1` の (3)(f)）。

- 失敗した保存が、世代の番号だけを余分に進める形（模擬 FailureBumpsGeneration、RefusedBumpsGeneration は合格する）。同じ組を 2 回書いて世代だけが余分に進み、値も印も変わらない形も、これに含めて読んだ（Claude の読み）
- 呼び出しの途中で契約に反する状態を作り、後の確かめより前に元へ戻す形

## 代償と残り

- 呼び直し（同じ引数の 2 回目の保存）が `Err` のときは、世代だけが進む形を見ない。
- 遅れて書けたときに、記録の印の番号の数え方を振り直す形は見ない（限界。前に解いた印の番号が後でまた使われうる）。
- 遅れた書き込みが別の者の排他を解く形は見ない。

- 任意の入口なので、流さない組込み先の不足は見つからない。コードで確かめる項目は `t325-store-usage.md` の 11 章。
- ログアウトの遅れた確定は実装していない（利用者に伺う）。開始と解放の遅れた確定も見ない。どれも #8262 で追う。
  - （2026-12-30 追記）利用者の決定の`D-2026-12-30-7` の (3)(k)（ログアウト）・(l)（開始と解放）で、限界と決まった。組込み先がコードで確かめる。
- 報告の型の表示の切り替えは、契約の名前の文字列の比較から、作る時に渡す入口の種類に改めた。「never paused」のログアウト向けの注は、29 件の報告に出さない（#8268 の指摘）。
- 実際の保存先（DB）では流していない。#8262 の判断（ログアウトの呼び直し、宣言）は先取りしていない。

## 判定

人が記入する。

| 判定者 | 判定日 | 結果 |
|---|---|---|
| | | |
