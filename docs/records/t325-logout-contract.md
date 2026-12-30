# TASK-325 の残り: ログアウトの保存の口の契約テスト（#8248）

2026-12-30。対象は `SessionLogoutStore`（`OCL-56`・`AUDB-20`・`LIB-11`・`LIB-12`）。**合格は「確定」にも行の充足の根拠にもしない**（`ACPT-7`・`CG-2`）。型・関数・ケースの名前は仮称。

別の入口にすること、この口を実装する組込み先に流す義務があると説明に書くこと、29 件と宣言できる 6 組を変えないことは、利用者の決定（#8248 の 2026-12-30 の記録。一括の答えで、範囲は示した案の文まで。spec への記録は未了）。ケースの中身と確かめ方は Claude の案。代償として、別の入口なので流し忘れても機械では気付けない。

## 流し方

`SessionTokenStoreEnvironment`（29 件と同じもの）に加えて `SessionLogoutStoreEnvironment` を試験の型に実装し、`suite::session_logout_store`（または報告を返す `session_logout_store_report`）に、同じ環境・進める関数・応答の上限を渡す。足すのは `mark_remains`（送信前の印が、今の記録に効く形で残っているか）の 1 つで、失効した記録の印は口の戻り値から見えないため。例は `crates/third-party-host/tests/session_token_store.rs`。宣言できる「確かめられない」は無い。本番の型には実装しない。

## 契約の文とケース

| 契約の文（`session_logout.rs` と、継ぐ型の doc） | ケース |
|---|---|
| 失効の直前に保存していた refresh を返す | `logout returns refresh`・`logout sees the newest refresh`（別の口の保存と解放の後、印の付いた更新の途中、再ログインの後）・`logout per key` |
| 失効・世代の加算・印の消去・取り出しを 1 つの原子的な操作で行う | `overlap logout`・`overlap begin with logout`・`overlap store with logout`・`overlap release with logout`。加算と印の消去の有無は `logout returns refresh`・`logout with mark` |
| 排他も世代の一致も条件にしない。印があっても成立する | `logout while held`（別の口と保持者の口）・`logout with mark`・`logout sees the newest refresh` |
| 記録が無ければ `Ok(None)` | `logout absent key` |
| 失効済みで refresh が残っていれば返してよい。世代は戻さない | `repeated logout`・`logout after revocation`（残っていた値か無しを通す。値を消すなら世代が進むことは `SessionLock` の文） |
| `Err` は確定したかが分からない。呼び直す | 重ねる 4 件のうち `Err` を含む組 |
| 失効した記録は開始が `Missing`、保存が `Superseded`（`SessionTokenStore`） | `logout returns refresh`・`logout with mark`・`repeated logout` |

## 重ねる 4 件

止める操作 X を元の口で 1〜8 回の poll で止め、列 Y を別の口と元の口で流してから X を終える。Y は開始・保存・解放・ログアウト・再ログインを 2 手までつないだ列で、X がログアウトなら失効の 1 手も流し、ほかの X はログアウトを含む列だけにする。合否は「X を列のどこか 1 点で止めずに実行する」順の結果（返り値・記録・印・呼び直しのログアウト）との一致で決める。世代は進んだかだけを比べる。

`Err` を返した呼び出しを含む組は順の結果と照らさない。後の記録で、世代が下がらないこと、ログアウトか失効が成功した列（再ログインなし）で記録が戻らないこと、失効した記録が世代を進めていて印が無いこと、返った値と記録の値がありうる番号であること、呼び直しが記録に残る refresh を返すことを見る。

時間: 重ねる組は 224。別の呼び出しを待つ保存先では、待った呼び出しごとに応答の上限の 1/10 以上が掛かるので、試験の時間の制限はこの分を見込む。`logout while held` が落ちるときは、上限の 4 倍を待つ。

## 模擬の対照（`mocks/logout.rs`）

下の形は、どれも 29 件を通り、12 件の入口で落ちる（落ちるケースと理由の文は試験に固定した）。

| 形 | 落ちるケース |
|---|---|
| 失効してから読む、読んでから失効する、加算を後の依頼にする、印の消去を後の依頼にする、変わっていれば `Ok(None)` | `overlap logout` |
| 世代を進めない、印を残す、失効しない、ログアウトだけの欄を立てる | 順のケース |
| 印があれば無し・`Err`、排他を待つ、保持中は `Err`、前に読んだ世代が条件、口の写しを返す | `logout with mark`・`logout while held`・`logout sees the newest refresh` ほか |
| 無い key で `Err`・記録を作る、key を無視する | `logout absent key`・`logout per key` |
| 失効済みに別の値を返す、世代を進めずに消す | `repeated logout`・`logout after revocation` |
| 開始・保存が、ログアウトの欄を前の依頼で読む | `overlap begin with logout`・`overlap store with logout` |
| `Err` の前に、半端に失効する・世代を戻す・印を残す・別の値を書く・呼び直しで返さなくする・失効した記録を書き戻す | `overlap logout`・`overlap store with logout` |

通る対照は、値を残す形、消す形、失効済みには返さない形、読んでから条件つきで書いてやり直す形、依頼の間だけ行の lock を持つ形（待ったことを数える）、変わっていれば何もせず `Err`、書いてから `Err`、別のスレッドが応答する第三者役。重ねる 4 件は、どの組も 1 回目の poll で止められたことを見る。

## 見ないもの

- `Err` の後の遅れた書き込み（#8240 が別の入口で扱う）。
- 保存先で実際に重なったか。重ならなかった組は何も確かめていない。1 回の poll で終わる口では何も重ならない。一度も止められなかった組の数は報告に出すが、合否に使わない。
- 8 回より後の poll の境目、列が 3 手以上の形、別のプロセス、本番の失効と再ログイン、Provider の側の失効。
- `Err` を含まないのに重なりで結果が変わりうる保存先（順の結果が毎回同じでないもの）。

排他（`SessionLock`）の実装を行の lock にして、ログアウトが解放を待つ保存先は `logout while held` で不合格になる。29 件では同じ保存先を「確かめられない」と宣言できるが、ログアウトの口の文は排他を条件にせず、進行中の更新を待たないとするため（Claude の読み。改めるかは人が決める）。

| 判定者 | 判定日 | 結果 |
|---|---|---|
| | | |
