# TASK-617 失効の操作の後の再利用の判定（#8259）

系列が再利用の検知のほかの理由で失効した後も、消費済みの refresh の再提示が `ReuseDetected` になることを見る契約テストの記録。
経緯は `t617-lineage-effects.md`。名前・件数と、下の「Claude の判断」は人の確認待ち。

足したもの:

- `contract/token/revoked_reuse.rs` の表 `revoked_reuse_cases`（7 件。id は `AUDB-18/reuse-after-` に `session`・`own-session`・`principal-sessions`・`principal`・`agent-registration`・`credential`・`session-rotation`）。
- 表 `revoked_reuse_connection_cases`（1 件。`AUDB-18/reuse-after-connection`）。
- `exchange_lineage` の `code_replay` に、回転 2 回の場合の消費済みの値の出し直しを足した。件数は 6 のまま。
- 表と id は仮称で、人の確認待ち。

流れは、系列を 2 回回転し、操作を呼び、今の値の回転が `Rejected`、対象外の系列が `Rotated`、消費済みの値を別のクライアントが出すと `Rejected`、最後に発行先が出すと `ReuseDetected`。
`agent_reuse_cases` の `AUDB-55/reuse-sibling-lineage` は、別の系列を 1 回回転してから再利用を起こし、その系列の消費済みの値も `ReuseDetected` になることを見る（件数は 5 のまま）。
期待の根拠は `TokenStore::rotate_refresh` の doc（消費済みの値は系列とセッションの状態によらず `ReuseDetected`）。行が残るか・行数・通知の件数は問わない。

接続 ID の失効を表に分けた理由（Claude の判断）: この操作は系列の失効までは約束せず（系列は `AUDB-78/lineage` が見る）、準備に `SessionSeed` が要り、
PostgreSQL の参照実装が未実装（#5592）。見るのは、今の値の拒否、別の接続の系列が `Rotated` になること、再利用の判定。

変更前の表との比較（`581b65268`。`MemoryStore` に一時的な壊し方を入れて `suite::token`・`session`・`revocation` を流した。壊し方はコミットしていない）:

- 壊し方は、操作が失効させた系列の「消費済みの行を消す」「消費済みの印を失う」。操作は上の表の 8 つと認可コードの再提示。
- 認可コードの再提示の「行を消す」は、既存の `code-replay`・`replay-while-rotating` が落とした。ほかの 17 通りで追加に落ちるケースは無かった。
- 8 つの操作のうちセッションの失効を除く 7 つは、既存の表では消費済みの行がある系列に一度も当たらなかった。
- この比較の `suite::session` は準備の包み（`Unscoped`）を使わず流したため、壊し方なしでも `AUDB-49` の再認証の 4 件が落ちた。全部の通りで同じ 4 件。

壊した形と対照:

- `tests/revoked_reuse_fake.rs`: 8 操作 × 2 の 16 通り。どれも自分の操作のケースだけが再提示の段階で落ちる。対照は、正しい実装と、失効で未消費の行だけを消す実装（どちらも 8 件合格）。
- `tests/session_renewal_tokens_fake.rs`: 認可コードの再提示の 2 通り。「印を失う」は足した確かめでだけ落ちる（`code_replay` を直す前は全件合格）。「行を消す」は行の件数の確かめでも落ちる。
- 監査の直し（2026-12-31）: 次の 2 通りは、直す前の表に合格した（不合格 0 件）。期待を足した後は落ちる。
  - `tests/mutation/agent_reuse_audb55.rs`: 巻き込んで失効させる系列の消費済みの印を失う形。`AUDB-55/reuse-sibling-lineage` だけが落ちる（`AUDB-55` の変異の集計には数えない）。
  - `tests/revoked_reuse_fake.rs`: 失効済みの系列の消費済みの値で発行先を照らさない形。2 表の 8 件が落ちる。

PostgreSQL の参照実装（2026-12-30。Docker）: `cargo test -p fandhe-auth-adapter-pg --locked --test session_renewal_tokens_pg -- --ignored --test-threads=1` は 7 件合格。
`revoked_reuse_cases` の 7 件と `code_lineage_cases` の 6 件を含む。`revoked_reuse_connection_cases` は流していない（#5592）。
流し直し（2026-12-31。#8259 の PR の版）: 同じコマンドの `--test-threads=2` で 7 件合格。`agent_reuse_cases` を流す `--test token_contract_pg`（同じ引数）は試験 1 件が合格（中の `agent_reuse_cases` は 5 件）。

見ないもの: 失効の操作と回転の同時実行、提示した新しい値が保存されないこと（`ADB-10/reuse` が見る）、通知の件数と失効済みのセッションの系列の扱い（#8256）。
`code_replay` の行の件数の確かめは、未消費の行を消す保存先を落とす（以前からの確かめで、この変更では直していない）。
直さない理由: 契約の説明（`TokenStore::rotate_refresh`・`AuthCodeStore::exchange_auth_code`）と `AUDB-18` は系列の失効と `jti` の記録を求めるだけで、行を消してよいとも残すとも書かない。同じ件数の確かめは `rotate_and_reuse` と、`token` の `reuse_cases` などにもあり、`code_replay` だけを緩めても、表全体ではその保存先は合格しない。緩めるかは利用者が決める（`AUDB-6`。#8256 に書いた）。`lineage_cases` は行の有無を問わないので、表の間で扱いが揃っていない。

追記（引き取り後の直し）: 登録を置く準備が、系列の発行先と違うクライアントを登録に保存していた。`TokenStore` の説明では登録が持ち主の系列の発行先は登録に保存したクライアントなので、置く口でそれを確かめる正しい保存先は 5 ケースの準備で落ちた。同じ値で置くようにし、偽の実装も一致を求める形にした（直す前の表では、正しい実装が 5 ケースで落ちた）。
この表が見ないもの: 系列と `jti` の失効そのもの（今の値の拒否は持ち主の失効だけでも満たす）、対象外の系列の消費済みの値、期限の切れた消費済みの値、台帳の記録を付けない復旧の完了（`complete_recovery`。本番では使わない）の後（追跡 #8256）。
参照実装とメモリ実装の合格は、組込み先の合格にも spec の「確定」にも数えない（`ACPT-7`）。

追記（2026-12-31・#8256。上の文は記録した時点のもの）: 通知の数え方と失効済みのセッションの系列の扱いは決まった（`D-2026-12-31-3` の (3)(s)(t)）。記録は 同じ場所の、接頭辞 `task-617-` を付けた `lineage-notices.md`。
