# TASK-482 監査の記録の転送の仕組み

`TASK-482`（#1605。`AAUD-11`）の記録。1/8（#1606）で、2 方式を切り替える設定の下書きと、遅れの上限を RPO の例外として記録する様式を足した。2/8 以降も、このファイルに節を追記する。
Claude の読み・案で、判定ではない。`AAUD-11` は検討中のままで、`AVLB-11`・`ORST-8` のステータスにも触れない（`ACPT-7`・`CG-2`）。
名前・型・形はすべて仮称で、人の確認待ち。spec の本文は写さず ID で引く。基準は pin 済みの spec の `287e549`。組込み先の名前・ID・値は書かない。
この段はコード・試験・`Cargo.toml`・CI を変えない。

## 1/8（#1606）方式の切り替えの設計

### 範囲と置き場（Claude の案）

- 方式（(i) 発行の応答の前に転送の完了を待つ、(ii) 遅れの上限を RPO の例外として記録する）・遅れの上限の値・既定の方式は、この段で選ばない。決めるのは `TASK-29`（#1686）で、決める人は利用者（`D-2026-10-17-24` の (4)・`D-2026-10-17-84`）。RPO 0（`D-2026-10-16-18` の (4)(iii)）を緩める判断もしない。
- `AAUD-11` は SPLIT。本体（core）に残る予定は「保存先を別にしても commit 済みの発行の記録が欠けない」要求だけで、転送の方式・応答の前に待つかの選択・RPO の例外の扱いは組込み先へ出る予定（`D-2026-10-30-1`・`D-2026-12-03-20`）。置き場は予定にすぎず、人が受け先を確かめて 04 に記録するまでは今の行の要求が有効（`.claude/rules/library-boundary.md` の規則 1）。この記録は規則 1 の確認の記録に当たらない。
- よって `crates/core` の公開 API と本番の経路には何も足さない（`LIB-1`）。後続の段の置き場は、試験専用の crate（`crates/it-harness`・`crates/load-harness` のどちらか）を案とする。`crates/adapter-pg` は本番の crate であり、候補に含めない。
- 未決（引き継ぎ）: 転送の仕組みをこの repo（参照実装・試験）でどこまで作るか。`TASK-480` の 6/6 の記録が利用者に残した問いで、`AAUD-10`・`TASK-481` が移管済みであることとも関わる。

### 転送の流れの前提

```
業務の DB                              追記専用の保存先
  発行の行 + 発行の記録 (同じ tx)  --転送-->  記録（追記のみ）
  t_commit                                 t_transferred
  t_respond（呼び出し元へ成功を返す）
```

- `t_commit`: 業務の DB で commit した時点。`t_transferred`: 追記専用の保存先に記録が書かれた時点。`t_respond`: 成功を返す時点（仮称）。
- 転送の元の表は未決の入力で、引数として差し替えられる設計にする。`TASK-480` の未決 (c)（`Recorded` と `AuditEvent::token_issued` のどちらで満たすか）が効く。
- 追記専用の保存先の実体も未決の入力（`AAUD-10`・`TASK-481` は移管済み）。転送は追記だけとし、保存先の行の更新・削除をする口を設計に含めない。

### 2 方式を切り替える設定の下書き

文書の中だけの擬似コードで、コンパイルしない。すべて仮称。

```rust
// 方式。Default を実装しない。
enum TransferMode {
    // (i) t_transferred を確かめてから t_respond。待ちの上限を超えたら成功を返さない。
    AwaitBeforeResponse { wait_limit: NonZeroDuration },
    // (ii) commit の後に成功を返し、転送は非同期。max_lag 超過は計測点で件数として数える。
    // rpo_exception が無ければ構築を拒否する。
    BoundedLag { max_lag: NonZeroDuration, rpo_exception: RpoExceptionRef },
}
```

- 構築の規則
  - 既定の方式は無く、方式が未指定なら構築を拒否する（fail-closed）。
  - `wait_limit`・`max_lag` に既定値は無く、未設定・0 は誤り。値の候補は書かない。
  - (ii) は RPO 0 を緩めうるため、RPO の例外の記録（次の様式）を伴わないと構築できない形を案とする。
  - 切り替えは、試験のコードが型付きの引数として明示的に渡す。環境変数・cargo feature・実行時の設定ファイルで切り替える経路は作らない（`DPOL-30`〜`DPOL-32`、規則 3。`crates/it-harness/src/fault/` の慣行に合わせる）。
- 失敗のときの振る舞いの案（決めるのは `TASK-29`・`TASK-483`）
  - (i) で待ちの上限を超えたときは成功を返さない。記録は業務の DB に残り、転送は続ける。
  - (ii) で転送が失敗したときは再送で追いつく。上限の超過は件数で残す。
  - どちらも `AAUD-9` の「記録の書き込みに失敗した発行は成功を返さない」を崩さない。
- 後続の段との対応

  | 段 | 内容 |
  | --- | --- |
  | 2/8 | 差し替え口（転送の元・保存先） |
  | 3/8 | 転送の本体 |
  | 4/8・5/8 | (i)・(ii) の実装 |
  | 6/8 | 遅れの計測点（`t_transferred - t_commit` の分布と、上限の超過の件数） |
  | 7/8 | 復元の前の転送で失う件数の計測点 |
  | 8/8 | 試験の実行と `TASK-29` への受け渡し |

- 計測の部品の候補は `crates/load-harness` の meter・record と、`crates/it-harness` の fault（`external_store` の遮断）。採るかは各段で決める。計測点の出力は件数・時間だけで、値・jti・ハッシュを出さない（`SECR-23`・`AAUD-30`）。

### 遅れの上限を RPO の例外として記録する様式

欄だけの様式で、値は入れない。

| 欄 | 書く内容 |
| --- | --- |
| 対象ビヘイビア | `AAUD-11`（関わる行は `AVLB-11`・`ORST-8`） |
| 方式 | (ii) |
| 遅れの上限 | 未設定（`TASK-29` で利用者が決める） |
| 上限の根拠の測定 | 6/8・7/8 の計測点の出力の名前、試験の条件、参照実装での値であること |
| 復元で失いうる記録の件数の上限と RPO 0 との差 | 件数だけを書く |
| 上限を超えたときの扱い | 人が決める |
| 例外を承認した人・日付・決定 ID | 人が記入する欄。AI は記入しない（`ACPT-7`） |
| 見直しの条件 | 人が決める |

- この様式を置いただけでは、例外を承認したことにならない。
- 記入済みの記録の置き場（この repo か spec の決定の記録か）は未決で、決める人は利用者。`TASK-483` の「記録に例外として残す」につながる。

### 未決（決める人は利用者。この段では決めない）

- 方式と遅れの上限の値（`TASK-29`）。
- この repo でどこまで作るか。
- 転送の元の表（`TASK-480` の未決 (c)）。
- 例外の記録の置き場。
- 上の名前・形（すべて仮称）。

### 2/8 への申し送り

- 差し替え口は、転送の元と保存先の両方を trait か引数で受ける。
- 試験専用の crate に置き、本番の crate（本体・adapter-pg を含む）からは依存させない。試験専用の crate が本体へ依存する向きは、この行では禁じない。crate 間の依存の向き（`DPOL-1`・`DPOL-7`）を変えるなら、先に利用者に伺う。

## 2/8（#1607）差し替え口

名前・形・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。

### 置き場

- `crates/it-harness` の `src/transfer/`。`adapter-pg`（dev）と `load-harness`（dev）の両方から依存される試験専用の crate で、3/8 以降が転送元の表の読み出しと計測の部品の両方を使える。許可表（`scripts/check-crate-deps.sh`）・`Cargo.toml`・依存の向き（`DPOL-1`・`DPOL-7`）は変えない。
- std だけで書き、本体の型（`Recorded`・`AuditEvent`）には依存しない。記録の中身は不透明なバイト列で、`TASK-480` の未決 (c) を決めない。

### 型と trait の要旨

- `TransferSource`: `read_after(after, limit)`。位置の昇順で、`after` より大きいものを最大 `limit` 件返す。消す・印を付ける口は置かない（`AAUD-9`）。
- `AppendOnlySink`: `append`・`last_seq`・`count`。更新・削除・切り詰めの口は型に置かない。
- `append` の契約: 位置が狭義の昇順でないバッチは `InvalidBatch`。保存済みと同じ位置・同じ中身は重複として数えて書かない。同じ位置で中身が違えば `Conflict` で上書きしない。書くときは全部か無し。
- 誤り・`Debug` は固定の文言と件数だけで、中身を載せない（`SECR-23`・`AAUD-30`）。メモリの参照実装は試験用で、実物の保存先ではない（`ACPT-7`）。

### 受け入れ条件と試験

- 「保存先を差し替えられる」: `tests/transfer_seam.rs` の `aaud11_sink_is_swappable_behind_dyn`（メモリの実装と別の実装を `Box<dyn AppendOnlySink>` で入れ替え、件数と最大位置が一致）。
- `append` の契約・転送元の契約・出力に中身が出ないことも同ファイルの試験で確かめる。合格は `AAUD-11` の確定に数えない。

### 未決（決める人は利用者。この段では決めない）

- この repo で転送の仕組みをどこまで作るか。`TASK-480` の未決 (c)。例外の記録の置き場。方式と上限（`TASK-29`）。

### 3/8 への申し送り

- `adapter-pg` の試験で `issuance` の表を読む `TransferSource` を実装する案。
- 保存先が止まった状態の注入（`Unavailable` を返す口）を 3/8 か 4/8 で足すか。

## 3/8（#1608）転送の本体

名前・形・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式（`TASK-29`）は選ばない。

### 置き場と本体の要旨

- 本体: `crates/it-harness/src/transfer/pump.rs` の `transfer_pass`（同期・std だけ・`dyn` の口だけ）。保存先の `last_seq` から再開し、転送元をバッチで読んで `append` する。時刻・スレッド・環境変数・設定を持たない（`DPOL-30`〜`32`。時刻は 6/8 で注入する）。
- 転送元の契約（件数が上限以下・位置が `after` より大きい・狭義の昇順）に外れたら、何も書かずに `SourceContract` で止める。保存先の誤りは、それまでの進みつきで返す（`append` は全部か無しなので、次の呼び出しが保存先の位置から欠けなく再開する）。
- 転送元の記録は消さず印も付けない（`AAUD-9`）。誤りと `Debug` は固定の文言と件数だけ（`SECR-23`・`AAUD-30`）。
- `TransferSource::read_after` の doc に、本体が頼る責務を足した: 返した最大の位置以下の記録を後から返さない（型は変えない）。

### PostgreSQL の転送元（試験側）

- `crates/adapter-pg/tests/common/transfer_source.rs`。`adapter-pg/src`（スキーマ・SQL）は変えない。組込み先が outbox の列を足す形をまねた試験の準備として、`install_*_schema` の後・最初の行の前に 2 つの `*_change_records` へ列（`transfer_xid xid8` の既定値 `pg_current_xact_id()`・`transfer_ord` の identity）を足す。行を入れた後に足すと `xmin` が変わるので、空でなければ失敗させる。
- 読む表は 2 つの `*_change_records` の `kind = 'issuance'`（仮。`TASK-480` の未決 (c) は決めない）。`issuances` の表・revocation の記録は読まない。
- 位置は `(xid << 20) | トランザクション内の序数`。地平（`pg_snapshot_xmin(pg_current_snapshot())`）より古いトランザクションの行だけを返すので、終わったトランザクションの行は後から増えず、commit の順が連番とずれても欠けない。桁あふれは `Internal` で止める。地平は待たせるだけで欠けは生まない（長いトランザクションがあると転送が遅れる）。
- 中身は表の印と列の連番だけで、jti・ハッシュは載せない。同期の口から `Handle::block_on` で sqlx を呼ぶので、非同期の文脈では `spawn_blocking` の中で使う。

### 受け入れ条件と試験

- 本体の単体試験（CI の `make test`）: `crates/it-harness/tests/transfer_pump.rs`（全件・再開と冪等・`max_batches`・保存先の失敗と回復・転送元の失敗と契約違反・中身が出ない）。
- 結合試験（Docker 必須・`#[ignore]`）: `crates/adapter-pg/tests/issuance_transfer_pg.rs`。`cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_pg -- --ignored`。
  - 交換と回転で書いた記録（同じトランザクションは既存の補助で確かめる）が全件保存先へ転送され、再読で位置と中身が一致し（重複だけで `Conflict` なし）、再実行で増えない。記録を伴わないものでは増えず、記録 1 件で 1 件だけ増える（陰性対照）。
  - 先に xid を取ったトランザクションが後で commit しても、その間は後続の commit が転送されず、commit 後に欠け 0 で転送される。
- 並行の量を増やした欠け 0 の確かめは `TASK-483`。回数は試験の条件で要件の値ではない。

### 未決（決める人は利用者。この段では決めない）

- 1/8・2/8 の未決（この repo で転送をどこまで作るか・`TASK-480` の未決 (c)・例外の記録の置き場・方式と上限〔`TASK-29`〕）をそのまま引き継ぐ。
- 上の PostgreSQL の転送元が読む表と位置の作り方は仮で、人の確認待ち。

### 4/8 への申し送り

- `TransferMode` と応答の前に待つ方式の結線、`fault` の `external_store` の遮断との結線（この段は試験内の包みで誤りの扱いだけを確かめた）。

## 4/8（#1609）応答の前に待つ方式

名前・形・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式と上限の値は選ばない（`TASK-29`）。

### 置き場と要旨

- `crates/it-harness/src/transfer/mode.rs`: `TransferMode::AwaitBeforeResponse(AwaitPolicy)`・`WaitLimit`・`AwaitPolicy`。既定の方式・既定値・候補の値は持たず、試験のコードが型付きの引数で渡す（fail-closed）。0 の上限・0 の間隔は構築の誤り。環境変数・設定ファイル・feature の切り替えは作らない（`DPOL-30`〜`32`）。
- `crates/it-harness/src/transfer/await_response.rs`: `respond_after_transfer`。commit 済みの発行の成功の値を、保存先が `target` に届くまで返さない。時計（`WaitClock`）は引数で注入し、試験は偽の時計で実際には眠らない。`core`・`adapter-pg/src`・`Cargo.toml`・許可表は変えない（`LIB-1`）。
- `TransferMode` を分岐する `match` に `_` の腕を書かない。5/8 で (ii) を足すと、扱いの漏れがコンパイルの誤りで出る。

### 成功の条件と誤りの分類

- 成功は「保存先の最大の位置 >= `target`」。`caught_up` は使わない（転送元が地平より新しい行を返さないとき、自分の記録が未転送でも `caught_up` になりうる）。`read_after` の安定した前置きの契約と、保存先の全部か無しの追記に頼る。
- 一時的（`Unavailable`）は上限まで試し直し、超えたら `TimedOut`。恒久的（`SourceContract`・`Conflict`・`InvalidBatch`・`Internal`）は直ちに止める。どちらも成功の値を返さず、転送元の記録は消さない（`AAUD-9`）。後の `transfer_pass` が保存先の位置から追いつく。
- 誤り・`Debug` は固定の文言と件数・時間だけ（`SECR-23`・`AAUD-30`）。

### 受け入れ条件と試験

- 「方式 (i) を型付きの引数で選べ、届くまで成功を返さない」: `crates/it-harness/tests/transfer_await.rs`（`aaud11_await_*`・`aaud11_wait_limit_and_poll_interval_reject_zero`）。`cargo test -p fandhe-auth-it-harness --locked --test transfer_await`。件数・時間は試験の条件で要件の値ではない。

### 未決（決める人は利用者。この段では決めない）

- 1/8〜3/8 の未決（この repo で転送をどこまで作るか・`TASK-480` の未決 (c)・例外の記録の置き場・方式と上限〔`TASK-29`〕）をそのまま引き継ぐ。上の名前・形も仮。

### 5/8 以降への申し送り

- 5/8: (ii) の列挙子と RPO の例外の参照を足す。
- 8/8（または `TASK-483`）: PostgreSQL での commit 直後の自分の記録の位置を得る補助と、PG での待ちの試験。`fault` の `external_store`（TCP の遮断器）との結線。この段の保存先はメモリで、止まった状態は試験内の包みで注入した。

## 5/8（#1610）遅れを許す方式

名前・形・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式と遅れの上限の値は選ばない（`TASK-29`）。以下は Claude の案で、判定ではない。

### 置き場と要旨

- `crates/it-harness/src/transfer/mode.rs`: `TransferMode::BoundedLag(LagPolicy)`・`MaxLag`・`RpoExceptionRef`・`LagPolicy`。上限は 0 を拒み、既定値を持たず、呼び出し側が設定値として渡す。RPO の例外の参照なしでは (ii) を作れない。環境変数・設定ファイル・feature の切り替えは作らない（`DPOL-30`〜`32`）。
- `RpoExceptionRef` は記録の様式への不透明な指し示しで、例外の承認ではない。承認した人・日付・決定 ID は人が記入する（`ACPT-7`）。ラベルは 1〜128 バイトの可視の ASCII で、`Debug` に出さない。記入済みの記録の置き場は未決。
- `crates/it-harness/src/transfer/bounded_lag.rs`: `respond_before_transfer`・`LagTicket`。保存先の到達を待たず成功の値を返し、転送元・保存先・時計に触れない。後の `transfer_pass` が保存先の位置から追いつく。転送元の記録は消さず印も付けない（`AAUD-9`）。
- `crates/it-harness/src/transfer/respond.rs`: 2 方式を型付きの引数で切り替える入口 `respond`（8/8 が使う）。`await_response.rs` は本体を `await_before_response` に切り出し、`respond_after_transfer` に (ii) を渡すと `ModeMismatch` で成功を返さない（fail-closed）。
- この段は上限の値を保つだけで、遅れの測定・上限の強制・超過の件数は 6/8。「上限を強制した」とは読まない。

### 受け入れ条件と試験

- 「遅れの上限が設定値として与えられる」: `crates/it-harness/tests/transfer_bounded_lag.rs`（`aaud11_max_lag_*`・`aaud11_rpo_exception_ref_*`・`aaud11_bounded_lag_*`・`aaud11_await_*`）。`cargo test -p fandhe-auth-it-harness --locked --test transfer_bounded_lag`。件数・時間は試験の条件で要件の値ではない。

### 未決（決める人は利用者。この段では決めない）

- 1/8〜4/8 の未決（この repo で転送をどこまで作るか・`TASK-480` の未決 (c)・例外の記録の置き場・方式と上限〔`TASK-29`〕）をそのまま引き継ぐ。上の名前・形も仮。

### 6/8 以降への申し送り

- 6/8: `LagTicket`・`MaxLag::get()` で `t_transferred - t_commit` と上限の超過の件数を測る（時刻の注入もそこ）。7/8: 復元で失う件数。8/8: `respond` で 2 方式を切り替えた試験の実行と `TASK-29` への受け渡し、PG での試験。

## 6/8（#1611）遅れの計測点

名前・形・キー名・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式と遅れの上限の値は選ばない（`TASK-29`）。以下は Claude の案で、判定ではない。

### 置き場と要旨

- `crates/it-harness/src/transfer/lag.rs`: 保存先の口を包む装飾 `MeteredSink`（`note_commit` で commit の時刻、`append` が `Ok` のときだけ最初の到達の時刻を押す）と、集計 `LagReport`。std だけで依存を足さない。更新・削除・切り詰めの口は足さない（`AAUD-11`）。
- 時計は `LagClock` で注入する（試験は偽の時計）。環境変数・設定・feature の切り替えは作らない（`DPOL-30`〜`32`）。上限は `limit_for(&TransferMode)` で取り出し、(i) は上限なし（分布は測る）。
- 出力（1/8 の RPO の例外の様式の「計測点の出力の名前」用。形式 `fandhe-auth-it-transfer-lag/1`）: `transfer_lag_{committed,transferred,pending,unmatched_arrivals,clock_reversed}`・`transfer_lag_{min,p50,p95,p99,max}_ns`・`transfer_lag_over_limit`・`transfer_lag_pending_over_limit`。値が無いときも同じキーを `none` で出す。百分位は最近順位法（補間なし）。ファイルへの書き出しは 8/8。
- 未到達のまま上限を超えた件数（`pending_over_limit`）も数え、届かない記録で遅れを過小に見せない。時計の逆転は飽和で 0 にせず `clock_reversed` に数える。出力・`Debug`・誤りは件数と時間だけで、位置・中身・RPO の例外のラベルを出さない（`SECR-23`・`AAUD-30`）。
- 読み（仮）: 5/8 の「上限の強制は 6/8」は、1/8 の「超過は計測点で件数として数える」に合わせ、数えるだけで発行を止めない・拒まない読みにした。止める振る舞いは方式の決定（`TASK-29`）の後。

### 受け入れ条件と試験

- 「転送の遅れが記録される」: `crates/it-harness/tests/transfer_lag.rs`（`aaud11_lag_*`）。`cargo test -p fandhe-auth-it-harness --locked --test transfer_lag`。件数・時間は試験の条件で要件の値ではない。

### 未決（決める人は利用者。この段では決めない）

- 1/8〜5/8 の未決（この repo で転送をどこまで作るか・`TASK-480` の未決 (c)・例外の記録の置き場・方式と上限〔`TASK-29`〕）をそのまま引き継ぐ。上の名前・キー名・形式・「数えるだけ」の読みも仮。

### 7/8 以降への申し送り

- 7/8: 復元の前の転送で失う件数。8/8: 出力の書き出し、PG の転送元での commit の位置の取得と組み合わせた計測、試験の実行と `TASK-29` への受け渡し。

## 7/8（#1612）復元の前の転送で失う件数の計測点

名前・形・キー名・置き場はすべて仮称で、人が確認する。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式と上限は選ばない（`TASK-29`）。以下は Claude の案で、判定ではない。

### 置き場と要旨

- `crates/it-harness/src/transfer/restore_loss.rs`: 切断点の写し `RestoreCut`（6/8 の `MeteredSink` から未到達・到達済みの位置を複製）、成功を返した位置の記録 `AckLog`、`measure_restore_loss`、集計 `RestoreLossReport`。std だけで依存を足さない。`lag.rs` には crate 内だけの読み口を 1 つ足した。
- 件数の定義（仮）: pending（切断点で未到達）のうち、復元後の転送元に残るものが restored、残らないものが lost。lost のうち成功を返したものが lost_acknowledged（`AAUD-9` の期待と RPO 0 との差の材料。読みは仮）。到達済みで復元後に無いものは sink_only（欠けではない）。
- 「残るか」は位置の大小でなく、復元後の転送元を走査した位置の集合で決める（位置の順は commit の順と一致しない）。転送元の契約違反・誤り・走査の未完了は報告を返さない。
- 出力（1/8 の様式の「計測点の出力の名前」用。形式 `fandhe-auth-it-transfer-restore-loss/1`）: `transfer_restore_loss_{committed,transferred,pending,restored,lost,lost_acknowledged,lost_unacknowledged,sink_only,unmatched_acknowledgements}`。件数だけで、位置・中身・RPO の例外のラベルを出さない（`SECR-23`・`AAUD-30`）。
- 採らなかった案: 復元点を時刻で与える模型。`note_commit` の時刻は commit が返った後の時刻で DB の commit 時刻ではなく、実測にならないため。
- 方式の違いは応答の記録に出る。(i) は届いてから返すので未到達で応答済みは構造上 0、(ii) は応答済みのまま未到達のものが lost_acknowledged に出る。

### 受け入れ条件と試験

- 「失われる件数を測れる」: `crates/it-harness/tests/transfer_restore_loss.rs`（`aaud11_restore_loss_*`）。`cargo test -p fandhe-auth-it-harness --locked --test transfer_restore_loss`。件数は試験の条件で要件の値ではない。

### 未決（決める人は利用者。この段では決めない）

- 1/8〜6/8 の未決（この repo で転送をどこまで作るか・`TASK-480` の未決 (c)・例外の記録の置き場・方式と上限〔`TASK-29`〕）を引き継ぐ。「失う」「応答済み」の読み・キー名・形式も仮。

### 8/8 以降への申し送り

- 8/8: 出力のファイルへの書き出しと 6/8 の出力との併記、PG の転送元での計測、`TASK-29` への受け渡し。このファイルが 30 KB を超えるなら主題で分ける。
- `TASK-483`: 実際の復元の後に転送元が保存先の `last_seq` 以下の位置を使い回すと、`transfer_pass` は保存先の位置から再開するため黙って飛ばすか `Conflict` になりうる（未検証）。測るのは復元後・新しい commit の前に限る。

## 8/8（#1613）2 方式の試行と TASK-29 への受け渡し

2 方式の試行の入口 `crates/it-harness/src/transfer/trial.rs`、メモリの試験 `transfer_trial.rs`、PostgreSQL の試験 `issuance_transfer_modes_pg.rs`（Docker 必須）を足した。測定記録と `TASK-29` への受け渡しは、このファイルの予算（30 KB）を守るため `docs/records/task-482-transfer-trial.md` に置く。方式は選ばない（`TASK-29`）。
