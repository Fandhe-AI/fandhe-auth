# TASK-555 4/10〜8/10 の節（原文のまま移動）

同じ ID の記録（`TASK-555` の本体のファイル）の 4/10（#670）〜8/10（#674）の節を、予算（30 KB）のため原文のまま移した。要約・書き換えはしない。
この記録は `AVLB-33` 等を確定にしない（`ACPT-7`・`CG-2`）。

## 4/10 SIGTERM を流しながら要求を送る試験の枠（#670）

この節は Claude の読みと実測の記録で、判定ではない。

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- 要求を流しながら停止の合図を送る試験は、`migration/library-boundary-map.md` の対応表で `AVLB-32`（移管・組込み先）の行にあり、本体の API 契約は「なし」。
- `AVLB-33` は本節で扱わない（6/10 以降）。`AAUD-9` の分は 3/10 の記録。

### 2. 本体が持たない理由

- 本体は HTTP を受けず（`LIB-1`・`D-2026-10-30-1`）、段階 1 の crate は実行環境に依存しない（`LIB-2`）。`crates/backend` には中身を足さない（`D-2026-11-20-3`）。
- 前提の `TASK-556`（自前の accept ループ）は移管済みで、この repo に accept ループは無い。
- 検証対象（停止の実装）が本体に無いまま試験の枠だけを置くと、本体の何も確かめない枠になり、1/10・2/10 の記録（本体に停止の実装は無い）と矛盾する。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|graceful|shutdown|first.?send" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend crates/minimal-host` の結果は 0 件。
- 試験専用 crate の既存の部品は、いずれも条件（要求を流し続ける・最初の送信の失敗を数える）に当たらない。
  - `crates/adapter-pg/tests/common/issuance_stop_run.rs`: 単一の操作を決めた時点で止めて合図を送る（`TASK-480`）。
  - `crates/it-harness/src/fault/instance.rs`: 合図を送るところまで。
  - `crates/load-harness/src/generate.rs`: 閉ループの負荷の生成の部品で、対象は閉包で受けるだけ。
- この段で足したコード・試験は 0 件。

### 4. 受け入れ条件の状態

- 「要求を流し続けながら停止の合図を送る試験が動く」「最初の送信が失敗した要求の件数を数える」の 2 つとも、この repo では未実施（実行は組込み先）。本記録は条件を満たしたことを意味しない。

### 5. 人が決めること

- #670 を完了として閉じるか、not planned として閉じるか（#667 は not planned で閉じた前例がある）。
- #671（5/10）は #670 の枠を前提にするが、この repo に枠は無い。#671 の扱い。
- 試験専用 crate に、停止を模した対象で枠だけ置くことを望むか（置く場合、検証対象が本体に無い点の扱い）。
- #670 に `hold:boundary` が付いていない点の扱い（#667 には付いていた）。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。1/10 の 5 章の未決（spec の `TASK-555` に「扱い: 移管」の行が無い点）は今も同じ。

## 5/10 SIGTERM 中の取りこぼしを 50 回確かめる試験（#671）

この節は Claude の読みと実測の記録で、判定ではない。

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- 要求を流しながら停止の合図を送り、最初の送信の失敗を数える試験を 50 回流すことは、`migration/library-boundary-map.md` の対応表で `AVLB-32`（移管・組込み先）の行にあり、本体の API 契約は「なし」（4/10 の記録と同じ読み）。
- 要求の件数・完了待ちの上限は spec の `TASK-555`・`AVLB-32` で引き、数値は写さない。
- `AVLB-33` は本節で扱わない（6/10 以降）。`AAUD-9` の分は 3/10 の記録。

### 2. 本体が持たない理由

- 本体は HTTP を受けず（`LIB-1`・`D-2026-10-30-1`）、段階 1 の crate は実行環境に依存しない（`LIB-2`）。`crates/backend` には中身を足さない（`D-2026-11-20-3`）。
- 前提の `TASK-556`（自前の accept ループ）は移管済みで、この repo に accept ループもグレースフルな停止の実装も無い。
- 前提の 4/10（#670）の枠はこの repo に無い。停止を模した対象で 50 回流しても、本体の何も確かめない（4/10 の 2 章と同じ理由）。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|graceful|shutdown|first.?send" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend crates/minimal-host` の結果は 0 件（この節を書いた時点で新しく実行）。
- 誤って読まれやすい既存の試験は、条件（要求を流し続ける・最初の送信の失敗を数える）に当たらない。
  - `crates/adapter-pg/tests/issuance_sigterm_pg.rs`・`issuance_sigkill_pg.rs`: 「各時点 50 回」は `AAUD-9`（`TASK-480`）の試験。1 つの操作を決めた時点で止め（`common/issuance_stop_run.rs`・`common/issuance_stop.rs`）、子に signal の handler は無い。数えるのは記録の無い発行で、流れ続ける要求の最初の送信の失敗ではない。
  - `crates/it-harness/src/fault/instance.rs`: 合図を送るところまで。
  - `crates/load-harness/src/generate.rs`: 閉ループの負荷の生成の部品で、停止は扱わない。
- この段で足したコード・試験は 0 件。試験は新しく実行しておらず、件数・結果は書かない。

### 4. 受け入れ条件の状態

- 「50 回の実行で、最初の送信が成功しなかった要求が 0 件」は、この repo では未実施（実行は組込み先）。本記録は条件を満たしたことを意味しない。上の `AAUD-9` の 50 回の試験の合格を、この条件の合格に数えない（`ACPT-7`・`CG-2`）。

### 5. 人が決めること

- #671 を完了として閉じるか、not planned として閉じるか（#667 は not planned、#668〜#670 は完了で閉じた前例がある）。
- #672（6/10）は #671 だけを前提にする。#671 の閉じ方が #672 の着手に効く（not planned の前提は解消と扱われない）。
- 試験専用 crate に、停止を模した対象で枠を置くことを望むか（4/10 の 5 章から持ち越し）。
- #671 に `hold:boundary` が付いていない点の扱い（#667 には付いていた）。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。1/10 の 5 章の未決（spec の `TASK-555` に「扱い: 移管」の行が無い点）は今も同じ。

## 6/10 SIGKILL 後の再起動の試験の枠（#672）

この節は Claude の読みと実測の記録で、判定ではない。

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- `AVLB-33` は SPLIT。本体に残るのは「二重の発行 0・outbox の取りこぼし 0」の契約で、`SIGTERM`・`SIGKILL` で再起動する試験の置き場の予定は組込み先（`migration/library-boundary-map.md`・`D-2026-12-03-20`）。
- 受け先の行が同じ強さで持つことを人が確かめて記録するまでは、`AVLB-33` の行の要求値は今のまま有効（同 (4)(c)(i)）。
- 行はあるのに記録が無い発行は `AAUD-9` が持ち、`AVLB-33` の確定の範囲に入らない（`D-2026-12-12-13`・`D-2026-12-12-14`。3/10 の記録）。回数・件数は spec の `TASK-555`・`AVLB-33` で引き、写さない。

### 2. 既存の部品への対応づけ

- 発行の側: `crates/adapter-pg/tests/issuance_sigkill_pg.rs` が入口で、`common/issuance_stop_run.rs`（`run_route`・`trial`）と `common/issuance_stop.rs`（`spawn_child`・`wait_backends_gone`）を使う。
  - 試行ごとに、発行する子を新しく起動し、発行の途中の時点で `SIGKILL` し、終了（signal 9）と子の接続の消失を確かめ、親が DB から件数（行・記録・消費済み）を読む。何も commit されていなければ同じ入力でもう一度成功することを確かめる。
  - 条件 1（停止と再起動の繰り返し）に近いのは「同じ DB に対して子を止めては起動し直す」繰り返し、条件 2（再起動の後の状態の取り出し）に近いのは件数を読む `state`。
  - 違い: 起動し直すのは試行ごとの新しい子で、止めたサービスを同じ役割のまま起動し直すわけではない。対象は `AAUD-9`（`TASK-480`）の数えで、`AVLB-33` の 2 以上のセッションの数えではない。
- outbox の側: `crates/adapter-pg/tests/outbox_lease_sigkill_pg.rs` の `run_with_sigkill` と、db-tests の `tally_outbox_sends_after_kill`（`TASK-599`。`ADB-14`・`AUDB-22`）。送信者の子を 2 つ動かして片方を `SIGKILL` し、生き残り側が回復して取りこぼし・重複を数える。止めた側を起動し直すわけではない。
- 合図: `crates/it-harness/src/fault/instance.rs` の `InstanceFaultHandle`（`spawn`・`sigkill`・`wait_exit`）。再起動は呼び出し元が新しいハンドルを作る約束で、Host がプロセスとして立つ形は `TODO(TASK-716)`。

### 3. この repo の状態（実測）

- 走査: `git grep -n -i -E "restart|respawn|再起動" -- crates/it-harness crates/adapter-pg/tests crates/db-tests crates/load-harness` を新しく実行し、本節を書いた時点の所在は 4 系統（件数が多いので所在だけ書く）。
  - `crates/adapter-pg/tests/common/serializable.rs`・`serializable_*_pg.rs`: トランザクションのやり直し（`RestartTransaction`）で、プロセスの再起動ではない。
  - `crates/db-tests/src/contract/recovery_flow*.rs`・`tests/recovery_flow_fake.rs`: 復旧フローの再開始（`restart_after_expiry` 等）で、プロセスの再起動ではない。
  - `crates/it-harness/src/fault/instance.rs` の doc の注と `fault/mod.rs` の注: 停止の後の再起動を呼び出し元に任せる旨の記述。
  - `crates/load-harness`: 0 件。
  - 同じサービスを止めて起動し直す枠を指す実装は 0 件。
- 再実行: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_sigkill_pg --test outbox_lease_sigkill_pg -- --ignored --nocapture` を新しく実行し、終了コード 0。
  - `issuance_sigkill_pg`: `test result: ok`（3 passed・0 failed・0 ignored）。時点ごとの `verified=`・`committed=` の行が出て、`before_issue`・`after_issue`・`after_record` は `committed=0`、`at_commit`・`after_return` は `committed` が `verified` と同数だった。
  - `outbox_lease_sigkill_pg`: `test result: ok`（2 passed・0 failed・0 ignored）。
  - 出力は件数と印だけを読み、秘密値・接続先は写していない。
- この段で足したコード・試験は 0 件。

### 4. 受け入れ条件の状態

- 条件 1（停止と再起動を繰り返せる枠）: 試行ごとに新しい子を起動して止める形は既にあるが、同じサービスを止めて起動し直す枠は無い。
- 条件 2（再起動の後の状態を取り出せる）: DB の件数（発行・記録・outbox）を停止の後に親が読む形は既にある。起動し直したサービスから読む形は無い。
- 上の結果は参照実装での結果で、`AVLB-33` の確定にも条件の充足にも組込み先の合格にも数えない（`ACPT-7`・`CG-2`）。本記録は条件を満たしたことを意味しない。

### 5. 限界

- 子に signal の handler は無く、graceful な停止は範囲外。起動し直す単位は試行ごとの新しい子。
- 2 以上のセッションの数えは 7/10、outbox の取りこぼしと停止の後の未完了は 8/10、再送は 9/10、結果の記録は 10/10 に任せる。

### 6. 人が決めること

- #672 を完了として閉じるか、not planned として閉じるか（#667 は not planned、#668〜#671 は完了で閉じた前例がある）。
- 既存の部品（試行ごとに新しい子を起動する形、生き残り側の回復の形）を、この段の「停止と再起動を繰り返す枠」として数えてよいか。
- 同じサービスを止めて起動し直す枠を試験専用の crate に足すことを望むか（置き場の予定は組込み先。`TODO(TASK-716)`。4/10 の 5 章から持ち越し）。
- `AVLB-33` の外へ移る部分について、受け先の行が同じ強さで持つことの確認（`D-2026-12-03-20` の (4)(c)(i)。人が記録する）。
- #672 に `hold:boundary` が付いていない点の扱い（#667 には付いていた）。

## 7/10 二重の発行がないことを確かめる試験（#673）

この節は Claude の読みと実測の記録で、判定ではない。基準の pin は 6/10 の節と同じ `fbc28b71…`。

### 1. 対象 ID の分類

- `AVLB-33` は SPLIT。「二重の発行 0」は本体に残る契約で、再起動の試験の置き場の予定は組込み先（`D-2026-12-03-20`）。受け先の行の確認が記録されるまで、行の要求値は今のまま有効（同 (4)(c)(i)）。
- 行はあるのに記録が無い発行は `AAUD-9` の担当で、この段では数え直さない（`D-2026-12-12-13`・`D-2026-12-12-14`）。

### 2. 数え方の読み

- PoC-10 手順 5 の第 3 実行の数え方（`03-poc/ops-resilience/results/fixed-before-run3.md` の 2 節。写さず引く）を読み、セッションごとに発行の事象・refresh の行・アクセストークンの行を数え、どれかが 2 以上なら二重とした（Claude の読み）。
- 回転は系列ごとに事象と、準備の行を除いた refresh の行を数える。交換の数え方からの延長の読み。

### 3. 足した試験と陰性対照

- `crates/adapter-pg/tests/common/issuance_double.rs`（新設）: 件数だけを返す数え（`exchange_double_sessions`・`exchange_session_counts`・`rotate_double_lineages`・`rotate_lineage_counts`）。
- `common/issuance_stop_run.rs`: 各試行の終わり（出し直しの後）にその試行のセッション・系列の件数が 1 であること、全試行の後に二重が 0 件であることを確かめる。入口は既存の SIGTERM・SIGKILL の試験で、関数名は変えていない。
- 陰性対照: 発行済みのセッションに別の発行を足すと交換が `(1,1,1)`、回転の系列に発行を足すと `(1,1)` になる（数えが空でない証拠）。

### 4. この repo の状態（実測）

- `make lint` を実行し終了コード 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_sigterm_pg --test issuance_sigkill_pg -- --ignored --nocapture` を実行し、2 つのバイナリとも `3 passed; 0 failed`。`double_sessions`（交換）・`double_lineages`（回転）の行は 4 本とも 0 件。

### 5. 受け入れ条件の状態

- 参照実装での結果で、`AVLB-33` の確定・条件の充足・組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

### 6. 限界

- 子に handler は無い。起動し直す単位は試行ごとの新しい子で、同じサービスの再起動ではない（`TODO(TASK-716)`）。
- 回転にアクセストークンの行は無い。出し直しは親が行う。
- outbox（8/10）と再送（9/10）は扱わない。
- 8/10〜10/10 を足すとこの文書は 30 KB を超えうる。分けるかは後の段か人の判断。

### 7. 人が決めること

- #673 の閉じ方。この数え方の読みでよいか。回転を系列で数える延長を数に入れるか。
- 受け先の行の確認。`hold:boundary` が付いていない点の扱い。

## 8/10 outbox の取りこぼしと停止後の未完了を確かめる試験（#674）

この節は Claude の読みと実測の記録で、判定ではない。基準の pin は 6/10 の節と同じ `fbc28b71…`。

### 1. 対象 ID の分類

- `AVLB-33` は SPLIT。「outbox の取りこぼし 0」は本体に残る契約で、再起動の試験の置き場の予定は組込み先（`D-2026-12-03-20`）。受け先の行の確認が記録されるまで、行の要求値は今のまま有効（同 (4)(c)(i)）。

### 2. 数え方の読み

- PoC-10 手順 5 の数え（`03-poc/ops-resilience/results/fixed-before-run.md` の outbox の取りこぼしの項。写さず引く）を読んだ Claude の読み。
- 取りこぼし: 投入した `jti` のうち、どの子の送出の記録にも無いもの。停止の後の未完了: 最後の回収の後の未完了の行と、取り直しでまだ貸せる件数。重複の送出は少なくとも 1 回の配送なので記録だけで、合否に入れない。

### 3. 足した試験と陰性対照

- `crates/adapter-pg/tests/outbox_stop_restart_pg.rs`（新設）: SIGTERM と SIGKILL を交互に止め、その都度新しい子を起動し直す。最後の子が残りを回収する。止める前に貸出を持つ未完了の行があること、止めた後も未完了のまま残ること、止めた時点の貸出の行がその後に起動した子の送出に現れることも確かめる。
- `common/outbox_proc.rs`（新設）: `outbox_lease_sigkill_pg.rs`（`TASK-599`）の子と親の部品を切り出した。既存の試験の手順・値・assert は変えていない。
- 陰性対照: 投入していない `jti` を足した seeded では取りこぼしが 1 になる。送信者を動かさず 1 件だけ投入すると、未完了と取り直しで貸せる件数が 1 になる。

### 4. この repo の状態（実測）

- `cargo test -p fandhe-auth-adapter-pg --locked --test outbox_stop_restart_pg --test outbox_lease_sigkill_pg -- --ignored --nocapture` を実行し、2 つのバイナリとも `1 passed; 0 failed`。
- 新しい試験の件数: 投入 1000・distinct 1000・missing 0・unexpected 0・停止は SIGTERM 50・SIGKILL 50・止めた時点の貸出の行 800 件のうち後続の送出に現れたのも 800・最後の回収の後の未完了 0・leftover 0。重複の送出 800（記録だけ）。既存の試験の (1)〜(3) の行は切り出しの前と同じ形で出た。

### 5. 受け入れ条件の状態

- 参照実装での結果で、`AVLB-33` の確定・条件の充足・組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

### 6. 限界

- 子に handler は無く、SIGTERM は DB から見て SIGKILL と同じ。起動し直す単位は試行ごとの新しい子で、同じサービスの再起動ではない（`TODO(TASK-716)`）。
- 事象は投入で作る。失効と同じトランザクションで outbox を積むこと（`AUDB-62`。既存の `revocation_notice_contract_pg.rs`）はここでは止めない。
- 止めた子の summary は出ないので、その子の complete_false・errors は数えられない。

### 7. 人が決めること

- #674 の閉じ方。この数え方の読みでよいか。投入で作った事象を数に入れてよいか。
- 「行の欠け」を既存の `AUDB-62` の試験への対応づけで足りるとするか。
- 受け先の行の確認。`hold:boundary` が付いていない点の扱い。
