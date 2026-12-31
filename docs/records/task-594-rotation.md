# TASK-594 refresh の回転と再利用の検知の記録

`TASK-594`（`AUDB-17`・`AUDB-18`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での合格を、組込み先の実装の合格にも、`AUDB-17`・`AUDB-18` の確定の範囲の拡大にも数えない。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。仮称・試験専用）と、`crates/db-tests` の試験専用の模擬に限る。
- 変異 M9-1・M10-1 の検知は模擬（`crates/db-tests/tests/mutation/token_m9_m10.rs`）だけで確かめた。PG での検知と全数の常設は `TASK-627`。

## 契約が持つもの

`crates/core/src/db_contract/token.rs` の `TokenStore::rotate_refresh`（名前・形は仮称）。

- 提示された値が未消費で期限内・系列が未失効のとき、旧い値の消費と新しい値の発行を同じトランザクションで行い `Rotated` を返す（`AUDB-17`）。
- 未知・期限切れ・失効済みの系列は、区別のつかない同じ拒否にし、何も書かない（`AUDB-16`）。
- 消費済みの値の再提示は `ReuseDetected` で、同じ操作で系列を失効させ、系列の全 jti の失効の記録と通知の記録を書き、新しい値を発行しない（`AUDB-18`）。

## 境界

- 再利用の検知と登録の失効の分離（`AUDB-55`）と各段の注入は `TASK-622` の範囲で、`rotate_refresh` に入れていない。
- 同時の提示（`AUDB-19`・`AUDB-33`・変異 M11-1）は `TASK-595`・`TASK-596`。
- 本人単位の失効（`AUDB-47`）は `TASK-608`。
- 通知の宛先の組み立てと系列の結び付けは `TASK-378`・`TASK-589`（どれを主にするかは人の判断）。

## 試験の置き場

| 層 | 置き場 | 確かめること | 対象 |
| --- | --- | --- | --- |
| core | `crates/core/tests/db_contract_token.rs` | 型・操作が crate の外から使える | `AUDB-17`・`AUDB-18` |
| 契約の表 | `crates/db-tests/src/contract/token.rs` | 回転・一様の拒否と境界・注入 3 点×100 回・5 回の連鎖・再提示 100 回 | `ADB-9`・`ADB-10` |
| 偽の実装 | `crates/db-tests/tests/token_fake.rs` | 表そのものの検知力 | `AUDB-17`・`AUDB-18` |
| 変異 | `crates/db-tests/tests/mutation/token_m9_m10.rs` | M9-1・M10-1 の検知 | `ADB-9`・`ADB-10` |
| PG | `crates/adapter-pg/tests/` | 契約の表を参照実装に流す（Docker が要る） | `ADB-9`・`ADB-10` |

- M9-1 は `ADB-9/injection` だけが検知する（消費だけが残り、同じ値での再回転が `Rotated` にならない）。回転・連鎖だけの表では検知できない。
- M10-1 は `ADB-10/reuse` だけが検知する（再提示の後の件数の読み返しで落ちる）。戻り値だけを見る回転の表では検知できない。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15。

- `cargo test -p fandhe-auth-db-tests --locked --test mutation`: 126 passed、終了コード 0（`token_m9_m10` の 11 件を含む）。
- `make lint`・`make test`・`make check` を続けて実行、終了コード 0。PG（Docker）の試験は変えていないので流していない。
- `make api-diff` は実行していない。

## 残り（未決。決める人は利用者）

- 仮称の名前（`RefreshSeed`・`RefreshInterruptedRotate`・`RotateInjection`・`RefreshReuseReadBack`・`RefreshReuseEffects`・M10-1 への `SkipsReplayRevocation` の流用）。
- `Recorded` に発行と失効の 2 つの種別を渡す形。
- 系列が失効済みのときの冪等の仮置き。
- PG の M9-1・M10-1 と全数の CI は `TASK-627`。

## 認可コードの交換からの系列の開始（2026-12-27 追記。#7906）

上の文は記録した時点のもので、書き換えない。`D-2026-12-25-4` に基づき、交換の成功と同じ単位で系列・最初の refresh・持ち主のセッションを保存し、コードの再提示で系列の全部を失効させる形にした
（`IssuedTokenSet` は `NewRefresh` を持つ。破壊的変更）。契約テストは `token::exchange_lineage`（`AUDB-10`・`AUDB-17`・`AUDB-18`・`AUDB-48`・`AUDB-52`。表の名前は仮称）。
参照実装と偽の実装での結果で、どの行も「確定」にしない（ACPT-7）。組込み先の実装の合格にも数えない。

仮置き（人の確認待ち。決める人は利用者）:

- 再提示の失効は再利用の検知と同じ経路にし、系列ごとの失効の記録と通知の記録を 1 件書く。
- 保存済みの値か `jti` と重なる交換は `Unknown` で、コードを消費しない。
- 交換の時点で、新しい refresh の期限を `now_ms` と照らさない。
- `auth_code_issued_tokens`（参照実装）は残し、`lineage_id` で系列に結ぶ。
- 最初の refresh の発行は認可コード側の `issuance` の記録だけで、refresh 側の記録には重ねない。

契約テストには、保存済みの値か `jti` と重なる交換が `Unknown` で何も残さないことのケースも入れた（上の仮置きが変われば直す）。

残り: 回転での再利用の検知は系列だけを失効させ、交換で出したアクセストークンの `jti` の印は変えない（今の契約の範囲外。追跡は #3642〔`TASK-286` 5/8・`OPRV-45`〕）。

残り（2026-12-27 追記。上の文は記録した時点のもので、書き換えない）: 契約テストは再提示の失効の通知の件数を読まない（扱いは仮置き。`AgentReuseReadBack` はエージェントの登録を引数に取るので流用していない）。通知の件数を確かめるのは参照実装の試験だけ。

監査の指摘を受けた追記（2026-12-27）: コードの再提示と回転を同時に出すケース（`AUDB-18/exchange-lineage/replay-while-rotating`）を足し、表は 6 件にした。
系列に印を付けず、その時点の行だけを失効させる偽の実装は、このケースだけで不合格になる。

残り（同じ追記）:

- 提示したクライアントが refresh の発行先かは、この契約では確かめない。`rotate_refresh` を本番の経路へつなぐ前に塞ぐ（#8117。以前からの契約の不足）。
- 持ち主のセッションの無操作の期限は回転の条件にしていない。交換で始まる系列にも当たる（#1134・#1135・#2954・#8096）。
  （→ 2026-12-29: 回転の拒否と時刻の更新は #1135 で足した。`task-224-idle-timeout.md` の 4/8。）
- 交換が、持ち主のセッションに通常のスコープを求めることは、契約と参照実装にまだ無い（以前からの不足。#8059。`LIFE-29`・`AUDB-48`）。復旧のスコープのセッションに結び付いたコードを交換すると、この PR の後は系列も始まるが、
  回転は通常のスコープを求めるので拒否する。メモリの保存先は交換でも拒否する。#8059 が入るまで、復旧の開始の入口を公開・結線しない（`D-2026-12-28-4` の (3)(c)）。
- 交換で始まる系列に、セッションの失効で `jti` の記録と通知が付くことは契約テストが見ていない。記録と通知を約束するのは `RevocationStore` の通知つきの失効で、
  `session_revoked_token_cases` が使う `SessionStore::revoke_session` は約束しない。足すには表の境界に `RevocationStore` と通知の読み返しを増やす必要があるので、足していない。
- `crates/db-tests/src/contract/session.rs` の `TODO(TASK-594)` は接続の失効の試験側の口の件で、この PR では触っていない。

版（2026-12-27。`AGENTS.md` の 2026-12-25 の追記・`task-717-version-bump.md`）: 意図した破壊的変更で、版を 0.0.10 から 0.0.11 へ上げた。差分検査は `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`。

- 版を上げる前（base と同じ 0.0.10）: base `cd46e555c79a8621e90989f4382d4e473cfda188`・head `0f039895879b5450bfb0dd6e5ff021b0a214036f`。
  - `fandhe-auth-core`: `IssuedTokenSet::refresh_expires_at_ms` の削除（`inherent_method_missing`）と、`IssuedTokenSet::new` の引数の数の変更（`method_parameter_count_changed`）だけ。
  - `fandhe-auth-db-tests`: `ExchangeInjection` の列挙子 2 つの追加（`enum_variant_added`）と、それによる後ろの列挙子の番号のずれ（`enum_no_repr_variant_discriminant_changed`）だけ。
  - `fandhe-auth-secret`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc`: 0 件。
- どれも意図した項目で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた。道具が出さない破壊的変更は、`IssuedTokenSet::new` の戻り値の型、契約の義務の追加、契約テストの表の追加（`LIB-12`）。
- 2026-12-28 の取り直し: `main` が先に 0.0.13 まで進んだので、`main` を取り込み、版が base と同じ 0.0.13 の状態で流し直してから 0.0.14 へ上げた。base `c450ac18c18dbdd9c38d8ffcb10a2c39dba3da98`・head `4b482072316518cbf9de0c66960fdc1cafcd2aae`。出た項目は上と同じで、`core` の 2 件と `db-tests` の 2 件だけ。`secret`・`client`・`plugin-oidc` は 0 件。
- 2026-12-28 の 2 回目の取り直し: `main` が先に 0.0.14 まで進んだので（#8171）、`main` を取り込み、版が base と同じ 0.0.14 の状態で流し直してから 0.0.15 へ上げた。base `5142c3a2a6e25bd29ab8c359bc94f7b88f478996`・head `843e5cb319ce4280d48b45106dd91c94d736ffe9`。出た項目は上と同じで、`core` の 2 件と `db-tests` の 2 件だけ。`secret`・`client`・`plugin-oidc` は 0 件。この行を足したコミットは、版の数字と記録だけを変える。
- 版を上げた後の結果は、対象のコミットつきで PR の本文に書く（この記録に自分のコミットは書けない）。版を上げた PR では `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。

## 追記: 交換でも通常のスコープを求める（#8059）

上の「残り」の「交換が、持ち主のセッションに通常のスコープを求めることは、契約と参照実装にまだ無い」は、記録した時点の文で、書き換えない。#8059 の変更で次のようにした。合格は組込み先の合格にも `LIFE-29`・`AUDB-48` の確定にも数えない（ACPT-7）。

- 契約（`exchange_auth_code` の doc）: 一致する提示で持ち主が復旧のスコープか未保存なら、保存されていない値と同じ `AlreadyConsumed` で拒否し、何も変えない。不一致の提示は、スコープによらずコードを消費して無効にする（`OPRV-32`）。期限切れとセッション無効は、先に `Expired` にする。
- 参照実装: 消費の文の条件に足し、0 行のときの分類も同じ拒否にした。メモリの保存先は、この拒否を `Expired` から `AlreadyConsumed` に変えた。
- 契約テスト: `auth_code::session_scope_cases`（2 件）。偽の実装の陰性対照は `crates/db-tests/tests/auth_code_session_scope_fake.rs`。
- 条件の置き方（拒否の種別・順序）は仮置き・人の確認待ち（Claude の案）。
- 残り: 失効の通知の件数は読まない。セッションの行の変化は、認証の読み出しで見える範囲（有効であることとスコープ）だけを読む。スコープの 2 ケースでは、不一致の提示の変え方を試行ごとに回し、期限切れのセッションへの不一致の提示が消費しないことも読む（通常のスコープのセッションだけ。通常でないスコープの期限切れは流さない）。失効させたセッションへの不一致の提示は流さない（拒否の種類が未決で、種類を見ずに消費の有無を読む手段が無い）。判定の途中でスコープが保存されたときは、拒否はどちら（`Expired`・`AlreadyConsumed`）でもよい（参照実装では、消費の文が 0 行の後、分類の前に保存されると `Expired` になる。コードは未消費で、成功はしない）。この競合を流すケースは無い。

復旧の開始の入口を公開・結線しない条件（`D-2026-12-28-4` の (3)(c)）が解けたかは、この記録では判定しない。

## 追記: 発行先のクライアントの照合（#8117・TASK-286）

上の「残り」の「提示したクライアントが refresh の発行先かは、この契約では確かめない」は、記録した時点の文で、書き換えない。#8117 の変更で次のようにした。合格は組込み先の合格にも `OPRV-53` の確定にも数えない（ACPT-7）。

- 契約: 系列は作成の時に発行先のクライアントを持ち、後から変えない。認可コードの交換では保存したコードのクライアントになる。回転と系列の失効は、認証したクライアントが発行先のときだけ成立する。
- 発行先でないクライアントの提示は、再利用の判定より先に、保存されていない値と同じ拒否にして何も変えない。
- 契約テスト: `token::client_binding` の 2 表と `token::exchange_lineage::client_binding_exchange_cases`。偽の実装の陰性対照は `token_fake.rs`・`session_renewal_tokens_fake.rs`・`mutation/agent_reuse_audb55.rs`（登録が持ち主の系列の表。回転と失効の照合をそれぞれ外す）。
- 消費済みの値を発行先でないクライアントが出しても、再利用として扱わない（利用者の決定。`D-2026-12-29-2` の (3)(d)。緩める向き。`AUDB-18`・`OPRV-44` に同じ区別を追記した）。
  - 代償: この経路では、盗まれた値の利用を盗難の兆候として検知できず、その監査にも残せない（知らない値と同じ拒否としての記録を求める `AAUD-7` は変わらない）。発行先のクライアントとして出された場合の検知は変わらない。
  - 同じ扱いを、ローカルエージェントの登録の refresh（`AGCR-31`）と同時の提示（`AUDB-19`）にも当てる（利用者の決定。`D-2026-12-29-3` の (3)(a)。緩める向き）。代償: エージェントの refresh が盗まれて別のクライアントとして出されても検知できず、登録は有効なまま残る。同時に出した片方が別のクライアントなら、そちらを拒否するだけで、本人の再ログインにはならない。
  - 足した区別は、4 つの行の確定の範囲（PoC-1・PoC-9）の外で、未検証。
- 人の確認待ち（仮置き。Claude の案で、決定ではない）:
  - `OPRV-53`・`OPRV-67` は `/revoke` で別のクライアントの token（400 `unauthorized_client`）と未知の値（200）を分ける。系列の失効の一様な拒否ではこの区別を作れない。扱いは #3631（`TASK-290` 3/8）で決める。
- 残り（この PR では直していない）:
  - 交換したクライアントを失効の通知の宛先に残すのは、メモリの保存先だけである。PostgreSQL の参照実装が `session_token_clients` に行を足すのは準備の文だけ（追跡先は #8239）。
  - `SessionStore::revoke_session` の後にコードを再提示した場合、系列の失効の記録と通知を書くのは参照実装だけである。どちらを契約にするかは決めていない。追跡先は #8239。
  - 発行先の分からない既存の系列の移し方は、`CHANGELOG.md` の案（失効させて再ログイン）で、決定ではない。
  - 交換と回転の本番の経路への結線は、#1135・#2954・#8096 が残る。
- 2026-12-29 追記（独立の監査の指摘の直し。結果は参照実装・偽の実装・PostgreSQL の参照実装の範囲。ACPT-7）:
  - 登録が持ち主の系列で、未消費の値の別クライアントの回転と、消費済みの値の失効をケースに足した。陰性対照（登録が持ち主で未消費のときだけ照合しない）は、直す前の表では合格し、直した後の表では不合格になる。
  - 別のクライアントの値に、大小だけ違う値と末尾に空白を足した値を足し、表の発行先を大小の混ざった値にした。交換の表は、コードのクライアントの種を英字にして同じ 5 通りを流す。認可コードのクライアント不一致のケースにも、持ち主に近い 5 通りを各 10 回足した。大小・末尾の空白（認可コードは先頭の一致も）を緩める陰性対照を足した。
  - 資格情報を持たないクライアントへの内部 ID の渡し方と、登録が持ち主の系列の発行先を、契約の文に足した。
  - PostgreSQL の参照実装は、持ち主の行のロックにも発行先の条件を足した（ロックの順は変えない）。
  - 限界: 拒否のケースで見る記録は、失効の記録（jti ごと）と発行物の有無まで。通知の件数は登録が持ち主の表だけが読み、`client_binding_cases` と交換の表は読めない。発行の記録の件数もこの 3 表は読まない。参照実装のロックに発行先の条件があることは文の形の試験で見て、待ちが出ないことを流して確かめた試験は無い。系列だけ失効済みで登録が有効な状態での別クライアントの提示、先頭の空白・切り詰めの緩み、登録が持ち主の系列の同時の提示は流さない。

版（2026-12-29。`task-717-version-bump.md`）: 意図した破壊的変更で、版を 0.0.19 から 0.0.20 へ上げた。版を上げる前（base と同じ 0.0.19）の `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` の結果は次のとおり。base `32cccb5358d2d38f75a06b33dd160ea78117bbc6`・head `4ae9a65d5030985060bfd7a1746cdac4bdb6fd77`（版は上げた後なので、版の数字と対応表だけを base に戻した一時のコミットで流した。そのコミットは push していない）。最初に流した base `380279fd3ef44a7f66881af8701ace87b66b0215`・head `d14b2b1a39dfea5f11fd70fd521a93853ab71e09` でも同じ項目だった。この項を直したコミットは記録だけを変える。出た項目は `CHANGELOG.md` の「破壊的変更」「移行」に対応する。

- `fandhe-auth-core`: `RefreshRotation::new`・`RefreshLineageRevocation::new` の引数の数の変更（`method_parameter_count_changed`）だけ。
- `fandhe-auth-db-tests`: `RefreshSeed::seed_refresh`・`SessionOwnedRefreshSeed::seed_session_refresh`・`AgentLineageSeed::seed_agent_lineage` の引数の数の変更（`trait_method_parameter_count_changed`）だけ。
- `fandhe-auth-secret`・`fandhe-auth-client`・`fandhe-auth-plugin-oidc`: 0 件。
- `cargo-public-api` が手元に無いので、`make api-diff` と署名の変化の確認は流していない。

## 追記: 交換したクライアントを失効の通知の宛先に残す（#8239・TASK-389）

上の「残り」の「交換したクライアントを失効の通知の宛先に残すのは、メモリの保存先だけである」は、記録した時点の文で、書き換えない。合格は組込み先の合格にも `SESS-31`・`RVPG-1` の確定にも数えない（ACPT-7）。

- 契約（`exchange_auth_code` の doc）: 交換の成立と同じ操作で、保存済みのコードのクライアントをセッションの通知の宛先に残す。同じ組は 1 つ。拒否・失敗・成否不明では残さない。
- 契約テスト: `token::exchange_lineage::notice::exchange_notice_cases`（3 件）。宛先は交換だけで作り、`revoke_session_with_notice` の後のクライアント宛の通知だけを読む。系列の通知と outbox の総数は見ない（#8256）。
- 検知力: 偽の実装（`session_renewal_tokens_fake.rs`）で、宛先を残さない・不一致でも残す・途中の失敗で残る・重ねて残す・別の値を残す・全セッションまたは同じ本人の全セッションに書く・消費済みのコードの再提示で提示の側を残す実装が落ちる。宛先を残さない実装と不一致でも残す実装は、`code_lineage_cases` と `client_binding_exchange_cases` を通る。
- 走査の表（`attempt_gate_scan/table.rs`）に、ケース表の関数 `exchange_notice_cases` の行を足した（`Kind::Contract`。検証はしない）。
- PostgreSQL の参照実装（`cargo test -p fandhe-auth-adapter-pg --test session_renewal_tokens_pg --locked -- --ignored`）: 修正前は `exchange_notice` の 3 件が全て notices=0 で不合格（終了コード 101）。修正後は `--all-features` で 7 件が合格、`auth_code_lineage_pg` の 5 件が合格。
- PostgreSQL の全対象（`--all-features` なし・1 ファイルずつ。#8291 を取り込む前の main を基点にした版）: `fandhe-auth-it-harness` は終了コード 0。`fandhe-auth-adapter-pg` の 125 ファイルのうち 123 が終了コード 0。`ops_registry_pg`（590 秒）と `refresh_concurrent_ratio_pg`（280 秒）は時間の上限で打ち切り、未検証（どちらも認可コードの交換を呼ばない）。
- #8291 を取り込んだ後（コミット `e3defb6bc`）の再実行: 認可コードの口を使う 21 ファイルは全て終了コード 0（`session_renewal_tokens_pg` と `auth_code_lineage_pg` は `--all-features`。`ledger_backed_ops_pg` は 1 回目がハーネスの起動の失敗〔`StartFailed`〕で、流し直して 16 件が合格）。ほかのファイルは再実行していない。
- 限界:
  - 同じクライアントの同時の交換は試験で流していない。
- 長いクライアント ID（2026-12-31 追記。レビューの指摘の直し）: `AuthCodeClientId` に長さの上限は無いので、参照実装の `session_token_clients` の一意性を btree の `(session_row_id, client_id)` から `(session_row_id, sha256(client_id))` の式の一意索引へ変えた（本番の表は組込み先が持つ）。`auth_code_lineage_pg` に約 8KB の ID の交換を足した。直す前の制約に戻すと交換が `Unknown` で不合格、直した後は合格した。
- 上の直しと main の取り込み（#8294・#8301）の後の再実行: `crates/adapter-pg/tests` のうち、認可コードの口・失効の表の準備・`session_token_clients` のどれかを名指しする 40 ファイル（`--all-features -- --ignored`・1 ファイルずつ）は全て合格した。それ以外のファイルは再実行していない。
- ケースの直し（2026-12-31 追記。レビューの指摘。失効させないセッションを同じ本人の別セッションにして専用のクライアントで交換し、消費済みのコードの再提示を足した）の後の再実行: `session_renewal_tokens_pg`（`--all-features -- --ignored`）は 8 件が合格（終了コード 0）。足した偽の実装の 3 件は、直す前のケース表では 3 ケースとも合格した。

版: 上げていない。`cargo semver-checks -p <crate> --baseline-rev <origin/main> --release-type minor` は `core`・`db-tests`・`client`・`secret`・`plugin-oidc` の全てで 0 件（終了コード 0）。`make api-diff` は `cargo-public-api` が手元に無く終了コード 2 で、署名の変化は未検証。`suite::token`・`token_report` の型の条件の追加は、この検査に出なかったが、`CHANGELOG.md` では破壊的変更に数えた（版を上げるかは人の確認待ち）。

通知なしの `revoke_session` の後のコードの再提示（契約・試験の期待・実装は変えていない）:

- 事実: PostgreSQL の参照実装はセッションだけに印を付けるので、再提示が系列を失効させ、`jti` の記録と系列の通知を書く。メモリの保存先は `revoke_session` の時点で系列にも印を付けて `jti` を記録し（系列の通知は書かない）、再提示では何も書かない（どちらもコードを読んだもので、この差を流す試験は無い）。
- 案（Claude の案で、決定ではない）: PostgreSQL の側に揃える。理由は、失効の記録と通知が失われないため。決める人は利用者で、#8256 と合わせて伺う。

## 追記: 交換が残した宛先が後で失われる形を見る（2026-12-31。#8307・TASK-389）

上の節の「（3 件）」「`revoke_session_with_notice` の後のクライアント宛の通知だけを読む」「拒否・失敗・成否不明では残さない」は記録した時点の文で、書き換えない。合格は組込み先の合格にも `SESS-31`・`RVPG-1`・`RVPG-3` の確定にも数えない（ACPT-7）。

- 契約（doc の文の直し）: 拒否・失敗では宛先を残さない。成否不明では、交換が確定していれば宛先も残り、確定していなければどちらも残らない（片方だけにしない）。
- 契約テスト: `exchange_notice_cases` は 6 件。足したのは、交換の後の値の入れ替え、交換と失効の同時（100 回。poll する順を交互にする）、本人の失効と本人の全セッションの失効。成立した交換のケースは、系列の `jti` の記録（保存 1・有効 0・記録 1）も見る。
- 同時のケースの扱い: 交換の `Rejected` と `Retryable` は通知 0 件、成功は 1 件。成否不明は合格に数えない（`AUDB-28`。同じ module の再提示と回転の同時と同じ扱い。Claude の案で、決定ではない）。
- 偽の実装: 宛先と通知を行の番号で持ち、本人の 2 つの失効を実装した。壊した 4 形（宛先を交換の時点の `SessionId` で引く・宛先を読んだ後に譲ってから印を付ける・本人の失効だけ宛先を読まない・系列の `jti` を記録しない）は、直す前の 3 件を全部通り、直した後はそれぞれ値の入れ替え・同時・本人単位・成立した交換のケースだけで不合格になる。
- 限界:
  - 自分の端末の個別失効・passkey の削除・ログインでの入れ替え・復旧の完了の後の宛先は見ない。
  - 本人単位の 2 つの失効では、系列の `jti` の記録は見ない。`keep_session` を渡す形も見ない。
  - 同時のケースは `revoke_session_with_notice` との重なりだけで、1 タスクの poll で出す。本物の並行でどちらの順になるかは実装と実行に依り、窓のある実装を必ず落とせるわけではない。
  - 宛先を残す形と拒否の理由の組み合わせのうち、失効と同時のもの以外の、セッションが無効・通常のスコープでないための拒否は見ない（残っても通知が余分になる向き）。
  - 成否不明になった交換の後の宛先の有無は見ない。
  - 再提示の失効の通知の件数と、通知なしの `revoke_session` の後の再提示は期待にしていない（#8256）。
- 実行（2026-12-31）: `cargo test -p fandhe-auth-db-tests -p fandhe-auth-core -p fandhe-auth-minimal-host --no-fail-fast` は失敗 0（合格 6191・無視 6）。メモリの保存先は 6 件を通る。PostgreSQL の参照実装（`--all-features -- --ignored --test-threads=2`）は `session_renewal_tokens_pg` の 8 件と `auth_code_lineage_pg` の 6 件が合格（`revoked_reuse` の 1 件は 1 回目がハーネスの起動の失敗〔`StartFailed`〕で、単独の流し直しで合格）。ほかの PostgreSQL の対象はこの追記では流していない。
