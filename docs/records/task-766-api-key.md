# TASK-766 自社 API Key／PAT の形式・保存・照合の記録

`TASK-766`（親 Issue #5653、MS-6）の記録の置き場。対象のビヘイビアは `AMTH-15`〜`AMTH-18`・`AUDB-77`（いずれも検討中）。
この文書は 10/10（Issue #5663）の使い方と全体の確かめで、1/10〜9/10 の実装は全てマージ済み。

判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。型や試験の合格を各行を満たしたことと読まない（`CG-2`）。
この文書は規則 1 の確認の記録ではない。spec の本文は転記せず、ID と項で引く。名前（`api_key`・`ApiKeyStore` ほか）は全て仮称〔提案〕。

- 基準: `docs/spec` の pin（`287e549…`）の `05-tasks.md` の `TASK-766`、`04-behavior/auth-methods.md` の `AMTH-15`〜`AMTH-18`、
  `04-behavior/db-contract.md` の `AUDB-77`。実装は origin/main の `32110fd1` の `crates/core/src/api_key*` を読んだ。

## 1. 段ごとの対応

| 段 | Issue | PR | 置き場 | 主な試験（module） |
| --- | --- | --- | --- | --- |
| 1/10 形式 | #5654 | #6964 | `api_key.rs` | `format_tests` |
| 2/10 チェックサムの検査 | #5655 | #6967 | `api_key.rs` の `check_before_lookup`・`has_valid_checksum`・`scan_pattern` | `format_tests` |
| 3/10 平文を 1 回だけ返す | #5656 | #6969 | `IssuedApiKey`・`issue` | `issue_tests` |
| 4/10 ハッシュ保存 | #5657 | #6971 | `ApiKeyHash` | `hash_tests` |
| 5/10 保存の契約 | #5658 | #6972 | `store.rs` の `ApiKeyStore` | `store_tests` |
| 6/10 メモリ実装と契約テスト | #5659 | #6973 | `memory_store.rs`（試験専用） | `store_contract_tests` |
| 7/10 定数時間の照合 | #5660 | #6974（`subtle` の本番依存の承認の記録は #6975・#6977。`D-2026-12-17-1`） | `verify.rs`・`ct.rs` | `verify_tests` |
| 修正 | #6976 | #6979 | 照合で失効（`ApiKeyRecord::is_revoked`）も確かめる | `verify_tests` |
| 8/10 拒否を区別しない | #5661 | #6978 | `reject.rs` | `reject_tests` |
| 9/10 平文の 7 形の走査 | #5662 | #6980 | `plaintext_scan.rs`（試験専用） | `plaintext_scan_tests` |

親の成果物のうち、形式・保存・照合の実装は 1〜4・7・8/10、保存の契約テストは 5・6/10、7 形の走査は 9/10 が受け持つ（成果物は `05-tasks.md` の欄の ID で引く）。

## 2. 使い方

組込み先が今すぐ呼べる手順ではない。`mod api_key` は crate 内で、項目は `pub(crate)`（`memory_store`・`plaintext_scan` は試験専用）。
置き場は予定で、公開の可否は `LIB-15` の判定と人の判断を待つ。以下は結線されたときの役割分担と呼び出しの順。

### 2.1 役割分担

- 組込み先が持つもの: `Rng`（`HOST-2`）、`Sha256Port`（`dpop` と共用。`DPOL-47`・`LIB-21`）、`ApiKeyStore` の実装（`AUDB-77`。既定の実装は無い。`HOST-23`）、
  接頭辞の値の設定（未決。`AMTH-15`）、応答の状態コード・本文、秘密スキャナの実行。
- 本体が持つもの: 形式・ハッシュ・照合の判定と型、保存の契約。

### 2.2 発行

1. `ApiKeyPrefix::new` で接頭辞を作り、`issue(prefix, rng, sha)` を呼ぶ。`Rng` が失敗したら値を作らず誤りを返す。
2. `IssuedApiKey::take_plaintext` で平文を 1 回だけ取り出す。2 回目は `None`（`AMTH-16`）。
3. `NewApiKey::new(&issued, ...)` に発行結果（`&IssuedApiKey`）への参照を渡し（保存用のハッシュはコンストラクタの内部で取る）、`into_recorded` して `ApiKeyStore::issue_api_key` に渡す。保存するのはハッシュだけ（`AMTH-17`）。
  同じ ID・同じハッシュは上書きしない（`D-2026-12-12-16`）。
4. 取り出した平文をログ・誤り・記録に渡さないのは、受け取った側の責務（`SECR-16`・`SECR-23`）。

### 2.3 照合

- `verify_api_key(store, raw, prefix, sha, now_ms).await`。順は、形 → チェックサム → 鍵なし SHA-256 で `lookup_api_key` → 失効・期限・定数時間の比較。
  形とチェックサムの誤りではストアを引かない（`AMTH-18`）。
- `Err` は `ApiKeyVerifyError::fold` で `ApiKeyRejected` の 1 種類に畳んで外へ出す（`AMTH-18`・`THRT-25`）。
  `reason()` は監査用で、外向きの応答には使わない（`TODO(TASK-768)`）。
- ストアの誤りは受理として扱わない（`AUDB-28`）。畳み方は人の確認待ち。
- 照合の成功は認可の成功ではない。scope の検査は `TASK-767`（`AMTH-19`）。`record_api_key_use` は照合から呼ばれない（`AMTH-20`。間引きの値は未決）。

### 2.4 失効・一覧・秘密スキャン向けの口

- `revoke_api_key` は本人が一致し未失効の行にだけ失効を立てる。`list_api_keys` は引数の本人の分だけを返す。台帳を先に書く順序と、失効の記録を内部 ID で台帳に載せる操作は `TASK-767`（`D-2026-12-12-16`・`ORST-4`）。
- 秘密スキャナ向けに `scan_pattern`・`has_valid_checksum` がある（`AMTH-21`。検出率の確かめは `TASK-767`）。

### 2.5 変えるときの手順

- 拒否の種類を足すと、`fold` の網羅の `match` がコンパイルで止まる。そこで外向きの形が 1 種類のままか確かめる。
- 保存の実装を足すときは、`store_contract_tests` と同じ振る舞いを組込み先の契約テストで確かめる。
- 落ちた試験を通すために期待を緩めない（`AUDB-6`）。

この文書には、キーの形の例・接頭辞の具体値・ハッシュの値・試験用の乱数の値を書かない。形は関数名と ID で引く。

### 2.6 試験の流し方

`cargo test -p fandhe-auth-core --lib --locked api_key`。`make test` に入る。

## 3. 結果

基準は origin/main の `32110fd1`。`cargo 1.100.0`・`rustc 1.100.0`。2026-12-17 に隔離 worktree で新しく流した。

| 順 | コマンド | 終了コード | 要点 |
| --- | --- | --- | --- |
| 1 | `cargo test -p fandhe-auth-core --lib --locked api_key` | 0 | 66 passed・0 failed・0 ignored。module ごと: `format_tests` 18、`hash_tests` 7、`issue_tests` 5、`store_tests` 8、`store_contract_tests` 4、`verify_tests` 13、`reject_tests` 3、`plaintext_scan_tests` 6、`memory_store` 1、`store` 1 |
| 2 | `make build` | 0 | 警告・誤り 0 |
| 3 | `make test` | 0 | 全 test result の合計で 3161 passed・0 failed・177 ignored（ignored は DB を要する試験などで、実行していない） |
| 4 | `make lint` | 0 | fmt・clippy・crate 間の依存・`lib-deps`（本体の禁止依存 0 件）が通った |
| 5 | `make check`・`make secret-scan` | 0・0 | 文書を `git add` した後に流した。`secret-scan` は 0 件 |

## 4. 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 使い方の文書がある | 2 章 |
| `cargo test` が通る | 3 章の 1・3 行 |
| 結果の出力を記録している | 3 章（件数と終了コードだけ。出力の全文は載せない） |

## 5. 限界・残り（測った・確かめたとは書かない）

- 時間差の測定: 照合（`ct_eq`）と拒否の応答の時間差は測っておらず、未検証。`ct.rs`・`verify.rs`・`reject.rs` のコメントは追跡先を `TASK-766`（#5660）としているが、
  #5660 は閉じており、親 #5653 が閉じると追跡先が無くなる。spec に受ける TASK は見当たらない。付け替えか起票かは人が判断する。この PR では直さない。
- 名前・置き場・公開の範囲: `LIB-15`。公開するときは `compile_fail` の doctest と公開 API の区分の行を足す。
- 未決の値: 接頭辞の値と上限長（`AMTH-15`・`PoC-18`）、チェックサムの長さ・区切り。
- salt つきの保存を求める資料と鍵なし SHA-256 の食い違いは未決（`D-2026-12-08-4` の (5)(h)）。
- 人の確認待ち: ストアの誤りを拒否と同じ形に畳むか（`AVLB-22` との関係）、一覧に失効済みを含めるか、拒否の種類の仮置き、`is_revoked` の名前、`StoredApiKeyHash` を行に持たせる形と `ct_eq` の置き場。
- 検知の限界: ストアが提示のハッシュをそのまま返す誤りは、型でも black-box の契約テストでも検知できない（実装側の責務）。
- PostgreSQL: 参照実装と `fandhe-auth-db-tests` での実行は未実施（置き場が `LIB-15` 待ち）。
- 走査の範囲外: 大文字の 16 進・10 進・圧縮・値の一部・長さ・ハッシュ・メモリは走査に含まない。ログ・監査の記録の本体は `TASK-768`。
- 受け先の段に残る TODO: `TODO(TASK-767)`（`fold` の scope 不足）、`TODO(TASK-768)`（`reason`）。
- セキュリティ監査: 各段の PR 本文は `security-auditor` の監査を未実施と書いている。この文書の作成でも未実施（AI の合格を安全の確定として扱わない。`CG-2`）。
- 合格は〔モック〕（メモリ実装・試験用の口）で、`AMTH-15`〜`AMTH-18`・`AUDB-77` を満たした証拠ではない。ステータスは検討中のまま。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5653。

## 6. 判定（人が記入。AI は埋めない）

| 項目 | 判定 |
| --- | --- |
| 使い方の文書の扱い | 未記入 |
| 結果の扱い | 未記入 |
| 残り（時間差の追跡先を含む）の扱い | 未記入 |

2026-12-17 の追記（`TASK-768` 1/6）: `reason()` の `TODO(TASK-768)` は、`api_key/audit.rs` の理由コードへの対応で解消した。詳細は `docs/records/task-768-api-key-audit.md`。
