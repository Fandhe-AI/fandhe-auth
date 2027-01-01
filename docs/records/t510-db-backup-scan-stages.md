# TASK-510: DB のダンプとバックアップの秘密値の走査の段ごとの記録 (1/8〜7/8)

`task-510-db-backup-scan.md` から原文のまま移した段ごとの記録。記録した時点の文で、書き換えない。全体の結果は移し元の 8/8 の節。

## 1/8: DB 全体のテキスト出力の取り出し手順

### 「DB 全体」の定義（書き手の読み。人の確認待ち）

- 対象: ハーネスの認証 DB 1 つ（dbname `postgres`）の全スキーマ。通常の表の行、シーケンス、ラージオブジェクト、定義文、コメント（DB 自体のコメントを除く）。
- 形: UTF-8 のプレーン SQL（`bytea` とラージオブジェクトは 16 進で出る）。
- 含まれないもの:
  - クラスタ共通の情報（ロールと照合子、テーブル空間）と、同じクラスタの他の DB
  - DB 単位の設定とコメント（`--create` なしでは出ない）
  - ロールの DB 別設定
  - 拡張の所属にした表の行
  - 外部表の行
  - マテリアライズドビューの保存された行
  - 統計情報・WAL・死んだ行などの物理的な残り
  - `--no-owner --no-privileges` で省かれる所有者・権限の文

`pg_dump` の引数は変えていない。範囲を広げるか（`pg_dumpall` など）は人が決める。

### 口の契約（名前と置き場は仮称。`LIB-15`）

- `secret_scan::collect_db_dump(&DumpHandle) -> Surface`: 取れないときは検査不能の面を返し、「一致 0 件」にしない。
- `RunningHarness::stop_with(post)`: Database 以外を停止し、`post` を 1 回呼んでから Database を停止する。`post` が panic しても Database は停止する。
- `DumpHandle::plain_dump()`: 末尾の完了の印が無い出力を失敗にする。末尾を見る幅は 512 バイト（`postgres:17.12` の実出力では、印の先頭から末尾まで 118 バイト）。

手順は `docs/harness/integration.md` の「後処理での DB 全体の取り出し」。

### 流したコマンドと結果（ローカル。CI の対象外の Docker の試験を含む）

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan` | 終了コード 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test db_dump_surface_pg -- --ignored` | 1 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test storage_dump_pg --test session_dump_scan_pg --test storage_dump_m25_1_pg --test storage_dump_m4_2_pg -- --ignored` | 4 件通過 |
| `cargo test -p fandhe-auth-it-harness --locked --test database_docker -- --ignored` | 1 件通過 |

### 限界

- `plain_dump()` が返すバイト列は解放時に消去しない。
- 試験の本体が panic した場合は、ダンプを取らずに停止する。その試験は失敗で、合格に数えない。

### 人の確認が要る点

- 「DB 全体」を認証 DB 1 つとし、クラスタ共通の情報を含めない読み。
- `collect_db_dump`・`stop_with` の名前と置き場（`LIB-15`）。
- 受入基準の充足と `TASK-510` の成果物の判定（`ACPT-7`）。

### 範囲外（後の段）

値の登録簿への収集（#1396）、DB 全体への走査の実行（#1397）、KEK・DB パスワードの検査（#1398）、バックアップ・リストア（#1399 以降）、Host の結線（`TASK-716`）。

## 2/8: 運用の試験の秘密値を登録簿へ集める

鍵の更新・復元・再起動・障害・監査を 1 つの認証 DB に順に流し、使った値を `TASK-500` の形式の登録簿へ追加する（`SECR-6`・`SECR-24`）。
先に発行・消費・失効の流れ（`common/storage_dump.rs` の `run_all`。段は `task504-storage-run`）を流し、同じ登録簿へ足す。
駆動部は `crates/adapter-pg/tests/common/ops_run.rs`、部品は `ops_registry.rs`、試験は `tests/ops_registry_pg.rs`（名前と置き場は仮称。`LIB-15`）。
実経路の値は使う前に登録する（DB のパスワードは生成済みのものを登録する）。どれかの段で実経路の値が 0 件なら失敗にする。

### 段と種類

実経路は参照実装の操作や接続に実際に使う値、代役は試験が作って登録するだけの値。

| 段 | 流す操作 | 実経路の種類 | 代役の種類 |
| --- | --- | --- | --- |
| `ops-setup` | 起動・接続 | DB のパスワード | なし |
| `ops-key-update` | 署名鍵の有効な kid を 3 回切り替え、その都度コードの交換 | セッション・認可コード・refresh | 署名鍵の PKCS#8 とスカラー（3 世代）。KEK・クライアントの秘密鍵と secret・HMAC 鍵・サービス間の共有値（各 2 世代） |
| `ops-restore` | 写しの時点へ DB を戻し、鍵を切り替えて発行を再開 | refresh（写しの前・写しの後で DB から消える分・復元後） | 復元後の署名鍵 |
| `ops-restart` | 発行した子プロセスを SIGTERM・SIGKILL で止め、その都度新しい子で発行 | セッション・認可コード・refresh | なし |
| `ops-fault` | DB への経路を遮断して交換を失敗させ、解除後に同じ値で成功 | 同上 | なし |
| `ops-audit` | 発行と監査の追記 | refresh | なし |

### 代用と欠け

- **復元は代用**: 実際の復元の手順はまだ無い（バックアップ・リストアは #1399 以降）。`CREATE DATABASE … TEMPLATE` の写しへ差し替えるだけで、`pg_dump`・`pg_restore` による復元ではない。
- **代役**: 署名鍵の DB の行は kid と方式だけで、鍵の材料を使う経路は無い。KEK などを作る・使うコードも無い。代役は走査の針になるだけで、保管や包みの経路を確かめたことにならない。
- **再起動の対象**: DB へ接続する子プロセスだけ。DB のコンテナは tmpfs なので止めない。Host の再起動は `TASK-716`。
- **登録しない種類**: device code・確認コード・合成の passkey の鍵・アクセストークン・client assertion。この流れに発行の経路が無い。

### 流したコマンドと結果（ローカル。Docker の試験は CI の対象外）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg` | 7 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg -- --ignored` | 2 件通過（うち 1 件は子プロセスの入口） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_sigkill_pg --test issuance_sigterm_pg --test storage_dump_pg -- --ignored` | 7 件通過 |
| `make lint`・`make build`・`make test`・`make secret-scan`・`make ops-impl` | 終了コード 0 |
| `make check` の中身（`scripts/check.sh` の各検査を 1 つずつ） | いずれも終了コード 0 |

検出力の確認: 障害の段の登録だけを一時的に外すと、Docker の試験が「`ops-fault` の段が欠け」で失敗した（確認後に戻した）。

### 限界と人の確認が要る点

- 登録簿のファイルは往復の確認の後に消す。強制終了では残りうる。
- ダンプとの一致の判定はこの段ではしない（#1397）。
- 既存の運用系の試験（SIGTERM・SIGKILL の発行停止、監査など）には結線していないので、それらの実行時の値は登録簿に入らない。#1396 の「各試験の後に」を、代表の流れを駆動部で流すことと読んでよいか（人）。
- 復元の代用の可否と #1399 の後の差し替え、代役を登録簿に入れる扱い、登録しない種類を欠けとして残すこと（人）。
- 受入基準の充足の判定（人。`ACPT-7`）。結果は参照実装での〔仮想〕で、`SECR-6`・`SECR-24` の確定にも組込み先の合格にも数えない。

## 3/8: 運用の試験の後の DB 全体に走査を流す

2/8 の駆動部で集めた登録簿の全件を、同じ試験の後の DB 全体（範囲は 1/8 の定義）のダンプに掛け、一致 0 件を自動試験で判定する（`SECR-6`。#1397）。
試験は `tests/ops_registry_pg.rs`、部品は `common/ops_registry.rs` の `scan_ops_dump`・`is_clean`（名前と置き場は仮称。`LIB-15`）。
ダンプは停止の前に `plain_dump()` で 1 回だけ取り、取得の失敗は試験の失敗にする。

### 使った道具と判定

- `TASK-500` の `checked_scan` と標準の対照 `builtin_control`。走査の照合と符号化は自作しない（検知の対照で足す行は試験の補助で符号化する）。
- 合格の条件: 対照が通る・針が 1 件以上・非空のダンプの全バイトを読む・検査不能 0・生／base64／base64url／16 進の各形が 0・細目・改行除去・JWT・合計が 0・終了コード 0。段の欠けと空のダンプは検査不能。
- 0 件が空振りでないことの対照:
  - 実経路の値（セッション・認可コード・refresh）の SHA-256（`bytea` の 16 進）が、段ごとに `ops-key-update` 9・`ops-restore` 4（巻き戻しで消える 2 件を除く）・`ops-restart` 12・`ops-fault` 3・`ops-audit` 2 件、ダンプにある。
  - 実ダンプの写しに実経路の refresh 1 件を 4 形で 1 行ずつ足すと、形ごとに検知される。

### 実測（ローカルの 1 回。針の数とバイト数は実行ごとに変わる）

- 針 121,415、走査 1,575,094 バイト（ダンプの長さと同じ）、段 7、面は `db-dump` 1。
- `Raw` 0・`Base64` 0・`Base64Url` 0・`Hex` 0、細目 0・改行除去 0・JWT 0・検査不能 0、終了コード 0。
- 運用の段の登録の件数（実経路 / 代役）: `ops-setup` 1/0、`ops-key-update` 9/16、`ops-restore` 6/2、`ops-restart` 12/0、`ops-fault` 3/0、`ops-audit` 2/0。ほかに先に流す `task504-storage-run` の段の値を含む。

### 流したコマンドと結果（ローカル。Docker の試験は CI の対象外）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg` | 10 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg -- --ignored --nocapture` | 2 件通過（うち 1 件は子プロセスの入口） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test storage_dump_pg --test db_dump_surface_pg -- --ignored` | 通過 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make ops-impl` | 終了コード 0 |

検出力の確認: `ops-audit` の段の値 1 件を DB の一時の表に平文で入れる変更を一時的に加えると、Docker の試験は `Raw` 1 件・終了コード 1 で失敗した（確認後に戻した）。

### 限界と人の確認が要る点

- KEK・署名鍵・クライアントの鍵と secret・HMAC 鍵・サービス間の共有値は代役で、DB に渡していない。この 0 件は当然の結果で、保管の経路の確認ではない。
- 復元は DB の写しによる代用。device code・確認コード・合成の passkey の鍵・アクセストークン・client assertion は登録しておらず未確認。
- KEK と DB のパスワードの専用の検査（#1398）と、バックアップ・リストア（#1399 以降）はこの段に含まない。
- 参照実装での〔仮想〕の結果で、`SECR-6` の確定の範囲を広げない。受入基準の充足の判定は人が行う（`ACPT-7`・`CG-2`）。

## 4/8: KEK と DB パスワードが認証 DB の表に入らない検査

3/8 と同じ試験・同じダンプのバイト列から表の行（`COPY` の本体）を取り出し、KEK と DB パスワードだけを掛けて一致 0 件を自動試験で判定する（`SECR-6`。#1398）。
部品は `common/ops_registry.rs` の `table_rows`・`kek_and_db_password`・`scan_tables`・`issue_kek`（名前と置き場は仮称。`LIB-15`）。

### 対象と合格の条件

- 対象はシステム以外の全スキーマの通常の表の行。3/8 はダンプ全体が対象で、この検査は表の行に限り、次の欠けを不合格にする。
  - KEK か DB パスワードのどちらかが登録簿に 0 件。
  - ダンプの `COPY` の表の集合がカタログの通常の表と一致しない。終端の欠け・表 0 個・同じ表が 2 回。
  - マテリアライズドビュー・外部表・保存される生成列が 1 つでもある（行がダンプに出ないため、0 件を確かめる）。
- 判定は `checked_scan`・`builtin_control`・`is_clean`（全ての表の行の合計バイト数を渡す）。表ごとの空は許し、全ての表が空なら不合格。
- 陽性対照: KEK と DB パスワードのそれぞれを 4 形で 1 つの表の行に足すと、種類・形・表の位置つきで検知される（合成の表と実ダンプの行の写しの両方）。

### 実測（ローカルの 1 回。バイト数と針の数は実行ごとに変わる）

- 表 31、走査した行 1,536,757 バイト（同じ回のダンプ全体は 1,575,054 バイト）、針 35。
- 登録は KEK 2 件（`ops-key-update`）・DB パスワード 1 件（`ops-setup`）。
- `Raw` 0・`Base64` 0・`Base64Url` 0・`Hex` 0、細目 0・改行除去 0・JWT 0・検査不能 0、終了コード 0。

### 流したコマンドと結果（ローカル。Docker の試験は CI の対象外）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg` | 16 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg -- --ignored --nocapture` | 2 件通過（うち 1 件は子プロセスの入口） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test storage_dump_pg --test db_dump_surface_pg -- --ignored` | 2 件通過 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make ops-impl` | 終了コード 0 |

検出力の確認: 運用の流れの最後に一時の表を作り、KEK を `bytea`、DB パスワードを `text` で入れる変更を一時的に加えると、この検査は
その表で KEK を `Hex` 1 件、DB パスワードを `Raw` 1 件で検知し、終了コード 1 で失敗した（確認後に戻した）。

### 限界と人の確認が要る点

- KEK は代役で、DB に渡す経路も鍵を包む実装もまだ無い。KEK の 0 件は当然の結果で、示せるのは漏れれば検知できることまで。保管の経路は `TASK-506`・`TASK-509` の側。
- DB パスワードは接続に実際に使った値。サーバーが持つ照合子はクラスタ共通の情報で、1/8 の定義どおり対象外。
- 見るのは 4 形とその細目だけで、ハッシュや暗号化した形で入った場合は検知しない。
  鍵を 16 進や base64 の文字列にしてから `bytea` に入れた形も、ダンプで二重の符号化になるので検知しない。ラージオブジェクトとシーケンスは表の行ではないので、3/8 の側で見る。
- ダンプに行が出ない入れ物が 0 件であることの検査には、当たることを確かめる対照が無い。
- KEK の代役を 32 バイトの生の値に変えたので、3/8 の節の針の数とは比べられない（3/8 の記録は書き換えない）。
- Docker の試験は CI で流れない。載せるかは人が決める（`TASK-6`）。
- 参照実装での〔仮想〕の結果で、`SECR-6` の確定の範囲を広げない。受入基準の充足の判定は人が行う（`ACPT-7`・`CG-2`）。

## 5/8: 論理バックアップの取得とリストアの手順

ハーネスの DB の論理バックアップを取り、戻す口を足し、試験に載せた（`SECR-6`・`SECR-24`。#1399）。
2/8・3/8 の節の「復元は代用（DB の写し）」は、この段でこの手順に差し替えた（それらの節は記録した時点のもので、書き換えない）。

### 口の契約（名前と置き場は仮称。`LIB-15`）

`Database::backup_handle()` の `BackupHandle`（`crates/it-harness/src/database/backup.rs`）。どれもコンテナの中で流す。接続はコンテナ内の unix socket（`dev/postgres/initdb/tls.sh` の
`local all all trust`。`docker compose exec` での管理用）で、パスワード認証・TCP・TLS は通らない。

| 口 | コマンド | 成功の条件 |
| --- | --- | --- |
| `backup` | `pg_dump --format=custom` | 終了コード 0、先頭が `PGDMP` |
| `backup_text` | `pg_restore --format=custom --file=-`（標準入力から） | 終了コード 0、プレーンのダンプの先頭と末尾の印 |
| `restore` | `psql` で `template1` から DB を作り直し、`pg_restore --exit-on-error --single-transaction` | 両方が終了コード 0 |

- 復元の形は「DB を捨てて `template0` から作り直し、全部戻す」。PoC の「消した後にデータだけを戻す」形とは違う。書き手の案で、人の確認待ち。
- `DROP DATABASE` に `FORCE` を付けない。接続が残っていれば失敗にする。
- `PGDMP` で始まらない入力は、DB を捨てる前に拒む。
- 所有者と権限は落とさない。表の所有者と権限が戻ることは、手順の試験が SQL で確かめる（`plain_dump` の比較には出ない）。

### 流したコマンドと結果（ローカル。Docker の試験は CI の対象外）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-it-harness --locked --lib database` | 11 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test backup_restore_pg -- --ignored` | 1 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg` | 16 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg -- --ignored --nocapture` | 2 件通過（うち 1 件は子プロセスの入口） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test db_dump_surface_pg --test storage_dump_pg -- --ignored` | 通過 |
| `cargo test -p fandhe-auth-it-harness --locked --test database_docker -- --ignored` | 通過 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make ops-impl` | 終了コード 0 |

- 運用の試験の後のダンプと、そのバックアップを戻した後のダンプは、`\restrict`・`\unrestrict` の行を除いた行の多重集合が一致した。
- 検出力の確認: `restore` の中の `pg_restore` を一時的に飛ばすと、手順の試験と運用の試験の両方が失敗した（確認後に戻した）。
- 検出力の確認（所有者と権限）: `RESTORE_ARGS` に `--no-owner` か `--no-privileges` を一時的に足すと、どちらも手順の試験が復元後の所有者と権限の判定で失敗した（確認後に戻した）。

### 限界と人の確認が要る点

- 戻らないもの: ロールなどクラスタ共通の情報、DB 単位の設定・権限と DB 自体のコメント。DB 単位の権限は `CREATE` の付与が戻らないことを手順の試験で確かめた。
- 復元の前後の比較は行の多重集合で、行の順の違いは見ない。
- バイト列は解放時に消去しない。復元に失敗すると DB は空か無い状態で残る。
- 取り出し一覧（`scripts/secret-expose-list.txt`）と取り出し箇所の用途は変えていない。バックアップと復元のコマンドにはパスワードを渡さない
  （compose の必須の補間には固定の値 `unused` を使う）。パスワード認証と TLS の経路の確認は、この手順には含まない（`SECR-16`）。
- 手順の試験と運用の試験は、復元の前に認証 DB のクライアント接続が 0 になるのを待つ（`common/idle.rs`。上限 30 秒は試験の値）。
- #1400 への引き渡し: custom 形式のバイト列は `PGDMP` の印で走査が検査不能にする。走査には `backup_text` の出力と復元後のダンプを渡し、走査の道具は緩めない。
- 参照実装での〔仮想〕の結果で、`SECR-24`・`SECR-6` の確定の範囲を広げない。受入基準の充足の判定は人が行う（`ACPT-7`・`CG-2`）。

## 6/8: バックアップとリストアの出力の走査

運用の試験で、3/8 と同じ登録簿と判定（`scan_ops_dump`・`is_clean`）を、復元の前のダンプに加えて、バックアップのテキスト（`backup_text`）と
復元後のダンプにも別々に掛け、一致 0 件を自動試験で判定する（`SECR-24`・`SECR-6`。#1400）。試験は `tests/ops_registry_pg.rs`。

- 合格の条件は 3/8 と同じで、出力ごとに全バイトを読んだことも確かめる。
- 陽性対照: 3 つの出力の写しのそれぞれに実経路の refresh 1 件を 4 形で足すと、形ごとに検知される。
- custom 形式のバイト列は検査不能（終了コード 2）で合格にならない（実物と、Docker の要らない合成の試験の両方）。走査の道具は変えていない。

### 実測（ローカルの 1 回。針の数とバイト数は実行ごとに変わる）

| 出力 | バイト数 | 針 | 4 形・細目・改行除去・JWT・検査不能 | 終了コード |
| --- | --- | --- | --- | --- |
| 復元の前のダンプ | 1,575,142 | 121,398 | 0 | 0 |
| バックアップのテキスト | 1,577,778 | 121,398 | 0 | 0 |
| 復元後のダンプ | 1,575,142 | 121,398 | 0 | 0 |

### 流したコマンドと結果（ローカル。Docker の試験は CI の対象外）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg` | 17 件通過 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test ops_registry_pg -- --ignored --nocapture` | 2 件通過（うち 1 件は子プロセスの入口。約 115 秒） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test backup_restore_pg -- --ignored` | 1 件通過 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make ops-impl` | 終了コード 0 |

検出力の確認: 運用の流れの後に一時の表を作り、登録済みの refresh 1 件を平文で入れる変更を一時的に加えた。走査の対象をバックアップのテキストだけに
した場合と、復元後のダンプだけにした場合の両方で、`Raw` 1 件・終了コード 1 で失敗した（確認後に戻した）。

### 限界と人の確認が要る点

- `SECR-24` の「バックアップの本体」を `backup_text` の出力で代える読みは、書き手の読みで決定ではない。custom 形式の本体は走査できず、テキストに出ないアーカイブの見出しなどは見ていない。
- 「走査が自動で流れる」は、`make it-db` で手作業なしに流れることと読んだ。CI に載せるかは人が決める（`TASK-6`）。
- 走査するのは運用の後に取ったバックアップだけで、途中で取ったバックアップは対象外。
- バックアップから取り出した値に平文の資格情報が無いことの確認は、この段に含まない（#1401）。
- KEK などは代役で DB に渡していないため、0 件は当然の結果である。
- 参照実装での〔仮想〕の結果で、`SECR-24`・`SECR-6` の確定の範囲を広げない。受入基準の充足の判定は人が行う（`ACPT-7`・`CG-2`）。

## 7/8: バックアップから取り出した値の確認

バックアップのテキスト（`backup_text`）と復元後のダンプから列の値を取り出し、登録簿の全件を掛けて 0 件を自動試験で判定する（`SECR-24`・`SECR-6`。#1401）。

- 口（仮称。`LIB-15`）: `tests/common/backup_values.rs`。`COPY` の逃がしを戻し、`\x` + 偶数桁の 16 進の値は復号したバイト列にも掛ける（列の型は見ない）。
- 「取り出した値」はこの 2 つの出力の列の値、「コード」は認可コードと読んだ（書き手の読み。人の確認待ち）。
- 合格の条件: セッション・refresh・認可コード・KEK・DB パスワードが登録簿にあり、`is_clean` が真。読めない行・種類の欠け・全ての表が空は不合格。
- 対照: 実経路の値の SHA-256 の生のバイト列が、取り出した値に段ごとの件数（9・4・12・3・2）ある。
- 陽性対照: バックアップのテキストの写しの `bytea` の列に 5 種を足すと、4 形のそれぞれで検知される（復元後のダンプでは行わない）。
- ラージオブジェクトは 0 件を確かめる。

### 実測と流したコマンド（ローカルの 1 回。Docker の試験は CI の対象外）

バックアップのテキストと復元後のダンプは同じ値で、表 31、値 2,056,120 バイト、針 121,391、4 形・細目・改行除去・JWT・検査不能は 0、終了コード 0。
登録の件数はセッション 2,008・refresh 2,616・認可コード 1,008・KEK 2・DB パスワード 1。

| コマンド（`cargo test -p fandhe-auth-adapter-pg --locked --test …`） | 結果 |
| --- | --- |
| `backup_values_scan` | 9 件通過 |
| `ops_registry_pg` | 17 件通過 |
| `ops_registry_pg -- --ignored --nocapture` | 2 件通過（1,125 秒。負荷平均 20〜28 の下で、6/8 の秒数とは比べられない） |
| `backup_restore_pg -- --ignored` | 1 件通過 |

`make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make ops-impl` は終了コード 0。

検出力の確認: 一時の表の `bytea` に登録済みの refresh の 16 進の文字列を入れると、6/8 の 3 つの走査は 0 件で、取り出した値の走査だけが `Hex` 1 件で失敗した
（一時の表と行を足す変更は、確かめた後に戻した）。

### 限界と人の確認が要る点

- KEK は代役で DB に渡していないため、0 件は当然の結果である。
- ほどくのは `COPY` と `bytea` の 1 回だけで、三重の符号化・圧縮・暗号化・ハッシュの形は検知しない。
- 途中で取ったバックアップと custom 形式の本体は対象外。定義文・シーケンス・コメントは 6/8 の走査が見る。device code・確認コードは発行の経路が無く未確認。
- 参照実装の〔仮想〕の結果で、`SECR-24`・`SECR-6` の確定の範囲を広げない。判定は人が行う（`ACPT-7`・`CG-2`）。

### 2027-01-01 追記（#2541）: `run_operations` の走査に入れていない schema

上の各段は記録した時点の内容で、書き換えない。`run_operations` が入れるのは、`storage_dump::install_schemas` の session・token・auth_code・invitation・device_request・recovery_code と、
`ops_run.rs` の signing_key・audit である（revocation は token が入れる）。`crates/adapter-pg/src` の `install_*_schema` のうち、flow_state・issuance・ledger_application・pairwise_id・
pending_authz・principal・recovery_flow・tombstone_ledger・webauthn_state はこの経路で呼ばない（関数の単位の差で、同じ表をほかの関数が作る場合はある）。
合成の試行の passkey の鍵（K7）はこの登録簿に足していない。走査は `TASK-509` の別の試験にある（`task-509-secret-store.md` の 9 章）。
呼んでいない schema を走査に足す作業の追跡先（`TASK-N`・Issue）は未定で、起票するかは利用者に確認する。
