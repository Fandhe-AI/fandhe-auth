# TASK-510: DB のダンプとバックアップの秘密値の走査の記録

`TASK-510` の記録の置き場。本文は spec を ID で引き、写さない（`SECR-6`。関連 `SECR-23`・`AAUD-30`・`AAUD-31`）。

この記録は参照実装での〔仮想〕の結果で、`SECR-6` の確定でも組込み先の確認の代わりでもない（`ACPT-7`・`CG-2`）。
走査の実行は組込み先へ移る予定が付いているが、受け先の確認が記録されるまで今の行が有効（`D-2026-12-03-20` の (4)(c)(i)）。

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
