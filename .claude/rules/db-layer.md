---
paths:
  - "crates/db-*/**"
  - "**/migrations/**"
description: >
  認証 DB の契約と契約テスト（本体の fandhe-auth-db-contract〔位置は未定〕・-db-tests）を書くときの規約。領域ごとの契約 trait（AUDB-1〜3）、
  契約テストの独立性と変異（AUDB-4・AUDB-6）、時刻の渡し方と列の型（AUDB-16・36）、再試行と成否不明の分類（AUDB-5・28）を定める。
  PostgreSQL の実装・migration・SQL・再試行の実行は組込み先の担当（-db-pg・-db-migrate は作らない）なので、移管された ID は付記で引く。
---

# 認証 DB の契約の規約

正本は `docs/spec/04-behavior/db-contract.md`（AUDB）と `db-deployment.md`（AUDP）。契約テスト項目 `ADB-N` はビヘイビア ID ではない
（04-behavior/README.md の ID 規約 (e)）。crate の区分は `./coding-rust.md`、境界は `./library-boundary.md`。

## 本体の範囲

本体が持つのは、領域ごとの契約 trait と契約テスト（`-db-tests`）まで（DPOL-38 の改訂・LIB-14）。次は組込み先の担当で、この repo では作らない。
作る前に利用者に確かめる。

- PostgreSQL の実装（`-db-pg`）・`fandhe-db` 向けの実装（`-db-fandhe`）・migration の bin（`-db-migrate`）・`Ops`。
- SQL の実装・`$n` のパラメータ・`AssertSqlSafe`（AUDB-43・AUDB-63。移管済み）。段階 1 の crate（契約・契約テスト）に SQL を書かない（AUDB-3）。
  TASK-5 の PostgreSQL の参照実装の置き場は spec に記述が無く、未定。そこに SQL を書くときは、`$n` のパラメータだけにする（要求値は緩めない。`./security.md`）。
- migration の主体・冪等性・チェックサム・排他（AUDP-5・6・17・19・20・21。`TASK-648`〜`TASK-652` も含め移管済み）。
  migration の規則はこの repo の規約に写さない（組込み先が持つ）。
- migration はこの repo に置かない（組込み先の担当。`AUDP` の移管先）。`**/migrations/**` に置かれていたら指摘する。

## DB の選択

- 契約テストの参照実装は PostgreSQL を使う記述が残る（TASK-5。置き場は spec に未記載で、未定）。Docker は開発・検証用だけで、
  TASK-5 は契約テスト用 PostgreSQL の Docker 構成までに絞られた。本番の手順・設定・ビルドに Docker を前提にしない（AUDP-1・AUDP-2。移管済み）。
  接続の資格情報は環境から注入し、repo に入れない（TASK-5。接続設定の雛形に資格情報を含めない）。
- `fandhe-db` への移行の判定は ADB-1〜26 の全てを実測で満たすまで行わない（CG-7・AUDP-24。移管済み）。移行の判定は組込み先の担当で、`-db-fandhe` は作らない。
- 下限として残る本体の行は `AUDP-33`（`db-deployment.md`。検討中。下限は緩めない）。

## 契約 trait

- 契約は領域ごとの意味のある操作（例: 認可コードを一度だけ消費する）にする。汎用の CRUD trait は 0 個（AUDB-1）。
- 契約の置き場の予定（B-store）: core の契約は誰もが使う store だけにし、任意の別 crate だけが使う store（Provider の認可コード・refresh・鍵など、
  passkey 専用の store）の契約 trait と契約テストは、その crate が持つ向き。WebAuthn の state の一度だけの消費と期限（AUDB-9）は、state の共通の形の
  契約テストとして core に残る。`-db-tests` は各 crate の契約テストを feature で集めて流す向き。任意の別 crate を足すまでは今の置き場で扱う
  （`./library-boundary.md` の「2026-12-03 の線引き」）。
- 各操作は原子的な 1 文の条件付き更新か、1 つのトランザクションで完結させる（AUDB-2）。
- 認証の経路では「読んでから書く」明示トランザクションを使わず、条件付き更新で先に消費する（AUDB-35。移管済み。契約の形は AUDB-2）。
- SQL・ロック・SQLSTATE を契約 trait と誤り型に出さない（AUDB-3・DPOL-37。SQLSTATE・ロックを写す DB ごとの実装は組込み先）。
- レート制限の計数は 1 文の UPSERT の加算式で行う。計数を読んでから書かない（AUDB-27）。共有カウンターの保存の実装は組込み先。
  計数の契約と契約テストは組込み先の前段へ出す向き（B-thrt。受け先は対応表の行のとおり）だが、受け先の記録までは本行が有効で、契約テストから外さない
  （`D-2026-12-03-20` の (4)(c)(i)。`./security.md` の「試行の制限」）。
- 監査は業務トランザクションの `ROLLBACK` の後に書き、失敗の監査が巻き戻らないようにする（AUDB-26）。
- 貸出・冪等キー・取りこぼし 0 の契約（AUDB-22）は本体（行内分割）。配送の実行と DB の貸出は組込み先。

## 契約テスト（`-db-tests`）

- 契約テストの本体は PostgreSQL の実装にも `sqlx` にも依存しない（DPOL-37・AUDB-3）。組込み先が `dev-dependencies` で自分の実装に流せる公開 crate とする（LIB-11）。
- 変異を入れた実装を全て検知できること（AUDB-4）。変異スイッチは既定で無効の feature か別 crate（DPOL-31。`./coding-rust.md`）。
- 契約テストを通すために安全条件や期待を緩めない（AUDB-6。同趣旨の `AUDB-69` は移管済み）。通らないときは実装を直すか、利用者に伺う。
- DB の型の往復試験は組込み先（AUDB-36 の行内分割。往復の部分）。メモリの代替アダプターで契約テストを流す（LIB-6）。

## 時刻と列の型

- 時刻は呼び出し側から引数で渡す。DB の現在時刻関数（`now()`・`CURRENT_TIMESTAMP`）を使わない（AUDB-16・AUDB-36。受ける側は `Clock`〔仮称。HOST-1〕）。
- 時刻の列は UTC のミリ秒の整数。`timestamptz`・`TIMESTAMP` を使わない（AUDB-16・AUDB-36）。
- 期限は `now < expires_at` のときだけ有効。境界は「有効・期限切れ・期限切れ」（`exp − 1ms`・`exp`・`exp + 1ms`）で、結果は渡した時刻だけで決まる（AUDB-16）。

## 再試行と成否不明

- 誤りは「再試行で解ける失敗」「契約の結果としての拒否（消費済み・期限切れ等）」「成否不明」を区別する。分類は DB ごとの実装の中（AUDB-5）。
- COMMIT の応答が得られない等の成否不明は、成功ではなく「失敗（成否不明）」を返す。再試行の前に要求 ID で照会し、二重の発行を作らない（AUDB-28）。
- 直列化の失敗・デッドロックで再試行しても、原子性・一度だけを保つ（二重の消費 0 件。巻き戻った中で読んだ値を成功として返さない。AUDB-29。`40001`・`40P01` の対応は組込み先）。
- 一意制約の違反など契約の結果としての拒否は、再試行せず契約の結果（登録済み・消費済み）として返す（AUDB-30）。系列の失効のデッドロック 0 件は AUDB-33（検討中）。
- 再試行の上限・`40P01` の扱い（AUDB-31・32・34。移管済み）は DB の実装側の規則で、ここには写さない。

## 関連 rule

- crate の区分・誤り応答: `./coding-rust.md` / 境界・段階: `./library-boundary.md`
- 秘密値の列の形（ハッシュ・HMAC・KEK）: `./secret-values.md`
- `sqlx` 等の依存の版: `./dependency-policy.md`

2026-12-14 の追記（TASK-587 2/4・#714。上の文は記録した時点のもので、書き換えない）: credential 登録の PostgreSQL 参照実装は、試験専用の `crates/adapter-pg`（仮称。`publish = false`）に置いた。
#714 のコメントの記録による置き場で、承認は確かめていない。名前・置き場は人が確定する。本番の DB 実装と migration は組込み先の担当のまま、契約の本体・trait は sqlx に依存させない（DPOL-37・DPOL-38）。

2026-12-14 の追記（TASK-590 2/4・#733。上の文は記録した時点のもので、書き換えない）: 復旧コードの 1 コード 1 行の保存と消費の PostgreSQL 参照実装も、同じ `crates/adapter-pg` に置いた（`AUDB-12`）。
置き場は #714 の前例を当てた Claude の読みで、#733 では確かめていない。秘密部は鍵なしの SHA-256（`ring`。依存と許可表の辺は利用者の承認済み〔2026-12-14。PR #6741 のコメント〕）だけで保存し、消費は 1 文の条件付き更新。
参照実装の合格は組込み先の合格に数えず、`AUDB-12` の確定の範囲を広げない（ACPT-7）。同時消費・遅延の契約テストは #734・#735、全表の走査は `TASK-505`、復旧の開始の 1 操作は `TASK-621`。

2026-12-14 の追記（TASK-588 2/4・#719。上の文は記録した時点のもので、書き換えない）: WebAuthn の state の PostgreSQL 参照実装も、同じ `crates/adapter-pg`（仮称）に置いた。
置き場は #714 の前例による。#719 についての確認はしていない。参照実装の合格は組込み先の実装の合格に数えず、`AUDB-9` を確定にしない（ACPT-7）。
