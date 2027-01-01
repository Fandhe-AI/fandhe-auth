# TASK-234: passkey の削除（記録）

対象は `TASK-234` の 1/6（#1508）と、`SESS-33`・`SESS-38`・`SESS-45`・`PKEY-26`。2/6 以降もここへ追記する。base は `61a3a545`。
判定と「確定」への変更は人が行う（`ACPT-7`）。この記録はどの行も満たした・確定したとは書かない。spec は ID だけで引く。
spec の原文は計画の段で pin `282746f` を読んだ。実装の段では読み直していない。

## 1. 1/6 で置いたもの

再認証の鮮度を確かめてから `RevocationStore::revoke_credential_with_notice` を 1 回呼ぶ入口（`crates/core/src/passkey_delete.rs`）。

- 共通の鮮度の関門（#1709）は、着手の時点の `origin/main` に無かった。`api_key::session_gate` の `resolve_session`・`check_recent_auth` を呼ぶ。
  変更は可視性の 2 か所だけで、窓の判定は写していない。#1709 と衝突した場合、`session_gate.rs` は #1709 の側を採る。
  - 2026-12-25 追記（上の 2 行は着手の時点の記録）: `origin/main`（`d112a9eb`。#1709）を取り込み、入口は共通の関門 `reauth_gate` の `require_fresh` を直接呼ぶ形にした。
    `session_gate.rs` と `api_key.rs` は `origin/main` の内容で、可視性の変更は戻した。
- 再認証をしていなくても、ログインの `auth_time` が窓の内なら削除は通る。この扱いは `SESS-40`（検討中）による。陽性対照の試験もログインだけのセッションで成功を期待する。
- `keep_session` は `None`（操作中を含む全セッションが失効する）。残す形（`SESS-34`・検討中）は #1511 が入れる。
  - → 追記: 4/6（#1511）で、操作中のセッションを残す形にした（7 章）。
- `PKEY-26` は狭く扱った。削除を契約の失効で表し、成功の後は対象を有効に数えず、拒否の後は有効なまま残ることを模擬で見ただけである。
- 入口・型・module の名前と置き場は仮称（`LIB-15`）。crate 内で、本番の呼び出しは無い。

## 2. 範囲と担当

| 項目 | 担当 |
| --- | --- |
| 削除と失効の原子性の確かめ | #1509（2/6） |
| 通知の記録 | #1510（3/6） |
| 操作中のセッションを残す形（`SESS-34`） | #1511（4/6） |
| 削除した passkey でのログインの拒否 | #1512（5/6）・`TASK-201` |
| 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`） | `TASK-614`・#2248 |
| 専用のエラーの状態コードと文字列（`SESS-45`） | #1710 |
| 5 操作への配線 | #1711 |
| 窓の設定との結線と上限 | `TASK-237` |

## 3. 残り

- 最後の 1 つの削除を拒否しない。本番の経路へつなぐ前に `TASK-614`・#2248 が要る。
- 鮮度の判定から書き込みまでの間にセッションが失効する隙間は塞いでいない（#1711 で扱う想定で、確かめていない）。
- 読み出しの契約は「能動的な認証が無い」を表せず、外部ログインだけで確立したセッションが窓の内で通りうる。#1709 の側の扱い。
  - 2026-12-25 追記（上の行は取り込み前の記録で、今の契約には当たらない）: 読み出しの契約は認証時刻の無しを持ち、共通の関門が拒否する（`IDLK-24`）。
    模擬の保存先で、認証時刻の無い通常スコープのセッションが拒否されることを見た。どの入口が認証時刻の無しを保存するかは確かめていない。
- 拒否の監査の記録は置いていない。種類と担当は未確認で、足す場合は追跡先を確かめて利用者に伺う。

## 4. 流したコマンドと結果

保存先は〔モック〕で、実 DB・実ブラウザの確認ではない。

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 9 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib api_key` | 0 | 158 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test deprovision_call_site_scan` | 0 | 3 passed・0 failed |
| `make lint` | 0 | |
| `make build` | 0 | |
| `make test` | 0 | 6334 passed・0 failed |
| `make check` | 0 | この記録を置いた状態で流した |

変異の確認: 入口の鮮度の確認の呼び出しを一時的に外すと、`passkey_delete` の 9 件のうち 3 件（窓の超過・再認証・窓の不正）が失敗した。元に戻して上の結果を得た。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

2026-12-25 追記（上の表と文は取り込み前の base `61a3a545` の結果。`d112a9eb` を取り込んだ後に流し直した結果は次のとおり）:

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 10 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib api_key` | 0 | 158 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test deprovision_call_site_scan` | 0 | 3 passed・0 failed |
| `make lint` | 0 | |
| `make build` | 0 | |
| `make test` | 0 | 6353 passed・0 failed |
| `make check` | 0 | この追記の前の状態で流した |

変異の確認: 入口の `require_fresh` を一時的に `resolve_session` に替えると、10 件のうち 4 件（窓の超過・再認証・窓の不正・認証時刻の無し）が失敗した。元に戻した。

2026-12-25 追記 2: その後 `origin/main`（`bccfc88a`。#7928）も取り込んだ。衝突は秘密値の型の一覧の 3 文書だけで、両側の行を残した。
取り込み後の `make lint`・`make build`・`make check` は終了コード 0、`make test` は 6354 passed・0 failed（`check` はこの追記を置いた状態で流した）。

## 5. 2/6: 削除と他セッションの失効がそろうことの試験（#1509）

対象は `SESS-33`・`AUDB-47`（関連 `PKEY-26`・`AUDB-28`・`AUDB-30`）。base は `4161da26`。この節もどの行も満たした・確定したとは書かない。

入口の処理は変えていない（module の doc に 1 行足した）。入口の試験 `crates/core/src/passkey_delete/tests/atomicity_tests.rs` を足した。
2 章の「削除と失効の原子性の確かめ」は、次の 2 本の証拠に分ける。一方の合格をもう一方の証拠にしない。

- A（入口は契約の 1 操作だけを呼び、結果をそのまま返す）: 上の core の試験。保存先は〔モック〕で、原子性の証拠ではない。
  - 成功の後、操作中・通常・スコープ未保存・復旧の 4 件が通らず、対象の passkey だけが失効し、他の本人は残る（100 回）。
  - セッションの段の失敗・他の本人と未知の credential の拒否では、両方が残る。応答を失った形は成功と返さない。
  - 陰性対照: 失効を無視する保存先、認証手段だけ・セッションだけが先に確定する保存先を、同じ比較で検知する。
- B（その 1 操作が原子的である）: 既存の契約ケース（`AUDB-47/credential-delete-*`）と PostgreSQL 参照実装の試験を流し直した（下の表）。
  参照実装は試験用で、組込み先の保存先の合格には数えない。

### 流したコマンドと結果

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 18 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test deprovision_call_site_scan` | 0 | 3 passed・0 failed（期待の表は変えていない） |
| `cargo test -p fandhe-auth-db-tests --locked --test principal_scope_fake` | 0 | 30 passed・0 failed |
| `cargo test -p fandhe-auth-adapter-pg --locked --test principal_scope_pg -- --ignored` | 0 | 12 passed・0 failed（Docker の PostgreSQL。`credential_delete_cases_pass_on_postgres`・`credential_delete_writes_in_one_transaction_on_postgres`・`principal_injection_cases_pass_on_postgres`・`sessions_and_credential_injection_leave_no_rows_on_postgres` を含む） |
| `make lint` | 0 | |
| `make build` | 0 | |
| `make test` | 0 | 6367 passed・0 failed・298 ignored |
| `make check` | 0 | この節を置いた状態で流した |

変異の確認: 入口が契約の操作の結果を捨てて `Ok(())` を返す形に一時的に変えると、18 件のうち 7 件が失敗した。元に戻して上の結果を得た。

### 残り

- 入口は crate 内の非公開（`LIB-15` の確認待ち）で、入口を通して実 DB に流す試験は無い。
- 失効に伴う通知の件数は #1510、操作中のセッションを残す形は #1511、削除した passkey でのログインの拒否は #1512、一式の実行とエージェントの登録が対象外であることの明記は #1513。
- 「両方か、どちらも無しか」は契約の操作の中だけを指す。鮮度の判定から書き込みまでの隙間（#1711）は含まない。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

## 6. 3/6: 操作中のセッションを残す形の通知の記録（#1510）

対象は `SESS-33`・`SESS-34`（検討中）（関連 `RVPG-1`・`RVPG-3`・`AUDB-47`・`AUDB-62`）。base は `e65ef25c`。この節もどの行も満たした・確定したとは書かない。

本番コードは変えていない（`revoke_credential_with_notice` の doc の 1 行を追随させた）。契約ケース `AUDB-47/credential-delete-keep-session` を足した（名前は仮称で人の確認待ち）。
認証手段の失効で A のセッション 0 を `keep_session` に渡し、そのセッションと系列は失効も通知も無く、A のもう 1 つのセッションと系列は失効して通知が積まれ、登録・他の本人は変わらず、失効の記録が 1 件であることを見る。
認証手段の一式は 4 件、本人の失効の一式（8/8・#1483）は 21 件から 22 件になった。

条件ごとの扱い:

- 失効した他のセッションの `sid` に通知が積まれる: 契約の操作で確かめた。
- 操作中の `sid` の通知が 0 件: **契約の操作でだけ**確かめた。削除の入口は `keep_session = None` のままで操作中のセッションも失効し、通知も積まれる。入口を通して成り立つのは #1511 の後。
  - → 追記: 4/6（#1511）で、入口は操作中のセッションを `keep_session` に渡すようにした（7 章）。

### 流したコマンドと結果

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test principal_scope_fake` | 0 | 30 passed・0 failed（陰性対照 5 件の追加を含む） |
| `cargo test -p fandhe-auth-minimal-host --locked audb_47` | 0 | 失敗 0（メモリ実装。全体は `make test`） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test principal_scope_pg -- --ignored` | 0 | 12 passed・0 failed（Docker の PostgreSQL） |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 18 passed・0 failed |
| `make db-contract`・`make lint`・`make build` | 0 | |
| `make test` | 0 | 6391 passed・0 failed・301 ignored |
| `make check` | 0 | |

変異の確認: 参照実装の認証手段の失効で、セッションの失効に渡す `keep` を一時的に `NULL` にすると、`credential_delete_cases_pass_on_postgres` が 4 件中 1 件の不合格になった。元に戻して上の結果を得た。

### 限界と残り

- 偽の実装・メモリ実装は〔モック〕、参照実装は〔仮想〕で、組込み先の合格にも `SESS-34`・`AUDB-47` の確定にも数えない（`ACPT-7`）。束はセッション 2 件・各 1 クライアントで、`RVPG-3` の前提より小さい。
- 入口の結線と作成時刻・絶対期限は #1511。
- 未決（決める人は利用者）: ケースの id、系列の通知の数え方。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

## 7. 4/6: 削除で操作中のセッションを残し、期限を変えない（#1511）

対象は `SESS-34`（検討中）（関連 `SESS-33`・`SESS-12`・`AUDB-47`）。base は `c1ea3066`。この節もどの行も満たした・確定したとは書かない。
#1511 の受け入れ条件は期限の行に `SESS-33` を挙げているが、その期待を持つ行は `SESS-34` として引いた。

### 変えたこと

- 入口（`delete_passkey_with_session`）は、関門の照会で得たセッションの ID を `keep_session` に渡す。利用者の入力から残す対象は選べず、切り替えの引数・feature は置かない。
- `SessionHolder` は本人に加えてその ID を持つ（`Debug` は固定のまま）。
- 契約の doc に、残したセッションの作成時刻・絶対期限を変えない義務を足した。
- 契約ケース: `AUDB-47/credential-delete-keep-session` に時刻の一致の確かめを足し、`AUDB-47/credential-delete-revoked-keep`（失効済みの `keep_session` は残さない）を足した。
  認証手段の一式は 5 件、本人の失効の一式は 23 件になった。名前はすべて仮称で人の確認待ち。
  時刻の読み返しは、既存の公開 trait に必須メソッドを足さず、新しい trait `CredentialDeleteSessionTimesReadBack` にした。
- 陰性対照: 残したセッションの作成時刻を変える偽の実装と絶対期限を変える偽の実装は `keep-session` が、失効済みの `keep_session` の系列を残す偽の実装は `revoked-keep` が不合格になる。

### 性質

- 失効の範囲は `keep_session = None` より狭くなる。残すのは関門（通常のスコープ・窓の内の認証）を通ったセッションだけで、復旧セッションとスコープ未保存のセッションは失効する。
- 窓の内はログインの `auth_time` でも通る（`SESS-40`・検討中）ので、窓の内に盗まれたセッションで削除すると、そのセッションが残る。
- 照会から書き込みまでの間に操作中のセッションが失効する、または値が替わると、残す対象に当たらず全セッションが失効しうる（安全側）。

### 流したコマンドと結果

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 22 passed・0 failed（入口を変える前は 5 件が失敗した） |
| `cargo test -p fandhe-auth-core --locked --lib reauth_gate`・`api_key`・`session_value` | 0 | 10・158・112 passed |
| `cargo test -p fandhe-auth-core --locked --test important_operation_gate_scan --test deprovision_call_site_scan` | 0 | 3 passed・4 passed（期待の表は変えていない） |
| `cargo test -p fandhe-auth-db-tests --locked --test principal_scope_fake` | 0 | 30 passed・0 failed |
| `cargo test -p fandhe-auth-minimal-host --locked audb_47` | 0 | 失敗 0（メモリ実装） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test principal_scope_pg -- --ignored` | 0 | 12 passed・0 failed（Docker の PostgreSQL） |
| `make db-contract`・`make lint`・`make build`・`make check` | 0 | |
| `make test` | 0 | 6450 passed・0 failed・306 ignored |
| `cargo semver-checks check-release --release-type minor --baseline-rev <base> -p fandhe-auth-core -p fandhe-auth-db-tests` | 0 | 各 208 pass |

`make api-diff` は `cargo-public-api` が無いので流せていない（終了コード 2）。表の関数の境界の追加を cargo-semver-checks が検出するとは限らないので、上の合格を互換の根拠にしない。

変異の確認（いずれも元に戻した）:

- 入口を `keep_session = None` に戻すと、`passkey_delete` の 22 件のうち 5 件が失敗した。
- 参照実装の認証手段の失効で、残した行の `expires_at_ms` を書き換えると、`credential_delete_cases_pass_on_postgres` が 5 件中 1 件の不合格になった。

### 限界と残り

- core の模擬は作成時刻を持たない。作成時刻が変わらないことの証拠は契約ケースだけで、入口から実 DB まで通した試験は無い。
- 偽の実装・メモリ実装は〔モック〕、参照実装は〔仮想〕で、組込み先の合格にも `SESS-34` の確定にも数えない（`ACPT-7`）。
- 鮮度の判定から書き込みまでの隙間は塞いでいない。
- 削除した passkey でのログインの拒否は #1512、一式の実行とエージェントの登録の明記は #1513、最後の 1 つの削除の拒否は `TASK-614`・#2248。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

## 8. 5/6: 削除した passkey がログインで引けないことの試験（#1512）

対象は `SESS-34`（検討中）の期待の末尾と、そこが指す `PKEY-26`。base は `af5b2c51`。この節もどの行も満たした・確定したとは書かない。
core に login/finish の検証は無いため、確かめたのはログインが credential を引く口（`CredentialStore::list_credentials`）までで、login/finish の拒否そのものは確かめていない。

### 変えたこと

- 契約の表 `deleted_login_cases`（1 件。`PKEY-26/deleted-credential-not-listed`。名前は仮称）を足した。削除の前に引けることを見てから失効させ、削除した credential が引けず、残した credential と他の本人の credential が引けることを見る。`grant_suite` には結線しない。
- 試験専用の偽の実装の一覧が失効済みも返していた（契約の doc と食い違う）ので除くようにした。陰性対照は、返し続ける・印を付けない・残りまで隠すの 3 つで、新しい表が不合格になる。
- 偽の実装・メモリ実装・PostgreSQL 参照実装に流した。失効後の `update_sign_count` の拒否はメモリ実装と参照実装の試験で見た（契約の約束ではなく今の挙動）。本番のコードと公開 API の既存の署名は変えていない。

### 流したコマンドと結果

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test credential_lifecycle_fake --test contract_domains` | 0 | 失敗 0 |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 失敗 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test credential_lifecycle_pg -- --ignored` | 0 | 4 passed・0 failed（Docker の PostgreSQL） |
| `make db-contract`・`make lint`・`make build`・`make check` | 0 | |
| `make test` | 0 | 6465 passed・0 failed・310 ignored |

`make api-diff` は `cargo-public-api` が無いので流せていない（終了コード 2）。

変異の確認（いずれも元に戻した）:

- 参照実装の一覧の文から失効の印の条件を外すと、`deleted_credential_is_not_listed_on_pg` が不合格になった。
- メモリ実装の一覧から失効の条件を外すと、`pkey_26_deleted_credential_not_listed` が段 `after-p` で不合格になった。

### 限界と残り

- 削除済みの判定と検証の最後の確認は #2246・#2247、ログイン途中の削除の競合（`PKEY-38`）は #2250・#2251、E2E は #2252。
- 一式の実行とエージェントの登録の明記は #1513、最後の 1 つの削除の拒否は `TASK-614`・#2248。
- 失効後の `update_sign_count` の拒否を契約の義務にするかは未決（決める人は利用者。`TASK-201`・`TASK-614`）。
- 削除の入口（crate 内）から実 DB の一覧まで通した試験は無い。
- 偽の実装・メモリ実装は〔モック〕、参照実装は〔仮想〕で、組込み先の合格にも確定にも数えない（`ACPT-7`）。
- 提供形の一式（open の PR #7863）が先に入る場合は、認証手段の一式にこの表を足すかの確認が要る。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

## 9. 6/6: 試験一式を流す（#1513）

対象は `SESS-33`・`SESS-34`（`SESS-34` は検討中）（関連 `PKEY-26`・`SESS-38`・`AUDB-47`）。base は `a6d246b8`。この節もどの行も満たした・確定したとは書かない。
変えたのは入口の module の doc の 1 行と本記録だけで、試験・契約・本番の振る舞いは変えていない。

### 流したコマンドと結果

下の `cargo test` は全て `--locked` を付けて流した。

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib passkey_delete` | 0 | 22 passed・0 failed |
| `cargo test -p fandhe-auth-core --lib reauth_gate` | 0 | 14 passed・0 failed |
| `cargo test -p fandhe-auth-core --test deprovision_call_site_scan --test important_operation_gate_scan` | 0 | 3 passed・4 passed |
| `cargo test -p fandhe-auth-db-tests --test principal_scope_fake --test credential_lifecycle_fake --test contract_domains` | 0 | 90 passed・0 failed |
| `cargo test -p fandhe-auth-minimal-host audb_47`・`pkey_26` | 0 | 8・2 passed・0 failed |
| `cargo test -p fandhe-auth-adapter-pg --test principal_scope_pg --test credential_lifecycle_pg -- --ignored` | 0 | 12・4 passed・0 failed（Docker の PostgreSQL） |
| `make db-contract`・`make lint`・`make build` | 0 | |
| `make test` | 0 | 6477 passed・0 failed・311 ignored |
| `make check` | 0 | この節を置いた状態で流した |

`make it-db` の全体は未実行（DB の試験は上の 2 本だけ）。`make api-diff` は流していない（公開 API は変えていない）。

### 操作中のセッションを残す形の確かめ

次は名前ごとに実行と成功（`ok`）を確かめた。

| 見るもの | 試験・ケース | 種類 |
| --- | --- | --- |
| 他の全セッションが失効し、操作中は残る | `a_deletion_ends_every_other_session_of_the_principal` | 〔モック〕 |
| 絶対期限が変わらない | `the_kept_session_expires_at_the_same_time` | 〔モック〕 |
| 値の回転の後は新しい値だけが残る | `a_rotated_session_keeps_only_the_new_value` | 〔モック〕 |
| 操作中まで失効させる保存先の検知（陰性対照） | `a_store_that_ends_the_current_session_is_detected` | 〔モック〕 |
| 削除した credential が引けない | `pkey_26_deleted_credential_not_listed`・`deleted_credential_is_not_listed_on_pg` | 〔モック〕・〔仮想〕 |

契約ケース `AUDB-47/credential-delete-keep-session`（操作中の失効・通知が 0 件、作成時刻・絶対期限が不変）と `AUDB-47/credential-delete-revoked-keep`（失効済みの `keep_session` は残さない）は、
認証手段の表 5 件を流す次の 3 本で実行した: `correct_fake_passes_every_credential_delete_case`（〔モック〕）・`audb_47_credential_delete`（〔モック〕）・`credential_delete_cases_pass_on_postgres`（〔仮想〕）。
偽の実装と参照実装の試験は、実行 5 件・不合格 0 件を試験自身が見る。

### エージェントの登録は対象外

- `TASK-234` では、passkey の削除がエージェントの登録に及ぼす影響を確かめない。要求は `AGCR-41`（検討中）が持ち、追跡先は `TASK-437`（#4215。該当の段は #4220）。`RVPG-4`（検討中）も満たしたとは書かない。
- 契約の doc には登録を変えない義務があり、認証手段の表 5 件は登録の印と通知が変わらないことも見る。ただし保存先の操作の範囲だけで、削除の後の下流での受理や refresh は見ていないので、`AGCR-41` の証拠に数えない。

### 限界と残り

- 入口（crate 内の非公開）から実 DB まで通した試験は無い。
- 鮮度の判定から書き込みまでの隙間は塞いでいない（追跡は #7965。本番の経路へつなぐ前に塞ぐ）。窓の内に盗まれたセッションで削除すると、そのセッションが残る（7 章）。（→ 2027-01-01: 書き込みの時点で操作中のセッションが有効かを見る条件は #7992 で入った。鮮度は見直さない。窓の内に盗まれたセッションが残る点は変わらない）
- 最後の 1 つの削除の拒否は `TASK-614`・#2248。その前に本番の経路へつながない。
- 確かめたのは credential を引く口まで。login/finish の拒否は #2246・#2247、競合は #2250・#2251、E2E は #2252。
- 〔モック〕〔仮想〕の合格は、組込み先の合格にも確定にも数えない（`ACPT-7`）。名前・置き場・ケースの id は仮称（`LIB-15`）。

`security-auditor` の監査は未実施（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

## 10. `TASK-616` 6/8（#868）で変わった点

2026-12-25 追記（上の節は 1/6 の時点の記録）: `delete_passkey_with_session` は `revoke_credential_with_notice` を直接呼ばず、鮮度の確認の後に `ledger_append` の台帳先行の削除を通す（`AUDB-68`。経路の記録は TASK-616 の台帳の記録）。
持ち主の照合は台帳の追記の前に行い、他の本人と未知の credential は同じ拒否で、何も書かない。3 章の「最後の 1 つを拒否しない」残りはそのままで、1 件しか持たない本人の単発の削除と並行の削除については、TASK-616 の台帳の記録にある #2238 も要る。
5 章と 7 章の試験は台帳先行の入口に合わせて引数を直し、他の本人と未知の credential の期待は、保存先の拒否から入口の `Denied`（何も書かない）に変えた。
台帳の再適用の経路では削除とセッションの失効がそろわない（再適用は認証手段の印だけ）。解けるまで入口を外へつながない（#7896）。

2026-12-26 追記（`origin/main` の `4dc14aa8` の取り込み）: 7 章の「操作中のセッションを残す」形を台帳先行の入口に合わせた。残す対象は関門の照会で得たセッションで、台帳の追記の後の契約の操作に `keep_session` として渡す。
7 章の性質のうち、関門から入口の判定までに操作中が失効した場合は、全失効ではなく `Gate(SessionInvalid)` の拒否（何も書かない）になる。判定の後の失効は 7 章のとおり全失効になりうる。失効が増える側だが、決定の向き（拒否する。`D-2026-12-26-1` の (3)(l)）とは違う（#7965）。
記録が付いた削除は失効済みの passkey でも成功するので、同じ passkey を別のセッションから並行に削除すると、後の削除が先の操作中のセッションも失効させる（失効が増える側だが、決定の向きとは違う。`limit_7965_a_removal_from_a_just_revoked_session_still_succeeds` が固定する）。解けるまで入口を外へつながず、結線しない（#7965。下の追記のとおり持ち越し）。（→ 2027-01-01: passkey の削除の書き込みに操作中のセッションの条件が入った〔#7992〕。上の文は記録した時点のもの。今の形は `docs/records/t618-ledger-operations.md` の 2027-01-01 の追記）
残り（#7896・#1582・#2238・#1546）は、2026-12-26 の利用者の一括の答え（`D-2026-12-26-1` の (3)(d)）で受け入れて PR を出すことが認められた。どの行も満たした・確定したとはしない。
4 件が解けるまで台帳の入口は公開も結線もしない（答えが出るまで条件として扱う Claude の案。同 (5)(h)）。本人の状態の遷移の未結線（#1870・#2349・#2692）は受け入れに入らず、答えの記録まで #868 を閉じない（同 (4)(d)・(5)(c)）。

2026-12-26 追記 2（2 回目の一括の答え「推奨で」。`D-2026-12-26-2` の (3)(a)(d)）: #7965 の残りは持ち越して #7992 で塞ぎ、本人の状態の遷移の条件は #1870・#2349・#2692 に引き継いで #868 を閉じる（どちらも緩める向き。行を満たした・確定したとはしない）。詳細は `TASK-616` の書く経路の記録（6/8）の「残り」。（→ 2027-01-01: #7992 で入った）
