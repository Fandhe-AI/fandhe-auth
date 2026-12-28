# TASK-718 送られている項目と後続の段

同じディレクトリの「TASK-718 契約テストの提供形と変異の記録」（本体）の続き。表の「Q」と章の番号は本体を指す。
事実・案・ID だけを書く。案の選択・判定は人が行う（`ACPT-7`）。

## 1/10 `TASK-718` に送られている項目（#5231）

`TASK-718` に送られている項目（`git grep -n "TASK-718" -- docs/records crates scripts Makefile` で取り直した）:

| 項目（出どころ） | 割り当て |
| --- | --- |
| 取得の形と版の識別（`TASK-800` の記録） | Q6 |
| `method-add` の目印（`task-717-addenda.md`・`task-717-summary.md`・`scripts/check-method-addition.sh`・`Makefile`） | Q8・#5437 |
| 宣言していない能力を呼ばないこと（`TASK-717` の Plugin の契約の記録） | #5233・`TASK-745` |
| ポートの契約テストの提供形 P14（`task-777-dpop-ports.md`） | Q1・#5234 |
| `LIFE-4` のケース表の移設（`invitation.rs`・`redeem_tests.rs` の `TODO`）、照会の契約の公開、照合の試験 | #5232 |
| ポートの提供形（`task-721`〜`task-725`・`task-789` の記録、core の契約テストの冒頭の注） | Q1・Q7・#5234 |
| 2 プロセスにまたがる原子性（`task-729-flow-state.md`。`AUDB-15`） | #5232（`TASK-793` と分担） |
| ストレージの提供形（`task-751`・`task-757`・`task-794`・`task-593` の記録、`db-tests` の `lib.rs` の `TODO`） | Q1・#5232 |
| 公開マクロの形（`crates/db-tests/src/runner.rs` の冒頭注） | Q11・#5232 |
| 変異の公開（`task-585`・`task-592`・`task-593`・`task-604`・`task-751`・`task-758`・`task-795`・`task-796`・`task-800` の記録、`tests/mutation/`） | Q7・#5235〜#5236 |

`TASK-718` に送られていないが関わる点: `TASK-800` の記録は、接続の登録の失敗の注入の口を足すか（同 6/6 の「人が確かめる点」。Q10）を人の判断とし、組込み先の手順の寄せ先は `TASK-801` に寄せるかを問う形で残している。

## 1/10 答えと判定

答えの欄は、2026-12-24 の利用者の決定を Claude が転記した（spec の `D-2026-12-24-8` の (3) に記録）。ただし「利用者の決定（2026-12-24。spec への記録はこれから）」と付けた分は、その記録の後の答えである。問いと説明の文は Claude が書いたもので、利用者の発言の逐語ではない。判定の欄は人が記入し、AI は埋めない。（→ 2026-12-28: これからの分は `D-2026-12-24-9` の (3)(a)〜(d) に記録）

| 項目 | 答え（利用者の決定） | 判定 |
| --- | --- | --- |
| Q1 | F1（今の `fandhe-auth-db-tests` に 3 種類とも足す） | |
| Q2 | (a)（問いの文の前提による。Q2 に当てたのは Claude の読み） | |
| Q3 | V1 と V3（V1 は試験の部品、V3 は組込み先の CI の手順として文書で渡す）。利用者の決定（2026-12-24。spec への記録はこれから）: 照らす版は、契約の版・本体の crate の版・Plugin の ID・方式の 4 つ。SAML の確認の記録の版は SAML を扱うときに決める（`D-2026-12-24-8` の (5)(f) が挙げていた「組の表の同一性」は、この 4 つに入っていない） | |
| Q4 | (a)。`PLG-44` の「feature で封じる」はこの形に読み替える。B-store の「store の契約テストを feature で集める」は変えない | |
| Q5 | (c) | |
| Q6 | 未決（#5240 と `TASK-803` の最初の子 #5781 の、着手の早い方の前。`D-2026-12-24-8` の (5)(a)。記録者の案） | |
| Q7 | 出所 (a)・変異 (a) | |
| Q8 | 仮称のまま（名前の確定は未決）。目印の形・置き場は未決（#5437 の着手の前。`D-2026-12-24-8` の (5)(g)。記録者の案） | |
| Q9 | (a)（公開しない crate を 1 つ新設。許可表への追加を含む）。利用者の決定（2026-12-24。spec への記録はこれから）: 許可表の行は、通常の依存が core と secret、試験の依存が db-tests だけ。名前は仮に `fandhe-auth-third-party-host` | |
| Q10 | (b) | |
| Q11 | (a)（契約ごとに全部流す入口。不合格か 0 件なら試験を失敗させる） | |
| Q12 | (a)（登録の口は変えない） | |
| Q13 | 利用者の決定（2026-12-24。spec への記録はこれから）: `secret_provider` の module・型の名前と失敗の種別 4 つは、今の実装のまま公開する | |
| `Clock` の公開の形 | 利用者の決定（2026-12-24。spec への記録はこれから）: 失敗を返さない今の形で公開する | |
| 本番に混ざらないこと（`HOST-2`） | 利用者の決定（2026-12-24。spec への記録はこれから）: 組込み先の CI で、本番のプログラムの依存を `cargo tree`（通常とビルドの依存）で調べ、`fandhe-auth-db-tests` が 0 件であることを確かめる（手順は #5240）。`HOST-2` の固定の乱数は、試験用の crate に分ける形でも満たすと読む。本番のビルドに現れないという期待は変えない | |
| 不合格の Plugin を登録させないこと（`PLG-44` の期待 (3)・`PLG-42`） | 利用者の決定（2026-12-24。spec への記録はこれから）: 本体の側では、模擬の組込み先で、試験に落ちた Plugin が登録に進まない（0 件）ことを確かめる。本物の組込み先の登録で拒むことは、組込み先の運用の試験で確かめる。`PLG-42` の「登録の検査を通したものだけを受ける」のうち、契約テストの分は「組込み先が試験のビルドで通したもの」と読む | |
| 7 章の手順の下書き | | |

示した代償:

- 本番の登録は、不合格・未実行の Plugin を機械では止められない（Q1・Q12）。`PLG-44` の期待 (3) を機械だけでは守れず、組込み先の手順に頼るので、緩める向きを含む（`D-2026-12-24-8` の (6)。記録者の読み）。
- 流す実装のすり替えは型で防げない（Q5・Q11）。
- V3 は、組込み先が CI に入れなければ効かない（Q3）。
- 接続の登録の失敗の注入（`TASK-800` の記録の E4）は、公開の契約テストで確かめられない（Q10）。緩める向きを含む（`D-2026-12-24-8` の (6)。記録者の読み）。
- `PLG-44` の「feature で封じる」を crate に分ける形に読み替えることは、緩める向きを含む（`D-2026-12-24-8` の (6)。記録者の読み）。
- 名前は DB なのに、Plugin の試験も入る（Q1）。
- 公開の API の破壊的変更になる。まだ公開前である（Q5・Q11）。
- 模擬の部品を二重に持つ（Q7 の出所）。
- 組込み先は、試験が空でないことを自分では確かめられない（Q7 の変異）。
- 維持する crate が 1 つ増える（Q9）。
- 時刻が取れないことを型で伝えられない（`Clock`）。
- 名前を後で変えると、公開の API の破壊的変更になる（Q13）。
- Plugin 自身の crate の版は記述子に無く、V3 に頼る（Q3）。
- `plugin-oidc` を使う組込み先の形は、第三者役の crate では確かめられない（Q9）。
- `PLG-42` の読みは、守る場所を組込み先に寄せるので、緩める向きを含む。
- `fandhe-auth-db-tests` は公開する crate なので、組込み先の依存のどれかが通常の依存に入れると、報告を作る関数や固定の乱数が本番に入りうる。
- `HOST-2` の読みは、手段を緩める向きを含む。`cargo tree` の確かめは、組込み先が CI に入れなければ効かない。

Claude の読み（決定ではない）: 照らす 4 つに「組の表の同一性」は入っていない。契約テストの crate と core は版を完全に固定して揃えるので、本体の crate の版の照合に含まれると読む。

## 1/10 検証の記録

2026-12-24 に、`cdc7d158` を取り込んだ隔離 worktree で実行した（終了コード）。

| コマンド | 終了コード | 流した時点 |
| --- | --- | --- |
| `cargo tree -p fandhe-auth-db-tests -e normal,build --locked` | 0（workspace の crate は core と secret だけ） | `cdc7d158` を取り込んだ後、ファイルを分ける前の版 |
| `make crate-deps` | 0 | `cdc7d158` を取り込んだ後、ファイルを分ける前の版 |
| `make check` | 0 | この表を書く前の版 |
| `make secret-scan` | 0 | この表を書く前の版 |
| `git diff --cached --check` | 0 | この表を書く前の版 |

## 2/10 ストレージ契約の契約テストの提供形（#5232）

事実と残りだけを書く。結果は同じプロセスの〔仮想〕〔モック〕で、`LIB-11`・`LIB-12`・`AUDB-6` を確定にしない。判定の欄は人が記入し、AI は埋めない（`ACPT-7`）。

- 入口は `fandhe_auth_db_tests::suite`（関数。仮称）。表の一覧は `suite::TABLES`、ケースが 0 件で流さない表は `suite::EMPTY_TABLES`（`audit`・`rate_limit`・`revocation`・`session`・`token` の `cases`）。足し忘れは `tests/suite_entries.rs` が照合する。
- 任意の表の実行結果は `runner::TableRun`、契約の報告は `suite::Report`。どちらも欄は非公開。
- 第三者役の crate は `crates/third-party-host`（仮称。`publish = false`）。`external`・`principal`・`webauthn_state` を流す。取得の形は #7818 の利用者の決定（2026-12-25）で、crates.io から取得し、版の番号と `Cargo.lock` の checksum で見分ける。公開した版はまだ無いので、ここでは path の依存でしか確かめていない。`plugin-oidc` を使う形は確かめられない。
- 走査の表の追加: `crates/core/tests/pairwise_id_exit_scan.rs` の E1・E6 に、入口の `db-tests/src/suite/pairwise_id.rs` を足した（値も鍵も返さない。E2〜E5 は変えていない）。確認は下の「利用者の確認」。
- 走査・区分の表への第三者役（`third-party-host`）の追加。区分は Claude の案で、確認は下の「利用者の確認」。
  - `scripts/check-core-calls.sh` の `MEMBER_CLASS` に `outside-gate`。表の注は「足すのは人が分類を確かめてから」で、確かめた記録は下の「利用者の確認」。
  - `scripts/check-db-deps.sh` の `dpol7_class` に `out`、照合の表に `storage-impl` の行。
  - `scripts/check-sign-deps.sh` の `sign62_class` に `out`。
  - 試験専用の一覧: `scripts/check-audit-ids.sh`・`check-crypto-primitives.sh`・`check-ops-impl.sh`・`check-principal-exits.sh`・`check-safe-html.sh`・`check-set-cookie.sh`・`check-test-paths.sh` の `TEST_ONLY_DIRS`、`check-openssl-vendored.sh` の `TEST_ONLY_PKGS`、`scripts/hooks/test-hooks-23.sh` の `tp_test`、`prod_build_scan.rs`・`prod_feature_scan.rs` の `TEST_ONLY`、`dpol14_pem_form.rs` の `TEST_ONLY_DIRS`。
  - `scripts/check-crate-deps.sh` の許可表の行は `D-2026-12-24-9` で答えが出ていて、この確認待ちに含めない（名前は仮）。
- 公開 API の区分の対応表 `scripts/lib-api-classes.txt` に `db-tests|suite|contract-test`（行末は「要確認」）を足した。`runner` の行と同じ区分にした Claude の案で、下の確認の 3 点には含まれない（人の確定待ち。`ACPT-7`）。

### 利用者の確認

- 正は PR #7863 の利用者の確認コメント（issuecomment-8080771414。2026-12-26 01:01 UTC）で、中身はここに書き写さない。文面の下書きは Claude、利用者が自分でコマンドを実行して投稿した。
- 対象は、第三者役の走査・区分の表への分類、`pairwise_id_exit_scan.rs` の E1・E6 への追加、この PR の中の版の上げの 3 点。
- コメントの本文に書かれた日付（UTC 2026-12-25）は、投稿の時刻（2026-12-26 01:01:10 UTC）と 1 日ずれている。コメントの文は変えていない。

### 入口ごとの実行

表の数と件数は、全部の trait を持つ空の型で流した値（`tests/unit_suite/mod.rs`。全て不合格になる対照で、充足の根拠ではない）。「流した実装」は入口が不合格 0 で通った実装。

| 契約 | 表 | 件数 | 入口が通った実装 | 判定 |
| --- | --- | --- | --- | --- |
| `audit` | 5 | 10 | 無し（未実施。表ごとの既存の試験はある） | |
| `auth_code` | 6 | 17 | `MemoryStore` | |
| `credential` | 4 | 4 | `credential_lifecycle_fake` の偽の実装 | |
| `device_request` | 2 | 8 | `MemoryStore` | |
| `enrollment` | 3 | 18 | `enrollment_memory` のメモリ実装 | |
| `external` | 1 | 6 | `MemoryStore`・第三者役 | |
| `identity_link` | 6 | 30 | `identity_link_memory` のメモリ実装 | |
| `invitation` | 7 | 38 | `MemoryStore` | |
| `issuance` | 2 | 9 | `MemoryStore` | |
| `ledger_application` | 1 | 3 | `ledger_fake` の偽の実装 | |
| `pairwise_id` | 3 | 5 | `pairwise_id_fake` の偽の実装 | |
| `pending_authz` | 1 | 5 | `MemoryStore` | |
| `principal` | 2 | 16 | `principal_profile_fake` の偽の実装・`MemoryStore`・第三者役 | |
| `recovery_code` | 4 | 12 | `MemoryStore` | |
| `recovery_flow` | 5 | 15 | `recovery_flow_fake` の偽の実装 | |
| `revocation` | 7 | 27 | `MemoryStore` | |
| `session` | 18 | 67 | `MemoryStore` を包んだ `Unscoped` | |
| `signing_key` | 1 | 3 | `MemoryStore` | |
| `token` | 10 | 22 | `MemoryStore` | |
| `tombstone_ledger` | 1 | 4 | `ledger_fake` の偽の実装 | |
| `type_roundtrip` | 1 | 4 | `type_roundtrip_frame` の偽の実装 | |
| `webauthn_state` | 2 | 5 | `MemoryStore`・第三者役 | |

### 見ない範囲と残り

- 表でない枠（`consume_once`・`expiry_boundary`・`token::concurrent`・`pairwise_id::race`・outbox の送信者の枠）は入口に入らない。
- 複数プロセスにまたがる原子性（`AUDB-15`）は見ない（`TASK-793` と分担）。流す実装が本番の実装と同じことは型で防げない。
- 組込み先の依存のどれかが通常の依存で `db-tests` を取ると本番に入りうる（確かめる手順の文書は #5240）。
- `SessionExpirySeed` の置くセッションの前提は表で違う。`session` の再認証の表はスコープ未保存を、`auth_code`・`token` の表は置いたままで交換・回転が通ることを前提にする（契約ごとに別の包みの型を渡してよい）。`session` の入口は、スコープ未保存で置く包み `Unscoped` で全部の表を流している。
- `session`・`token`: `crates/minimal-host/src/memory_store/` の `contract_session_suite_tests.rs` の `session` と `contract_suite_tests.rs` の `token` が入口を流し、不合格 0・0 件の表なし（#8009。〔モック〕。確定に数えない）。
- 受け入れ条件「メモリ実装で通る」のうち `audit` の入口は、流す恒久の試験が無い。
  - `audit`: `MemoryStore` の監査の追記は未実装（常に誤り）で、読み返し・改変・業務の単位・写しの trait も無い。db-tests の試験用の実装は表ごとに分かれ、5 表を 1 つで満たすものは無い。追跡先は親 #5230（`TASK-718`）。
- `principal` の拒否・上書き・記録・role は表 `contract::principal::profile::profile_cases`（13 件）で見る。`contract::principal::cases` は `TASK-253` 1/4（#1733）で 3 件になった（#8002。条件の組・見ない範囲・検証の記録は `t718-principal.md`）。拒否の分類と記録の種別は未決で、変われば期待も直す。
- `TombstoneLedger`・`LedgerApplicationStore` の入口は `suite::tombstone_ledger`（1 表 4 件）・`suite::ledger_application`（1 表 3 件）にある。見ない範囲は `suite` の文書と #1546（`TASK-617`）。
  - 追記（`TASK-618` 2/8）: 後者は 8 件。
  - 3/8: 5・9 件。
  - 追記（`TASK-618` #8145）: 後者は 14 件（`task-618-ledger-mark.md`）。
- 1/10 で #5232 に割り当てた「照会の契約の公開、照合の試験」のうち、照合の試験は `t718-replay.md` のとおり足した。招待の照会の口の公開はしていない（`crates/core/src/invitation.rs` の `TODO(TASK-584)` の人の判断待ち）。追跡先は親 #5230。
- 追記（#7982・`D-2026-12-27-1` の (3)(f)。上の文は記録した時点のもの）: 照会の操作 `InvitationStore::find_invitation` と表 `contract::invitation::lookup`（5 件）を足した。上の表の `invitation` は実数（5 表 29 件）に直した。`LIFE-4` のケース表の移設の残りは、上の追跡のまま。
- 追記（#1725・`TASK-245` 2/8。上の文は記録した時点のもの）: 表 `contract::invitation::issue::issue_contact_cases`（4 件）を足した。上の表の `invitation` は実数（6 表 33 件）に直した。
- `MemoryStore` の残りの未実装の操作（監査の追記など）、core の非公開の保存の口（外部ログインの進行中の状態・`api_key`）の公開と表の移設、`LIFE-4` のケース表の移設（`TASK-584` の判断待ち）は残る。追跡先は親 #5230。
- 入口が合格しても確かめられていないもの（見つけた分で、全部ではない。`suite` の文書にも書いた）。上の台帳のほかに次がある（招待の再送の照合で見ないものは `t718-replay.md`）。
  - #8007 の分（`recovery_code`・`auth_code`・`webauthn_state` の拒否）はケースを足した。件数と見ていない範囲は [`task-718-rejection-cases.md`](./task-718-rejection-cases.md)。
  - #8008: `recovery_flow` の別の本人・復旧でないスコープのセッションでの完了の拒否。初回の招待の表（`invitation::cases`）の本人 ID・credential ID・連絡先・`state` の重複での全体の巻き戻し（`AUDB-15`）。`insert_session`・`assign_session_scope` の記録を同じ単位で書くこと（`HOST-11`・`HOST-12`）。
    - 追記（上は記録した時点の文）: 3 点のケースを足した（`recovery_flow::session_condition_cases` 2 件、`invitation::cases` の `AUDB-15/redeem-duplicate-rolls-back`、`session::session_write_record_cases` 3 件。名前は仮称で人の確認待ち）。模擬の違反する実装で不合格になること、`MemoryStore` と PostgreSQL 参照実装（`--ignored` の該当する試験）で通ることを流した（〔仮想〕〔モック〕。行の充足・確定ではない。`ACPT-7`）。記録の書き込みの失敗は `SessionRecordFailure` を実装者が正しくつなぐことが前提で、型では防げない。
    - 追記（#8083。上は記録した時点の文）: `HOST-12/insert-bad-kinds` を足して 4 件にした（〔仮想〕〔モック〕）。参照実装の `insert_session` は修正前に不合格、修正後に合格。`revoke_session` と `RevocationStore` の失効 6 操作（本人の個別失効を含む）は、`Revocation` の無い記録を参照実装で拒むが、契約ケースは無い（残り。親 #5230）。`revoke_sessions_by_connection` の参照実装は常に `Unknown`（未実装。#5592）。未決: `assign_session_scope`（`Issuance` は参照実装の仮置き）・`record_session_reauthentication`・復旧の開始と完了の記録の種別。`make build`・`lint`・`test`・`check` と PG の関係する試験（`--ignored`）は終了コード 0、`cargo-public-api` は未導入で `make api-diff` は未実施。
    - 流したもの: `make test`・`make lint`・`make check`、`cargo test -p fandhe-auth-adapter-pg --test <recovery_flow_contract_pg|invitation_contract_pg|session_contract_pg|session_insert_pg|serializable_tables_pg> -- --ignored`（いずれも終了コード 0 の回を確認）。
- 公開 API の破壊的変更（`runner::Report` の改名と `TableRun`・`CaseOutcome` の欄の非公開）のため、この PR で workspace の版を 0.0.2 から 0.0.3 に上げた（`docs/records/task-717-version-bump.md`。確認は上の「利用者の確認」）。版を上げた crate の `api-diff` は走る検査が 0 件で、互換を示さない。

### 検証の記録（2/10）

`9d48e501` の上に置いた隔離 worktree で実行した。

| コマンド | 結果 |
| --- | --- |
| `make build`・`make lint`・`make test` | 終了コード 0（`make test` は Review の指摘の修正の後に流し直して 6051 件合格・不合格 0・`#[ignore]` 276 件） |
| `make check`・`make test-hooks`（4408 件合格）・`make secret-scan` | 終了コード 0 |
| `make crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`crypto-scan`・`sign-deps`・`db-deps`・`audit-ids` | 終了コード 0（`no-vendored` も 0。`9d48e501` を取り込む前） |
| `make html-scan` | make の終了コード 2（script は 1 = 違反あり。CI の結線は #5802）。`origin/main`（`38a034fc`）の取り込み後は違反 261。取り込み前にこの変更で増えていた `tests/suite_entries.rs` の 2 件は、書き方を変えて無くした |
| 照合の負の確認（`suite` の一覧から表を 1 つ一時的に外す） | `tests/suite_entries.rs` の照合が失敗した（確認の後に戻した） |
| 許可表の負の確認（第三者役の通常の依存に `db-tests` を一時的に置く） | `make crate-deps` が 1（確認の後に戻した） |
| `cargo tree -p fandhe-auth-third-party-host -e normal,build --target all` | `fandhe-auth-db-tests` 0 件 |
| `cargo semver-checks --release-type minor -p fandhe-auth-db-tests --baseline-rev d2fa54fd` | 終了コード 100。不合格 3 件（`runner::Report` の削除、`CaseOutcome` の `id`・`failure` の非公開化）で、意図した変更 |
| `make api-diff` | 未検証（`cargo-public-api` が無い） |
| adapter-pg の変えた試験ファイル 16 本の `#[ignore]` の試験（Docker） | 全て合格（`9d48e501` の上） |
| `make it-db` の全体 | 未検証（10 分で打ち切り。打ち切りまで不合格 0） |

`origin/main`（`38a034fc`）を取り込んだ後の流し直し: `make lint`・`check`・`test`（6072 件合格・不合格 0・`#[ignore]` 276 件）・`test-hooks`（4408 件合格）・`ops-impl`・`pid-exits`・`crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`audit-ids`・`secret-scan` は終了コード 0。`ops-impl`・`pid-exits` の `TEST_ONLY_DIRS` には `third-party-host` を足した。Docker を使う試験は、取り込み後には流していない。

`origin/main`（`3bd5f72a`）を取り込み、第三者役の本人の拒否条件を直した後の流し直し: `make build`・`lint`・`test`（6097 件合格・不合格 0・`#[ignore]` 278 件）・`check`・`test-hooks`（4408 件合格）・`secret-scan`・`crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`crypto-scan`・`sign-deps`・`db-deps`・`audit-ids`・`no-vendored`・`ops-impl`・`pid-exits` は終了コード 0。`make html-scan` は時間の上限（280 秒）で打ち切り、未検証。`api-diff`・`semver-checks`・Docker を使う試験は流していない。

`origin/main`（`3b944f6c`。版 0.0.2）を取り込んだ後。head は `0b197e5f` と取り込みの作業中の差分（コミット前）、base は `3b944f6c`。

| コマンド | 版 | 結果 |
| --- | --- | --- |
| `make api-diff`（`API_BASELINE_REV=3b944f6c`） | 0.0.2 | script の終了コード 1。不合格は `db-tests` だけ（`struct_missing`・`struct_pub_field_missing`・`struct_pub_field_now_doc_hidden`・署名の変化 `run_cases`・`run_all`） |
| `cargo semver-checks --release-type minor --baseline-rev 3b944f6c`（5 crate） | 0.0.2 と 0.0.3 | `db-tests` は 100（不合格 3 件。`runner::Report` の削除、`CaseOutcome` の `id`・`failure`）。`core`・`secret`・`client`・`plugin-oidc` は 0。版を上げる前後で項目は同じ |
| `make api-diff` | 0.0.3 | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は上の `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `make lint`・`make test`（6628 件合格・不合格 0・`#[ignore]` 316 件） | 0.0.3 | 終了コード 0 |
| `make lib-api` | 0.0.3 | 対応表に `suite` の行を足す前は 1（区分の無い項目 49 件、全部 `suite`）。足した後は 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make test-hooks`（4454 件合格・不合格 0） | 0.0.3 | 終了コード 0 |
| Docker を使う試験 | — | 流していない（型の確認とビルドだけ） |

続けて `origin/main`（`fa90c0ff`。版 0.0.2）を取り込んだ後。head は `1d7ba459` と取り込みの作業中の差分（コミット前）、base は `fa90c0ff`。main で増えたのは `own_revoke` のケース 1 件で、新しい表は無い。`src/contract/` のケース表は 78 個のまま（入口が流す 73 個と `EMPTY_TABLES` の 5 個）。上の「入口ごとの実行」の `session` の件数は 55 に直した（実測）。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6709 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api`・`make test-hooks`（4460 件合格・不合格 0） | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=fa90c0ff`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev fa90c0ff` | `db-tests` は 100（不合格 3 件。前の節と同じ項目）。`core`・`client` は 0 |
| Docker を使う試験 | 流していない |

続けて `origin/main`（`3ad28889`。版 0.0.2）を取り込み、監査の指摘を直した後。head は `b8a730af` と取り込み・修正の作業中の差分（コミット前）、base は `3ad28889`。直したのは `suite` の文書の「確かめていない範囲」、入口の説明、`runner::TableRun` の `#[must_use]`、この記録の残り、秘密値の型の一覧の分割。main は `db-tests` と保存先の契約を変えていないので、表の数と件数は上と同じ。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6722 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api` | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=3ad28889`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev 3ad28889` | `db-tests` は 100（不合格 3 件。前の節と同じ項目で、`#[must_use]` の追加で増えない）。`core`・`client`・`plugin-oidc` は 0 |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p fandhe-auth-db-tests --no-deps` | 101。誤りは `src/contract/` の既存の文書のリンクだけで、`suite.rs`・`runner.rs` には無い |
| `make test-hooks` | main の取り込み分のほかに `scripts/` を直していないので流していない |
| Docker を使う試験 | 流していない |

続けて再監査の指摘を直した後（base は同じ `3ad28889`）。直したのは `suite` の module の文書とこの記録だけで、ケースは足していない。上の表の全体の試験（`make test`）と差分検査は、この文書の直しの前の木の結果である。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`cargo test --locked -p fandhe-auth-db-tests`（800 件合格・不合格 0・`#[ignore]` 0 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan` | 終了コード 0 |

続けて `origin/main`（`c2b56a01`。版 0.0.2）を取り込んだ後の、取り込み中の木の結果。head は `d204fdd6` と取り込みの作業中の差分、base は `c2b56a01`。main に入った設定項目の走査（#8011）に合わせて、`TASK-726` の設定項目の被覆の記録にある crate の割り当てに `third-party-host`（対象外）を足し、試験の冒頭のコメントに `backend` を足した。`scripts/` は変わっていない。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6759 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api` | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=c2b56a01`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev c2b56a01` | `db-tests` は 100（不合格 3 件。前の節と同じ項目）。`core`・`client`・`plugin-oidc`・`secret` は 0 |

#8009 で `session`・`token` の入口の試験を足した後（base は `b99fbb072`）。`session` は 15 表 55 件、`token` は 10 表 22 件で、どちらも不合格 0（実測。〔モック〕）。

## 3/10 Plugin の契約テストの提供形（#5233）

記録は `t718-plugin-suite.md`。

## 4/10 依存ポートの契約テストの提供形（#5234）

`t718-port-suite`

## 5/10 契約を壊す変異の一覧（#5235）

未記入。

## 6/10 ストレージ契約の変異（#5236）

未記入。

## 7/10 Plugin の契約の変異（#5237）

未記入。

## 8/10 依存ポートの変異（#5238）

未記入。

## 9/10 検知できなかった変異の扱い（#5239）

未記入。

## 10/10 使い方の文書と全体の実行（#5240）

未記入。
