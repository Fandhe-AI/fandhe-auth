# TASK-735 (6/6): 外部ログインの結果と本人の引き当ての使い方と全体の確認の記録（#5481）

使い方の本文を `task-735-accepted-login.md` に足すと 1 ファイルの予算（`.claude/rules/context-budget.md`）を超えるので、この文書に分けた。

## 1. 位置づけ

- 対象: `TASK-735`（親 #5475）。行は `PLG-18`・`PLG-19`。
- base は `origin/main` の `e4cbe7337`、spec の pin は `52dc4cc`。実行日は 2026-12-29。`cargo`・`rustc` はどちらも 1.100.0。
- spec は pin の版を読み取りで取り、`PLG-18`・`PLG-19`・`PLG-40`・`IDLK-1`・`IDLK-2`・`IDLK-11` の行と `05-tasks.md` の `TASK-735` を見た（長い追記は一部）。
  `D-2026-12-28-5` は `TASK-735` の扱いの追記を通して見た。
- 型・関数・ファイルの名前は仮称。`PLG-18`・`PLG-19` は検討中のままで、この文書は両行を満たした記録でも確定でもない（`ACPT-7`・`CG-2`）。
- コード例は置かず、実物と試験の場所を示す。
- この段の作成は実装担当が 1 人で行い、別の担当への委譲と `security-auditor` の監査はしていない（手段が無かった。自己確認だけ）。

## 2. 段ごとの対応

| 段 | Issue | PR | 内容 |
| --- | --- | --- | --- |
| 1/6 | #5476 | #7932 | 確認と利用許可を分ける契約の形の下書き |
| 2/6 | #5477 | #7939 | 利用許可を含まない結果の型 |
| 3/6 | #5478 | #8205 | 本人の引き当てと本人なし |
| 4/6 | #5479 | #8219 | 判定の分離の契約テスト |
| 5/6 | #5480 | #8226 | 連結なしの負の試験 |
| 6/6 | #5481 | この段 | 使い方と全体の確認 |

## 3. 先に読むこと

- **利用許可は組込み先の判定で、本体は判定も代行もしない。** 外部ログインの成功を利用許可と読まない。
- `Linked` は連結があることだけを表す。ログインの成立でも、利用許可でもない。
- **停止・無効な本人の拒否は未実装**（#2327・#2328）。入るまで、結果を crate の中でもセッションの確立につなげない。
  拒否は引き当てのときと、セッションを作る操作の中の両方で見る（`IDLK-11`・`LIFE-51`）。
- 本人なしは結果の 1 つで、本人・連結・セッション・最初の passkey の登録の許可を作らない。確かめた外部の識別情報も返さない
  （`D-2026-12-28-5` の (3)(x)(y)。形は #5546 の着手前に改めて伺う）。
- 引き当ての失敗・成否不明は本人なしではなく拒否で、再試行しない。`state` は消費済みのまま。
  本人なしに読み替えると、障害のときに本人の作成へ進みうる。

## 4. 今使えるもの

**結果の型（`AcceptedLogin`・`AcceptedUser`）と完了の入口（`complete_external_login`・`complete_linked_login`）は crate 内で、
本番の呼び出し元が無く、組込み先はまだ呼べない。公開は #8217。**

### 4.1 連結の保存先の実装者

- 鍵（接続 ID・issuer・subject）は完全一致で比べ、正規化しない（`ExternalIdentityKey` の型と、連結の一意性の契約）。引き当ても同じ比較にする。
- `IdentityLinkStore::find_linked_principal` の義務: 読み取りだけで行を変えない。本人の状態で絞らない。成否不明は `StoreError::Unknown`。
- 「状態で絞らない」は Claude の案で、人の確認待ち。この口を直接呼ぶ側は、停止・無効な本人の拒否を自分で先に入れる。
- 流す契約ケース: `fandhe_auth_db_tests::contract::identity_link` の表。状態で絞らないことは `unlink::unlink_cases` の
  `IDLK-11/find-inactive-principal-linked` が見る。完全一致のケースは大文字小文字の違いだけを見る（残りは #8227）。
  2026-12-29 追記（#8227）: 前後の空白・Unicode の表記・長い subject・要素の境界・見えない文字も見るようになった（11 章）。PostgreSQL での確認は #8247。

### 4.2 組込み先

- 本体の管理操作の認可は `HostAuthorizer` で答える（使い方は `docs/records/task-725-host-authorizer.md`）。
- サービスの利用許可は、これとは別に、組込み先の業務の認可で判定する。

### 4.3 Plugin の作者

- 成功で返すのは外部 Identity と認証根拠だけで、所属・権限を結果に載せる欄は無い。型の詳細は `docs/records/task-732-usage.md`。

## 5. crate の中での使い方

置き場は `crates/core/src/external_login/` の `linked_login.rs`・`accepted_login.rs`・`complete.rs`。

- 入口は `complete_linked_login(request, ports, links)`。
  - `CompleteRequest`: コールバックで受けた `state`・結び付けの値・接続 ID・目的・認可コードと、現在の時刻。
  - `CompletePorts`: 完了の検査が使う口と登録簿。接続と Plugin の登録簿は開始と同じものを渡す。
  - `links`: `IdentityLinkStore` の実装。呼ぶのは引き当てだけ。
- 流れる順は、入口の検査、照合の印、印の中で `identity_key` を導く、引き当て。前の段が拒否したら後の口を呼ばない。
  検査の順と限界は `complete.rs` の module の説明を読む。
- 戻り値の `AcceptedLogin` は認証根拠を持ち、`user()` は `AcceptedUser::Linked(本人の内部 ID)` か `NoLinkedUser`。
  2027-01-01 追記（#5571）: `complete_linked_login` の戻り値は crate 内の `ExternalLinkedLogin`（`linked_login.rs`）になった。
  上の `AcceptedLogin` は `login()` で読む。本人がいるときは引き当てた鍵が並び、最初の passkey の許可の再発行の口が
  この型を入力に取る。作るのは `linked_login` の module だけ。ログイン以外の目的の印は `PurposeMismatch`。
- 誤りはどれも `CompleteError` の 1 種類。引き当ての失敗の内部の分類は `DependencyUnavailable`。
- `find_user` を `linked_login` の module の外へ出さない。照合の印が無いと引き当てを呼べない形を保つ（`PLG-40`）。
- 本人 ID・subject・issuer・接続 ID をログや応答に出さない（`IDLK-18`・`SECR-23`）。

## 6. 変えるときの手順

試験が落ちても期待を緩めない。

- 結果の型に欄・列挙子を足すとき: 網羅の分解の試験（`plg_18_result_has_only_user_and_evidence`）、`Debug` の伏せ字の試験、
  `permission_split_contract_tests.rs` の禁止の名前を合わせて直す。
- 引き当ての呼び出しを足すとき: 本番の呼び出し箇所を数える走査（`plg40_lookup_has_one_production_call_site`）がある。
  入口の検査を通らない呼び出しは足さない。
- 許可を表す値への変換、`Default`、直列化は足さない。
- 復旧の入力の型を足すとき: `accepted_login.rs` と `reauth_gate/stale_session_tests/external_recovery_tests.rs` の両方の一覧に足す。
  2027-01-01 追記（#5571）: `linked_login_tests.rs` の `ExternalLinkedLogin` の一覧にも足す。

## 7. 行と試験の対応

試験の所在は、断らない限り `crates/core/src/external_login/`。結果はすべて〔モック〕で、人の確認は無い。

| 行 | 確かめたこと（試験名） | 所在 | 確かめていないこと |
| --- | --- | --- | --- |
| `PLG-18` | 欄と列挙子の網羅（`plg_18_result_has_only_user_and_evidence`・`plg_18_assertion_has_only_identity_and_evidence`） | `accepted_login.rs`・`crates/core/src/external_assertion.rs` | 名前を変えた欄の意味は、人が読んで確かめる |
| `PLG-18` | 許可への変換が無い（`assert_not_impl!`・`plg_18_constructor_takes_no_permission`） | `accepted_login.rs` | 一覧に無い型への変換 |
| `PLG-18` | 保護された操作は組込み先の `Allow` のときだけ（`plg_18_protected_operation_needs_host_authorization`・`plg_18_mutants_deriving_permission_from_login_are_detected`） | `permission_split_contract_tests.rs` | 保護された操作は代替。組込み先はこの契約テストを流せない |
| `PLG-18` | 完了の側に許可の型と所属・権限の名前が無い（`plg_18_login_sources_name_no_permission_or_affiliation`） | 同上 | 走査は字句だけ。別名・マクロ・一覧に無い語は見ない |
| `PLG-19` | 連結なしは本人なしで書き込み 0 回（`plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing`・`plg19_repeated_logins_stay_unlinked`・`plg19_unlinked_oauth_identity_yields_no_linked_user`） | `linked_login_tests.rs` | 本人を作る経路の件数（`TASK-756` の受け持ち） |
| `PLG-19` | 失敗・未応答を本人なしにしない（`plg19_lookup_failure_is_not_no_linked_user`・`plg19_unanswered_lookup_is_not_no_linked_user`） | 同上 | 実物の保存先の障害 |
| `PLG-40` | 入口の拒否では引き当てない（`plg40_rejected_completion_never_looks_up`・`plg40_lookup_has_one_production_call_site`） | 同上 | 無効化と完了の同時実行は、この段の試験では見ない。走査は字句だけ |
| `IDLK-1` | 表記だけ違う行の本人にしない（`plg19_identity_differing_only_in_form_is_not_the_linked_user`） | 同上 | 保存先の側の空白・Unicode の表記（#8227） |
| `IDLK-2` | 連結ありは本人、鍵は 3 要素（`idlk2_linked_identity_yields_the_principal`） | 同上 | 同時の連結の一意性は、この段の対象外 |
| `IDLK-11` | 引き当てが無効な本人も返す（`IDLK-11/find-inactive-principal-linked`） | `crates/db-tests` の `contract/identity_link/unlink.rs` | **`IDLK-11` は未充足**（停止・無効な本人の拒否が無い） |

2026-12-29 追記（#8227）: 表の `IDLK-1` の行の「保存先の側の空白・Unicode の表記」は契約ケースに足した（11 章）。実 DB では未検証。

## 8. `TASK-735` 全体の照合

| spec の成果物 | 証拠の場所 | 人の判定 |
| --- | --- | --- |
| 判定の分離の契約テスト | `permission_split_contract_tests.rs`（4/6） | （空欄。人が記録する） |
| 連結なしの試験 | `linked_login_tests.rs`（3/6・5/6） | （空欄。人が記録する） |

子の Issue が全て閉じても、`TASK-735` を満たしたことにはならない。親 #5475 を閉じるかは利用者が決める。

## 9. 残りと追跡先

| 残り | 追跡先 |
| --- | --- |
| 完了の入口と結果の公開 | #8217 |
| 停止・無効な本人の拒否、本人の状態 | #2327・#2328・#1870 |
| 保存先の側の完全一致（空白・Unicode の表記） | #8227 |
| 本人なしに渡す外部の識別情報の形 | #5546 |
| 外部ログインの成功・失敗の監査への記録 | #5524 |
| 連結の目的の完了、step-up | #5522・#7171 |
| 認証の強さ | #8018 |
| 開始から完了までの通し | #7844 |
| 人のセキュリティレビュー（未実施） | `TASK-83` |

2026-12-29 追記（#8227）: 表の「保存先の側の完全一致」の扱いは 11 章。解除の完全一致も 11 章で見る。残りは実 DB での確認と、長さの上限・ほかの区切り文字の扱い（#8247）。

## 10. 結果（2026-12-29 に新規に実行）

`linked_login.rs` のコメント 1 行を足した後のソースで流した（`CARGO_BUILD_JOBS=3`）。その後に、同じ module の説明へ区切りの空行 1 行を足した（表の結果は足す前のもの）。判定の欄は空ける。CI の結果と人のレビューの代わりにならない。

| コマンド | 終了コード | 件数 | 人の判定 |
| --- | --- | --- | --- |
| `cargo test --locked -p fandhe-auth-core --lib linked_login_tests` | 0 | 合格 9 | |
| `cargo test --locked -p fandhe-auth-core --lib plg_18` | 0 | 合格 8 | |
| `cargo test --locked -p fandhe-auth-core --lib external_login` | 0 | 合格 489 | |
| `cargo test --locked -p fandhe-auth-db-tests --test identity_link_memory --test mutation` | 0 | 合格 60 と 222 | |
| `cargo test --workspace --locked --no-run` | 0 | 警告 0 | |
| `make test`（workspace 全体。上のビルドの後に 1 回で完走） | 0 | 483 組、合格 7984・不合格 0・`ignored` 428 | |
| `make lint` | 0 | 警告 0 | |
| `make check`・`make secret-scan`・`git diff --check` | 0 | 検出 0 件 | |

`ignored` の試験は流していない。`make check`・`make secret-scan`・`git diff --check` は、記録の 2 ファイルを書き終えた後の木で流した。

## 11. 完全一致の追加の確認（#8227。2026-12-29）

判定の欄は置かない。充足の判定は人が行う（`ACPT-7`・`CG-2`）。

### 足した形

- 契約ケース `AUDB-74/exact-match`: 鍵を 42 にした（基準と、大文字小文字を含めて 22 鍵に、20 鍵を足した）。接続 ID・issuer・subject の 1 要素だけを、大文字、末尾の空白、先頭の空白、合成（U+00E9）、分解（e と U+0301）、アクセント無し、全角の 1 文字、U+200B の挿入、U+0001 の挿入に変えた鍵。255 文字で最後の 1 文字だけが違う subject の 2 鍵。接続 ID と issuer、issuer と subject の境界を 1 文字ずらした組（区切り無し・`|`・`:` の 3 通りで 12 鍵）。鍵ごとに、連結の前の引き当てが `None`、連結が `Linked`、全部の連結の後の引き当てが自分の本人。
- 契約ケース `AUDB-74/unlink-exact-match`: 同じ作りの鍵の一覧を使う。基準だけを持つ本人がほかの 41 鍵を解除して `NotLinked`、全部の鍵を別々の本人に連結した後も各本人がほかの鍵を解除して `NotLinked` で、どちらも行と記録が変わらない。さらに、接続 ID の表記だけが違う 10 鍵を持つ本人で、解除が指した 1 件だけを消すことを見る。
- 偽の実装（`crates/db-tests/tests/mutation/identity_link_form_m74.rs`）: 末尾の空白・先頭の空白・合成と分解・アクセントの有無（U+00E9 を e にする）・全角半角・ゼロ幅・制御文字のどれかで 1 要素を畳んで比べる 21 種、subject を 254 文字に切り詰める 1 種、3 要素を区切り無し・`|`・`:` でつなげて比べる 3 種、完全一致の行が無いと畳んで引く 1 種。
- 解除の偽の実装（`identity_link_unlink_m74.rs`）: 解除だけが上の 7 つの畳み方か切り詰めで行を探す 8 種と、表記だけ違う同じ本人の行も一緒に消す 1 種。
- core の試験: 行の側の issuer・接続 ID の表記の違い、届く接続 ID の表記（大文字・末尾の空白・先頭の空白・合成・分解・全角）と届く issuer の表記（経路とホストの大文字・既定のポート・% 符号化）を完了まで流して引き当ての鍵が保つこと、`identity_key()` が 3 要素の表記を保つこと。
- 型が作成の時点で拒否する値は空文字だけで、上の形は 3 要素とも作れた（足せなかった鍵は無い）。

### 結果

偽の実装は、最初に足した 16 種と、監査の後に足した 19 種（引き当て 10・解除 9）の計 35 種。今のソースでは、引き当ての一覧 `ALL` の 26 種と、解除の 9 種（`UNLINK_FOLDS` の 8 種と `REMOVES_SIBLINGS`）に当たる。

| 対象 | 結果 |
| --- | --- |
| 直す前の契約ケースに 16 種を流す | 16 種とも `Undetected`（合格していた） |
| 直した後の契約ケースに 16 種を流す | 16 種とも `AUDB-74/exact-match` だけが不合格 |
| 鍵を足す前の 2 ケースに、足した偽の実装 19 種を流す | 18 種が `Undetected`。区切り無しの連結の 1 種は `Detected`（末尾の空白と次の要素の先頭の空白の鍵の組が、つなげると同じになるため） |
| 鍵を足した後の 2 ケースに、足した偽の実装 19 種を流す | 19 種とも狙いのケースだけが不合格 |
| `cargo test --locked -p fandhe-auth-db-tests`（メモリの保存先を含む） | 合格 1178・不合格 0 |
| `cargo test --locked -p fandhe-auth-minimal-host audb_74`（メモリの代替） | 合格 2・不合格 0 |
| `cargo test --locked -p fandhe-auth-core` | 不合格 0 |
| `make test`（workspace 全体。`CARGO_BUILD_JOBS=3`） | 合格 8032・不合格 0・`ignored` 429（流していない） |
| `make lint`・`make db-contract`・`make audit-ids`・`make check`・`make secret-scan` | 終了コード 0 |

core の検出力は、`linked_login.rs` を一時的に壊して見た（毎回戻した）。OAuth 2.0 の `Expired` を本人なしにする、別の本人を返す、issuer を小文字化・大文字化する、接続 ID を大文字化する、はどれも試験が落ちた。`lookup_failures` の並びから 1 種を抜くと、コンパイルが失敗した。`find_user` で接続 ID だけを小文字化・`trim`・`trim_end`・`trim_start` すると `plg19_arrived_connection_id_keeps_its_form` が落ち、issuer のホストを小文字にする・`:443` を除く・`%74` を復号すると `plg19_arrived_issuer_keeps_its_form` が落ちた。

レビューの指摘の直し（`93f5f91f` に直しを足した作業ツリー。上の表の数はその前のもの）の後は、`cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`make check`、`make secret-scan` が終了コード 0、`cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests` が終了コード 0（合格 5609・不合格 0・`ignored` 1）。

監査の指摘の直し（`e5f6493b` に直しを足した作業ツリー）の後は、`cargo fmt --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`make check`、`make db-contract`、`make secret-scan` が終了コード 0、`cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests` が合格 5619・不合格 0・`ignored` 1、`cargo test --locked -p fandhe-auth-minimal-host` が合格 387・不合格 0・`ignored` 5。`plg19_identity_differing_only_in_form_is_not_the_linked_user` は OIDC と OAuth 2.0 の両方で流す。

### 限界

- **PostgreSQL は未検証。** この repo に `IdentityLinkStore` の PostgreSQL 実装が無く、流す対象が無い（`TASK-794` の連結の保存の記録）。`make it-db` の成功はこのケースの根拠にならない。参照実装を作るか、組込み先の確認にするかは利用者の判断。追跡先は #8247。
- 合格の根拠はメモリの保存先だけ（〔モック〕）。`IDLK-1`・`AUDB-74` の確定にも組込み先の合格にも数えない。
- Unicode は例の文字だけで、正規化の全ての違いは見ない。全角は各要素の `i` の 1 文字だけ。制御文字は U+0001 だけで、NUL は正しい保存先も拒否しうるので使わない。
- 長さの上限を見るのは subject の 255 文字（OpenID Connect Core 1.0 の 2 章の `sub`）だけ。issuer と接続 ID には長さの定めが見当たらないので足しておらず、切り詰めは見えない。subject も 255 文字を超える値は見ない。
- 区切りつきの連結は `|` と `:` だけを見る。ほかの区切り文字でつなげる実装は見えないことがある。
- core の接続 ID と issuer の試験は OIDC の流れだけで、OAuth 2.0 の流れでは表記を変えて流していない。
- core の完了の流れで届く issuer の表記は、`ISSUER`・経路とホストの大文字・既定のポート・% 符号化だけで、`find_user` が issuer だけを `trim`・合成（NFC）・全角半角で畳む、末尾の `/` を除く加工は core の試験では見えない。前後の空白（パス内の空白を含む）・アクセント（合成と分解）・全角を含む issuer は、試した形の全部が、OIDC の試験の接続の準備で issuer から作る discovery の宛先を `OutboundAllowlist::new` が `InvalidDestination` で拒否した。末尾の `/` の issuer は、接続の登録の検査が `DestinationAllowlist`（`NotAllowed`）で拒否した。OAuth 2.0 の `identity_namespace` は英小文字・数字と一部の記号だけを受け付ける。鍵が 3 要素の表記を保つことは `idlk_1_identity_key_keeps_the_form_of_every_element` が見る。
- core の試験が見るのは上に挙げた表記だけで、それらを変えない加工（長さの切り詰めなど）は見えない。
- `security-auditor` の監査（AI による一次監査。安全の確定ではない）は 2 回受けた（対象は `e5f6493b` と `0a6bd2c6`）。2 回目の指摘は文書の文だけで、直した後の再監査はしていない。人のレビュー（`TASK-83`）は未実施。
