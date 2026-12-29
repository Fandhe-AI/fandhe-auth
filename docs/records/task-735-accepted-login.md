# TASK-735 外部 Identity の確認と利用許可の分離の記録

`TASK-735`（親 Issue #5475）の記録の置き場。対象のビヘイビアは `PLG-18`・`PLG-19`（どちらも Must・検討中。置き場は core）。
2/6〜6/6 はここへ節を足す。

下書き（〔提案〕）であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。名前は全て仮称。
この文書があることで両行を満たしたとは読まず、ステータスも変えない。

- 基準: `docs/spec` の pin `282746f`、コードは `origin/main` の `d112a9eb`（2026-12-25 に読んだ）。spec は写さず ID で引く。

## 1/6 確認と利用許可を分ける契約の形の下書き（#5476）

### 1. 判定の一覧

外部ログインの Plugin の成功で確かめられるのは、外部 Identity が本物であることだけである。次の判定はそれぞれ別のもの。

| 判定 | 誰が | 結果が意味すること | 意味しないこと | 根拠・受け先 |
| --- | --- | --- | --- | --- |
| 外部 Identity の確認 | Plugin が検証し、本体が照合 | 固定した接続の外部 Identity が本物 | 自社の本人がいること、利用許可 | `PLG-11`・`PLG-12`・`PLG-18` |
| 本人の引き当て | 本体（連結の契約） | 連結された本人がいる／いない | 利用許可 | `PLG-19`・`IDLK-2` |
| 本人の作成の許可（JIT） | 組込み先が判断 | 本人を 1 件作ってよい | サービスの利用許可 | `IDLK-13`・`TASK-756` |
| 利用許可（所属・権限・組織・サービスの利用） | 組込み先（対象サービスを含む）だけ | 業務の認可 | — | `PLG-18` |
| 本体の管理操作の認可 | 組込み先が `HostAuthorizer` で答える | その管理操作の次の判定へ進める | ログインの成否、人の承認 | `HOST-14`〜`HOST-16` |

**利用許可は組込み先の判定であり、本体は判定も代行もしない。外部ログインの成功を利用許可と読まない。**

- `JitDecision`（仮称。未実装）の許可は、本人の作成の可否で、サービスの利用許可ではない。
- `HostAuthorizer` が返す `Allow` は、問われた管理操作への答えである。`AdminAction` には権限を問う列挙子
  （`DelegateApiKeyScope`）もあるが、ログインした本人がサービスを利用してよいかを表す列挙子は無い。
  完了の側は `HostAuthorizer` を呼ばない形を案とする（3 章の規則 2）。

### 2. 結果の型の形（仮称 `AcceptedLogin`）

閉じた 2 つの場合だけを持つ。

| 場合 | 持つもの |
| --- | --- |
| 連結された本人がいる | 本人の内部 ID、認証根拠 |
| 本人なし（仮称 `NoLinkedUser`） | 認証根拠 |

持たせない欄:

- 所属・権限・組織・ロール・サービスの利用権限の欄。
- 「許可済み」を表す真偽値。
- 何でも入る汎用の属性の入れ物（上の欄の抜け道になる。書き手の案）。

Plugin が返す `ExternalAssertion`（`crates/core/src/external_assertion.rs`）にも同じ禁止を当てる。今の欄は次の 4 つで、
所属・権限・組織・サービスの利用権限の欄は 0 件（目視。走査の試験は 2/6・4/6）。

| 欄 | 型 |
| --- | --- |
| 接続 ID | `ConnectionId` |
| issuer または名前空間 | `AssertionIssuer` |
| 外部の subject | `ExternalSubject` |
| 認証根拠（今は種別だけ） | `AuthEvidence` |

同じファイルに `TASK-756` で属性を足す `TODO` がある。足すときも、所属・権限を表す claim は欄にしない。

### 3. 契約の規則

| 番号 | 規則 | 根拠 | 受け持つ段 |
| --- | --- | --- | --- |
| 1 | 外部ログインの成功から利用許可を導く口を作らない（`Decision`・`HostAuthorized` や `bool` への変換、`is_allowed` の類を置かない） | `PLG-18`（口の形は書き手の案） | 2/6・4/6 |
| 2 | 完了の側は利用許可を入力に取らず、`HostAuthorizer` も呼ばない | 書き手の案 | 2/6・3/6 |
| 3 | 保護された操作は、ログインの結果とは別に、組込み先の認可を通す | `PLG-18` | 4/6 |
| 4 | 連結が無く、招待の受諾・JIT の入力も無いときは本人なしを返すだけで、本人・連結・セッション・最初の passkey の登録の許可を作らない | `PLG-19`・`IDLK-22` | 3/6・5/6 |
| 5 | 引き当ての失敗・成否不明は本人なしに畳まず、誤りとして拒否する。畳むと障害時に本人の作成へ進みうる | 書き手の案。`find_linked_principal` の doc は成否不明を `StoreError::Unknown` とする（関連 `AUDB-28`） | 3/6・5/6 |
| 6 | 引き当ての入力は、完了の入口（#7168。未実装）の検査を通った検証済みの結果だけにする | 書き手の案（関連 `PLG-40`） | 3/6 |
| 7 | 結果の型に `Default`・`Deserialize`・文字列からの変換を持たせず、`Debug` に本人 ID・subject・issuer・接続 ID を出さない | `IDLK-18`・`SECR-23`・`CLM-42`（形は `ExternalAssertion` に合わせる案） | 2/6 |

### 4. `PLG-18` との対応

| `PLG-18` の要点（要約） | この文書 | 試験する段 |
| --- | --- | --- |
| 確認と利用許可は別の判定 | 1 章、規則 2・3 | 4/6 |
| 結果の型は本人（または本人なし）と認証根拠に絞る | 2 章 | 2/6・4/6 |
| 型の欄を走査し、所属・権限などの欄が 0 件 | 2 章 | 2/6・4/6 |
| 利用許可の無い本人は、ログインに成功しても保護された操作を使えない | 規則 1・3 | 4/6（認可の口の代替が `Deny` を返す構成を案とする） |

### 5. 未定の点（決める人は利用者）

| 未定の点 | 伺う時期・受け先の案 |
| --- | --- |
| 型・列挙子の名前、置き場の module | #5477 の着手前か PR |
| 公開の範囲（下の注） | #5477 は当面 `pub(crate)` なら進められる。公開は #7168 の公開の判断と一緒に伺う |
| 本人なしの場合に、招待の受諾・JIT へ渡す検証済みの外部 Identity も持たせるか。持たせると `PLG-18` の「本人または本人なしと認証根拠」より広いので、収まると読めるかは人の確認が要る。持たせるなら値の形（`ExternalAssertion` か、識別の組か） | #5477・#5478 |
| 認証強度と「不明」の欄 | `TASK-743`・`TASK-733` |
| 目的が連結・step-up のときの結果を同じ型に入れるか（`IDLK-6`） | `TASK-752`・#7171 |
| セッションの確立の結果を同じ型に入れるか（`PLG-18` の字句では入らないと読む。書き手の読み） | #7168 の後の段 |
| 無効・停止中の本人が引き当たったときの扱い。`IDLK-11` は無効な本人の外部ログインの成功を 0 件とするが、`find_linked_principal` の doc に記述が無い。本人なしに畳まず拒否する案 | #5478 の着手前 |
| 本人なしを利用者にどう見せるか（`PLG-32` は誤りの側の規則） | 画面は組込み先。本体の契約に要るかは利用者 |

2026-12-29 追記（上の表は記録した時点のもので、書き換えない）: #5479 で、`find_linked_principal` の doc に本人の状態で絞らない義務を足した（下の節。Claude の案で人の確認待ち）。

公開の範囲の注: `make pid-exits`（`docs/rules/makefile/pid-exits-contract.md`）は、`PrincipalId` を欄に持つ型を、欄が非公開でも
本人 ID を含む型に数え、`db_contract` の境界の外の公開の戻り値・欄を違反にする。候補は次の 3 つ。

- (ア) 当面 `pub(crate)` にする（開始の入口 `start_external_login` と同じ扱い。書き手の案）。
- (イ) 公開するが本人 ID の取り出し口を出さない。型を返す公開の関数（完了の入口）は、これでも走査に当たる。
- (ウ) 走査の境界を見直す。検査を緩める向きなので、利用者の決定なしに行わない。

### 6. 後の段への申し送り

- 2/6（#5477）: 2 章と規則 1・2・7。
- 3/6（#5478）: 規則 2・4・5・6。完了の入口（#7168）が前提。
- 4/6（#5479）: 規則 1・3 の契約テストと、成功から許可を導く変異の検知。
- 5/6（#5480）: 連結なし・引き当ての失敗・成否不明などの負の試験の候補。
- 6/6（#5481）: 使い方の文書に「利用許可は組込み先の判定」を載せる。
- 本人を作る経路の列挙は `TASK-756` の記録（`docs/records/`）を参照し、重ねて書かない。

### 7. 受け入れ条件との対応

| 条件（#5476） | 該当 | 人の判定 |
| --- | --- | --- |
| 契約の形の下書きがある | 2・3 章 | 未記入 |
| `PLG-18` に沿う | 4 章 | 未記入 |
| 利用許可は組込み先が判定すると書いている | 1 章 | 未記入 |

## 2/6 利用許可を含まない結果の型（#5477）

2 章と 3 章の規則 1・2・7 の実装の記録。名前・置き場はすべて仮称で〔提案〕、判定は人が行う（`ACPT-7`・`CG-2`）。
この節があることは `PLG-18` を満たしたことを意味しない。

### 置いた型

- `AcceptedLogin`・`AcceptedUser`（`crates/core/src/external_login/accepted_login.rs`）。2 章の表の 2 つの場合は、
  認証根拠を持つ構造体と、本人の引き当ての結果の列挙（`Linked`・`NoLinkedUser`）で表した。
- 作る口は `new` の 1 つで、検証済みの `ExternalAssertion` と引き当ての成功の値（`Option<PrincipalId>`）だけを受ける。
  認証根拠は検証済みの結果から写す。引数の型は `StoreError` を受けないが、呼び出し元が
  `.ok()` などで `None` に変えることは型では防げない（呼び出し元の責務。3/6）。
- 完了の入口の検査を通ったことは、型では強制していない（3/6）。

### 採った安全側の選択（人が変えられる）

- 公開の範囲は `pub(crate)`（5 章の候補 (ア)）。公開 API は変わらない。
- 本人なしの側に外部 Identity を持たせない。
- `Default`・`Clone`・`PartialEq`・`Display`・直列化・`From` を実装しない。`Debug` は認証根拠の種別だけを出す。

### 試験と検出力の確認

| 試験 | 固定すること |
| --- | --- |
| `plg_18_result_has_only_user_and_evidence` | 欄と列挙子の網羅 |
| `plg_18_linked_principal_and_evidence_are_kept`・`plg_18_no_linked_user_keeps_evidence_only` | 2 つの場合の値 |
| `plg_18_constructor_takes_no_permission` | 作る口の引数の型 |
| `assert_not_impl!` の並び | `Decision`・`HostAuthorized`・`bool` への変換（値と `'static` 参照から）、`Default`・`FromStr`・`Display`・serde が無い |
| `idlk_18_debug_hides_principal_and_identity` | `Debug` に本人 ID・外部 Identity・本人の有無が出ない |
| `plg_18_assertion_has_only_identity_and_evidence` | `ExternalAssertion`・`AuthEvidence` の欄の網羅 |

検出力は 2026-12-25 に手元で確かめ、変更は戻した。`AcceptedLogin` に仮の欄を足すと E0027、
`From<AcceptedLogin> for bool` を足すと E0283 で、試験のコンパイルが落ちた。

### 残り

- 契約テスト・成功から許可を導く変異の検知・保護された操作の `Deny` の試験・ソースの走査は 4/6（#5479）。
- 引き当てと完了の入口への結線は 3/6（#5478。#7168 が前提）。
- 5 章の未定の点は変わらない。

### 受け入れ条件との対応

| 条件（#5477） | 該当 | 人の判定 |
| --- | --- | --- |
| 成功の結果の型が許可を含まない | `plg_18_result_has_only_user_and_evidence` | 未記入 |
| 判定が分離している | `assert_not_impl!`・`plg_18_constructor_takes_no_permission` | 未記入 |
| 試験が通る | PR の検証の欄 | 未記入 |

## 3/6 連結のない外部 Identity で本人なしを返す（#5478）

3 章の規則 2・4・5・6 の実装の記録。名前・置き場はすべて仮称で〔提案〕、判定は人が行う（`ACPT-7`・`CG-2`）。
この節があることは `PLG-19`・`PLG-40` を満たしたことを意味しない。

### 置いたもの

- `complete_linked_login`（`crates/core/src/external_login/linked_login.rs`。crate 内）。完了の入口を流し、照合の印の
  内側で `identity_key` を導いて `IdentityLinkStore::find_linked_principal` で引き当てる。
- 受ける保存の口は `IdentityLinkStore` だけで、呼ぶのは引き当てだけ。本人・連結・セッション・許可は作らない。
- 引き当ての失敗は種別によらず `DependencyUnavailable` で拒否し、本人なしに畳まず再試行しない。`state` は消費済みのまま。
- 書き込みが無いので、`finish` の中の作成を 1 つの原子的な操作にする件は、作成を足す後の段へ残る。

### 安全側の選択（人が変えられる）

- 停止・無効な本人の扱い: core に本人の状態の型が無く、この段では判定できない。`Linked` は連結があることだけを表し、
  ログインの成立ではない。本人なしに畳まず、セッションは確立しない（`TODO(TASK-267)`）。`IDLK-11` は満たしていない。
  5 章で「#5478 の着手前」に伺うとした点だが、伺わずに進めた。利用者の答えは 2026-12-29 に得た（下）。
- 本人なしの側に外部 Identity を持たせない（2/6 の形のまま）。

利用者の答え（2026-12-29。複数の伺いへの一括の答え「推奨で」。仕様への記録は次の回。判断したのは利用者で、書いたのは Claude）:

- 停止された人が外部ログインしてきたら、本人なしとはせず拒否する（`IDLK-11` のとおり。変えない）。外から見える形はほかの失敗と
  同じ 1 種類にし、セッションを作る操作の中でも停止をもう一度見る。拒否の処理（#2328 など）が入るまで本番につながない。
- 本人なしのとき、確かめた外部の識別情報はいまは返さない。招待の受諾の作業（#5546）を始める前に、形の案を出して改めて伺う。

### 試験と検出力の確認

| 試験（`linked_login_tests`） | 固定すること |
| --- | --- |
| `plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing`・`plg19_repeated_logins_stay_unlinked` | 本人なし、書き込み 0 回 |
| `idlk2_linked_identity_yields_the_principal` | 連結ありの本人、鍵の 3 要素 |
| `plg19_lookup_failure_is_not_no_linked_user` | 失敗を本人なしに畳まない |
| `plg40_rejected_completion_never_looks_up` | 入口の拒否では引き当てない |
| `plg40_lookup_has_one_production_call_site` | 本番の呼び出し箇所（字句の走査） |

検出力は 2026-12-28 に手元で確かめ、変更は戻した。次の 3 つの変更で、それぞれ対応する試験 1 件が落ちた。
引き当ての誤りを `.ok().flatten()` に変える（失敗の試験）、引き当てた値を捨てて `None` を渡す（連結ありの試験）、
別のファイルに `.find_linked_principal(` の呼び出しを足す（走査の試験）。

`security-auditor` の監査（AI による一次監査。安全の確定ではない）を PR の `15292291` に 1 回流し、この変更の分は高 0・中 0・低 5 で、低は直した
（引き当ての契約の文は #5479 へ）。以前からの中 4（停止・無効な本人の拒否 #2327・#2328・#1870、コード交換の印と名前空間の変更 #7788、
再適用の解き方 #7896）は残り、この変更は悪化させていない。人のレビューは未実施（`TASK-83`）。

### 残り

- 停止・無効な本人の拒否（`TASK-266`・`TASK-267`）と、本人・連結・セッション・許可の作成（`TASK-752`・`TASK-756`・`TASK-759`）。
- セッションの確立をつなぐ段で、`ActiveAuthentication::Absent` を渡すことを確かめる（#7788）。
- 引き当ての契約（`find_linked_principal`）に、停止・無効な本人を `Ok(None)` にしないことを書き、契約テストで見る（#5479）。
- 契約テスト・変異の検知は 4/6（#5479）、負の試験の網羅は 5/6（#5480）。
- 5 章のうち、停止・無効な本人の扱いと、本人なしに外部 Identity を持たせるかは未定のまま。

### 受け入れ条件との対応

| 条件（#5478） | 該当 | 人の判定 |
| --- | --- | --- |
| 連結が無いとき本人が作られないことの試験が通る | `plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing`・`plg19_repeated_logins_stay_unlinked`（書き込み 0 回） | 未記入 |
| 結果が本人なしを示す | `plg19_unlinked_identity_yields_no_linked_user_and_writes_nothing` | 未記入 |
| `PLG-19` に沿う | 上の表の試験 | 未記入 |
| 完了の入口を通っていない値から引き当てを呼べない（`PLG-40`） | `find_user` は module 内限定で `&EvidenceMatched` が要る。`plg40_rejected_completion_never_looks_up`・`plg40_lookup_has_one_production_call_site` | 未記入 |

## 4/6 判定の分離の契約テスト（#5479）

3 章の規則 1・3 の試験の記録。名前・置き場はすべて仮称で〔提案〕、判定は人が行う（`ACPT-7`・`CG-2`）。
この節があることは `PLG-18`・`IDLK-11` を満たしたことを意味しない。

### 置いたもの

- `crates/core/src/external_login/permission_split_contract_tests.rs`（試験専用）。`complete_linked_login` を流した結果から、
  保護された操作の代替を `authorize_admin_action` を通して試みる。本番コードと公開 API は足していない。
- ここでの「メモリ実装」は、この試験の連結の行（`MemoryLinks`）・完了の試験の保存先と口・`FakeHostAuthorizer` を指す。
- `find_linked_principal` の doc に、本人の状態で絞らない義務を足した（Claude の案で人の確認待ち）。
- `unlink_cases` にケース `IDLK-11/find-inactive-principal-linked`、変異 `m74u-hides-inactive-principal`・`m74u-drops-link-after-lookup` を足した。

### 試験と検出力の確認

| 試験 | 固定すること |
| --- | --- |
| `plg_18_protected_operation_needs_host_authorization` | `Allow` のときだけ実行。拒否・誤り・応答なし・本人なし・ログインの失敗は実行 0 回。前の許可を覚えない。本番と独立の参照が違反 0 |
| `plg_18_mutants_deriving_permission_from_login_are_detected` | 変異 11 種（成功から許可を導く形、結果が無くても実行する、何もしない、別の対象・操作で問う等）が、決まった違反を出す |
| `plg_18_login_sources_name_no_permission_or_affiliation` | 完了の側の本番部に、許可の型と所属・権限の名前が無い（陽性対照つき） |
| `IDLK-11/find-inactive-principal-linked` | 2 つの接続を持つ無効な本人を 2 回引き、どちらも返し、引く前後で一覧と記録の件数が変わらない（無効な本人の一覧の中身は定めない）。解除の結果と引き当てが食い違わない。変異は「隠す」「引いた後に消す」の 2 種 |

### 流した確かめ

2026-12-29 に、この節の直しを入れたコミットの Rust のソースで流した（`CARGO_BUILD_JOBS=3`）。後でソースを変えたら流し直す。
`fandhe-auth-minimal-host` も同じ解除の表を流す。行の 2 と 3 は、行の 1 の実行に含まれるものを個別に流した前の版の件数。CI の結果と人のレビューの代わりにならない。

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test --locked --no-fail-fast -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host` | 0 | 合格 5912・不合格 0・`ignored` 6 |
| `cargo test --locked -p fandhe-auth-db-tests --test identity_link_memory --test mutation` | 0 | 60 件と 214 件が合格（解除の表は 16 件） |
| `cargo test --locked -p fandhe-auth-core --lib plg_18` | 0 | 8 件が合格 |
| `cargo clippy --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host --all-targets -- -D warnings` | 0 | 警告 0 |
| `cargo fmt --all --check` | 0 | 差分 0 |
| `make check`・`make secret-scan` | 0 | 検出 0 件 |

検出力の確かめ（確かめた後に変更を戻し、`git diff` に残っていないことを見た）。

- `linked_login.rs` に欄 `tenant_id` を持つ型を足すと、`cargo test --locked -p fandhe-auth-core --lib plg_18_login_sources` が終了コード 101（違反は `external_login/linked_login.rs` の `tenant_id` 1 件）。
- 参照実装 `tests/identity_link_memory/store.rs` の引き当てで無効な本人を除くと、`cargo test --locked -p fandhe-auth-db-tests --test identity_link_memory` が終了コード 101（合格 58・不合格 2。落ちたケースは `IDLK-11/find-inactive-principal-linked`）。

### 残り（限界）

- 判定の分離の契約テストは core の crate 内だけで、組込み先は流せない（型が未公開。公開の範囲は利用者の未決）。
- 試験の口が表すのは「無効」だけで、「停止」を分けて置けない（core に本人の状態の型が無い）。
- `IDLK-11` の「無効な本人の外部ログインは成功しない」は満たしていない（`TASK-266`・`TASK-267`）。
- 走査は字句の照合で、別名・マクロ・一覧に無い語・複合語の一部は見ない。
- 削除された本人の連結の扱いは未定（決める人は利用者）。試験は削除の状態を置かない。
- 無効な本人の解除が成り立つかは定めない。引き当てのケースは、解除の結果（成立か拒否）と引き当てが食い違わないことだけを見る。
- 負の試験の網羅は 5/6（#5480）、使い方の文書は 6/6（#5481）。

### 受け入れ条件との対応

| 条件（#5479） | 該当 | 人の判定 |
| --- | --- | --- |
| 判定の分離の契約テストがある | 上の表の core の 3 件 | 未記入 |
| メモリ実装で通る | 上の「流した確かめ」 | 未記入 |
| 許可を成功から導く変異を検知する | `plg_18_mutants_deriving_permission_from_login_are_detected` | 未記入 |

## 5/6 連結なしの負の試験（#5480）

下書きで、判定は人が行う（`ACPT-7`・`CG-2`）。この節があることは `PLG-19` を満たしたことを意味しない。
基準は `origin/main` の `dd22a0f28`、spec の pin は `52dc4cc`。本番コードと公開 API は変えていない。

2026-12-29 追記: この節の基準は `main` の取り込みの前で、後で `9b9fb763d` を取り込んだ。`external_login` のソースに差は無い。全体の件数（合格 4392 など）は取り込みの前の値。

### 足したもの

| 試験（`linked_login_tests.rs`） | 固定すること |
| --- | --- |
| `plg19_unlinked_oauth_identity_yields_no_linked_user` | OAuth 2.0 でも引き当てを 1 回通す。連結なしは本人なし、`Retryable`・`Unknown` は拒否、連結ありは本人 |
| `plg19_unanswered_lookup_is_not_no_linked_user` | 引き当てが答えるまで結果を出さない。遅れて届いた答えに従う |
| `plg19_identity_differing_only_in_form_is_not_the_linked_user` | 大文字小文字・前後の空白・合成と分解（NFC／NFD）・全角と半角を加工せずに引き、表記だけ違う行の本人にしない（`IDLK-1`） |

`plg19_lookup_failure_is_not_no_linked_user` は、失敗の表を `Retryable`・`Unknown` と拒否の全 9 種へ広げた。
補助として、代替 `Links` に「特定の鍵にだけ答える」「答えを遅らせる」を足し、`complete_tests.rs` の `Env` に subject の差し替えを足した。
OIDC の連結なし・書き込み 0 回、本人なしで保護された操作が動かないことは 3/6・4/6 の試験が見るので重ねない。

### 検出力の確認

`linked_login.rs` の `find_user` を 1 つずつ変え、`cargo test --locked -p fandhe-auth-core --lib external_login` を流した。
「前」は試験の 2 ファイルを基準のコミットに戻した状態（486 件）、「後」はこの変更（489 件）。毎回戻し、最後に本番コードの差分が無いことを見た。

| 壊し方 | 前の終了コード | 後の終了コード | 後で落ちた試験 |
| --- | --- | --- | --- |
| OAuth 2.0 なら引き当てず本人なし | 0 | 101 | `…unlinked_oauth…` |
| OAuth 2.0 の失敗だけ本人なし | 0 | 101 | `…unlinked_oauth…` |
| 1 回だけ poll し、`Pending` は本人なし | 0 | 101 | `…unanswered_lookup…` |
| subject を小文字化 | 0 | 101 | `…differing_only_in_form…` |
| subject を大文字化 | 101 | 101 | 既存の 3 件に加え `…differing_only_in_form…`・`…unlinked_oauth…` |
| subject を `trim`・`trim_start`・`trim_end` | 0 | 101 | `…differing_only_in_form…` |
| subject を NFC・NFD・NFKC に正規化 | 0 | 101 | `…differing_only_in_form…` |
| subject の全角の `a`（U+FF41）を半角に置き換え | 未確認 | 101 | `…differing_only_in_form…`（`fullwidth in the assertion`） |
| `Rejected(Expired)`・`Rejected(Collision)` を本人なし | 0 | 101 | `…lookup_failure…` |

大文字化は、前からある試験でも落ちる。

### 流した確かめ

| コマンド（`CARGO_BUILD_JOBS=3`） | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test --locked -p fandhe-auth-core --lib linked_login_tests` | 0 | 合格 9 |
| `cargo test --locked -p fandhe-auth-core` | 0 | 合格 4392・不合格 0・`ignored` 1 |
| `make lint` | 0 | 警告 0 |
| `make check`・`make secret-scan` | 0 | 検出 0 件 |

表記の場合（合成と分解・全角と半角）を足した後は、`cargo test -p fandhe-auth-core`・`make lint`・`make secret-scan` を流し直した（終了コード 0）。`make check` は時間内に終わらず、完走は未確認。
`make test`（workspace 全体）は 590 秒で打ち切り（終了コード 124。打ち切りまでの不合格 0）、全体は未検証。
`security-auditor` の監査はこの段では流していない（実装担当の自己確認だけ）。人のレビューは未実施（`TASK-83`）。

2026-12-29 追記: 表の `make check` は表記の場合を足す前の版の結果で、「完走は未確認」は足した後の版の結果。最後の版 `90574c51` では CI の `check` ジョブが成功した。

### 残り（限界）

- 〔モック〕で、保存先は代替。`crates/db-tests` の完全一致のケースは大文字小文字の違いだけを見る。前後の空白と Unicode の表記（合成と分解・全角と半角）の違いは保存先の側では未確認。
  この項目の追跡先（`TASK-N`・Issue）は未定で、起票するかは利用者の判断が要る。
  （2026-12-29 追記: 追跡先は #8227。）
  （2026-12-29 追記: #8227 の結果は `task-735-usage.md` の 11 章。）
- 停止・無効な本人の拒否は未実装（#2327・#2328）で、`IDLK-11` は満たしていない。
- 本人なしに渡す外部の識別情報の形は #5546 の着手の前に決める。使い方の文書は 6/6（#5481）。

### 受け入れ条件との対応

| 条件（#5480） | 該当 | 人の判定 |
| --- | --- | --- |
| 負の試験が 3 件以上ある | 上の表の 3 件 | 未記入 |
| すべて期待どおり | 上の「検出力の確認」 | 未記入 |
| 試験が通る | 上の「流した確かめ」 | 未記入 |

## 6/6 使い方の文書と全体の確認（#5481）

使い方・行と試験の対応・全体の結果は `docs/records/task-735-usage.md`。
3/6 の「仕様への記録は次の回」は `D-2026-12-28-5` で記録済み。

| 条件（#5481） | 該当（使い方の文書） | 人の判定 |
| --- | --- | --- |
| 使い方の文書がある | 3〜6 章 | 未記入 |
| 試験が通る | 10 章 | 未記入 |
| 結果の出力が記録されている | 10 章 | 未記入 |
