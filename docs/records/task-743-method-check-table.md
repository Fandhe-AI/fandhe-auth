# TASK-743 (1/10): 方式ごとの検査表の型と項目（#5431）

対象のビヘイビアは `PLG-41`・`PLG-42`（関連 `PLG-36`・`PLG-43`・`PLG-44`）。この段は型と項目の一覧までで、検査は実行しない。
型と表があることは `PLG-41` を満たしたことを意味しない。判定と「確定」への変更は人が行う（`ACPT-7`）。

spec は submodule の pin（`282746f`）に加えて、pin より後の `D-2026-12-25-1` の (3)(g)（送り方の型を本体へ移す）と
`D-2026-12-25-2` の (3)(d)（目印の形と置き場）を spec repo の `origin/main` で読んだ。pin は動かしていない。

## 1. 置いたもの

- 検査表: `crates/core/src/external_login/method_check.rs`（crate 内。名前は仮称）。目印は表を引く関数の直前に 1 つ置く。
- client secret の送り方の型 `ClientSecretMethod`: 定義を本体へ移し、`fandhe-auth-plugin-oidc` の今のパスは再公開で残す（再公開は Claude の案で、決定ではない）。

## 2. spec の行との対応（`D-2026-11-21-9` の (4)(j)。2026-12-26 に手で 1 回）

登録の検査は `PLG-42`、本体の実行時と契約テストの別は `plugin-contract.md` の冒頭の表・`PLG-41`・`PLG-43` と日付付きの追記、
組は `PLG-36` の割り当ての一覧に照らした。Claude が原文と 1 行ずつ見比べた。人の確認ではなく、機械の突合でもない。CI には載せない。

| 表の項目の根拠 ID | 表の組 | `PLG-36` の割り当ての一覧に照らした結果 |
|---|---|---|
| `PLG-1`〜`PLG-4`・`PLG-5`（`state`）・`PLG-12`・`PLG-15`・`PLG-29`・`PLG-30`・`PLG-32`・`PLG-38`・`PLG-40`・`PLG-42`（共通）・`PLG-43` | 共通 | 同じ組 |
| `PLG-5`（`nonce` は `PLG-7`）・`PLG-6`〜`PLG-10`・`PLG-16`・`PLG-39`・`PLG-42`（OIDC） | OIDC | 同じ組 |
| `PLG-6`・`PLG-13`・`PLG-14`・`PLG-16`・`PLG-39`・`PLG-42`（OAuth） | OAuth | 同じ組 |
| `PLG-16`・`PLG-33`・`PLG-34`・`PLG-39`・`PLG-42`（SAML） | SAML | 同じ組 |
| `PLG-36`（否定の試験の最小の 4 種類を置いた追記） | SAML | 一覧の行ではない（`PLG-36` の本行の追記） |

段の置き方（Claude の読み）:

- `PLG-4` の期限切れは、本体が進行中の状態で判定するので本体の実行時に置き、`PLG-36` が共通の組に割り当てるので契約テストにも置いた。
- `PLG-16`・`PLG-32`・`PLG-39` は本体の実行時と契約テストの両方に置いた。本体に判定の部品がある（`oidc_strength.rs`・`saml_strength.rs`・`complete_error.rs`・`reauth_check.rs`）。部品があることは、完了の流れへの結線や行を満たしたことを意味しない。
- `PLG-12`・`PLG-13`・`PLG-30` は契約テストの段だけに置いた。`PLG-12` は本体の型で直接の受け入れの口を置かない形にしている（`external_assertion/untrusted.rs` の `compile_fail`。Plugin が未検証の値から根拠を組み立てることは型では防げない）。`PLG-13` のうち方式と根拠の種別の一致は `EvidenceMatch`（`PLG-43`）の項目が受け持つ（照合の実装はまだ無い）。OAuth の根拠から強度を採らないことは `decide_oidc_strength`（`oidc_strength.rs`）が実行時に判定する。
- `PLG-39` は Should の行。`PLG-36` が、その方式の Plugin を登録する構成で方式の組の合格条件にするので、項目に置いた。
- 宛先の許可リスト（`PLG-42`・`HOST-8`。項目の名前は仮称）は OIDC と OAuth 2.0 の登録の段に置いた。SAML には置いていない。`PLG-42` の SAML の必須項目に本体から送る宛先が無いため（ACS の URL は自分の側の受け口）。`HOST-8` の許可リストは SAML のメタデータの URL を挙げるので、SAML の接続の設定にその項目を足すときは、この項目も足す。
- `IdTokenTime` は `exp`・`iat`・`nbf`（あれば）を含む（`PLG-10`・`D-2026-12-19-4`）。

表に足していない条件（受け先の #5437 の受け入れ条件は「割り当ての表がある・正本は `PLG-36` を引いている・`PLG-43` に沿う」で、行を名指ししていない）:

| 条件 | 足していない理由 | 受け先 |
|---|---|---|
| `PLG-20`（Plugin が受け取る引数の範囲） | 接続や方式ごとの入力の拒否でなく、trait のシグネチャの走査が主 | 走査は `scripts/check-plugin-args.sh`（`make check` に入っていない）。共通の組への割り当ては #5437 |
| `PLG-21`（Plugin は状態を持たない） | 同じく、ソースの走査が主 | 走査は `crates/core/tests/plugin_stateless.rs`。2 接続を交互に流す確かめを含む共通の組への割り当ては #5437 |
| `PLG-41`（検査表そのもの） | 表とその整合の試験が当たり、表の 1 項目にしない | 組の割り当ては #5437、実行への反映は #5438 |
| `PLG-5` の結び付けの値の保存 | `state` の項目と別の項目にしていない（保存の形の確かめで、方式で変わらない） | #5437 |

差と読み（Claude の読みで、決定ではない）:

- SAML の契約テストの項目には、`PLG-36` の追記の否定の試験の最小の 4 種類（署名の包み替え・parser の解釈の差・コメントの差し込み・KeyInfo の鍵を使わせる入力。`D-2026-12-19-8` の (3)(b)）を置いた。種類ごとの具体の入力は未決。
- `HOST-17`・`HOST-8` は `PLG-36` の割り当ての対象の行ではないが、登録の項目の根拠に入れた。
- `iss`・`aud` は本体の実行時と契約テストの両方（`D-2026-12-19-6` の (3)(c)）、`alg`・`azp` も両方に行を置いた（`D-2026-12-19-4` の (3)(b)）。
- `state` の照合（`PLG-5`）は共通の項目に置き、OIDC・OAuth 2.0・SAML の全方式で必須にした。根拠は `PLG-36` の割り当ての一覧が `PLG-5` の `state`・結び付けの値の保存を共通の組に置くこと。`nonce` は OIDC の固有の項目のまま。
  SAML にも当てるのは厳しい側の読みで、Claude の読みであって決定ではない。SAML では `state` に当たる値の運び方が OIDC・OAuth と違うので、#5433 の計画で確かめる。

## 3. 残り

- 各項目の検査の実行と欠けたときの拒否: #5432・#5433。`VerifiedEvidence` と照合: #5435・#5436。組の割り当てと組の目印: #5437・#5438。
- SAML の表を置いても、登録の口の SAML の拒否は変えていない。
- 公開する名前の確定、検査表を crate の外へ公開するか、SAML の署名方式の候補、`make method-add` の結線は未決。

## 4. 実行結果（2026-12-26）

`origin/main`（`86a7853e`）を取り込み、監査の指摘を受けて項目と試験を足した後の木で流した。

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make secret-scan` | 終了コード 0 |
| `cargo test -p fandhe-auth-core -p fandhe-auth-plugin-oidc --locked` | 終了コード 0（passed 4036・failed 0） |
| `make check` の 16 種の検査を並列に実行（`make check` そのものではない） | 全て終了コード 0 |
| `make test-hooks` | 終了コード 0（passed 4452・failed 0） |
| 変異: 共通の `PLG-32` の行を外す・OIDC の宛先の許可リストの行を外す | どちらもテストが終了コード 101（期待値の試験が失敗）。戻した |

その後に `PLG-16`・`PLG-32`・`PLG-39` を本体の実行時の段へ足した。足した後に流し直したのは `make lint`（終了コード 0）・`cargo test -p fandhe-auth-core --locked`（終了コード 0。passed 3789・failed 0）・16 種の検査の並列実行（全て 0）・`make secret-scan`（0 件）だけで、表のほかの行は足す前の結果。

`make test-hooks` の passed は、この記録の前の版の 4455 から 4452 に減った。取り込んだ `origin/main` の側で、merge-base（`61e672e7`）から `scripts/hooks/`・`lefthook.yml` の変更は無く、`scripts/` の変更は `secret-expose-list.txt` の 3 行の追加だけで、このブランチも `scripts/hooks/` を変えていない。減った理由は分かっていない。

2026-12-26 追記: CI の `hook script tests (ubuntu-latest)` のログでは、`main`（`00dcc402`）とこのブランチ（`ac981075`）の passed の合計はどちらも 4461 で、減っていない。上の差は手元の 2 回の実行の間だけのもので、どの試験かは突き止めていない。

項目を足す前の木（取り込みの後）で流し、この後は流し直していないもの:

| コマンド | 結果 |
|---|---|
| `make test`（workspace 全体。CI で流し直す） | 終了コード 0（passed 6579・failed 0・ignored 316） |
| `make lib-api` | 終了コード 0 |
| `scripts/check-method-addition.sh` | 終了コード 2（検査不能）。残るのは M2（契約テストの組の目印が無い）だけで、違反は 0。合格ではない |
| `make api-diff`（基準は `86a7853e`） | 終了コード 0（比較 4 crate、シグネチャの変化 0。`plugin-oidc` は対象に入らない） |
| 変異: OAuth 2.0 の表だけ `state` の行を外す・SAML の表だけ外す | どちらもテストが終了コード 101。戻した |

取り込みの前の木で流し、この後は流し直していないもの:

| コマンド | 結果 |
|---|---|
| `make non-exhaustive` | 失敗（既存の NE1 違反 63 件）。足した `ClientSecretMethod` は理由の行で違反に数えられていない |
| `cargo semver-checks`（`core`・`plugin-oidc`。基準は当時の merge-base を `git archive` で展開） | どちらも終了コード 0 |

## 2/10（#5432）: OIDC の登録の固有の項目の検査

`crates/core/src/external_login/oidc_connection_check.rs` に、表の OIDC の登録の段の固有の 7 行の検査を置いた。表の行を順に回し、検査の無い行は拒否する。名前と置き場は仮称で〔提案〕、人の確認待ち。呼び出し元はまだ無く、`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

OIDC の行の扱い（範囲の分け方は Claude の読みで、決定ではない）:

| 段 | 項目 | 扱い |
|---|---|---|
| 登録（固有） | `Issuer`・`ClientId`・`AllowedSigningAlgorithms`・`JwksUri`・`PkceS256Support`・`ClientSecretMethod`・`DestinationAllowlist` | この段で検査を実装 |
| 登録（共通） | `ConnectionId`・`PluginId`・`DescriptorMethodConsistency`・`SelfIssuerCollision`・`ConfigCheck` | 未実装（#5434） |
| 実行時 | `PkceS256`・`Nonce` | 部品はある（`pkce.rs`・`nonce.rs`） |
| 実行時 | `UnsignedStrengthRejection`・`StepUpSatisfaction` | 判定の部品はある（`oidc_strength.rs`・`reauth_check.rs`）。完了の流れへの結線は未実装 |
| 実行時 | `Iss`・`Aud`・`Alg`・`Azp` | 本体の照合は未実装（#5435・#5436） |
| 契約テスト | OIDC の組の行 | 未実装（割り当ては #5437、実行への反映は #5438） |

読み（Claude の読みで、決定ではない）:

- `PLG-42` が OIDC で許可リスト内と名指すのは `jwks_uri` だけ。discovery の URL と `token_endpoint` の欄も必須にして照合する（`HOST-8` に合わせた厳しい側の読み）。認可のエンドポイントは対象外、userinfo は欄を置かない。
- URL の形の拒否は許可リストの照合が兼ね、別の URL の検査は書かない。
- PKCE は宣言に `S256` の完全一致があれば受ける（`plain` の併記は可）。
- 検査の結果の `Ok` は固有の項目の合格だけを表す。検査済みの型と登録の口は #5434。

試験と変異: 試験は `oidc_connection_check_tests.rs`。`PLG-42` が求める件数の負の試験はここでは満たさない（#5439）。次の 3 つの変異はそれぞれ試験が終了コード 101 になり、戻した。

- 表の OIDC の `JwksUri` の登録の行を外す。
- 署名方式の候補に `HS256` を足す。
- 許可リストの接続 ID の照合を外す。

2/10 の実行結果（2026-12-26。基準は `origin/main` の `b13a9dfa`）:

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6882・failed 0・ignored 330） |
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3906・failed 0） |
| `make secret-scan` | 終了コード 0（0 件） |
| `scripts/check-method-addition.sh` | 終了コード 2（検査不能。M0: `ExternalAuthMethod` の定義が 2 件と数える）。違反は 0。合格ではない。`origin/main` の展開でも同じ出力 |

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は流していない（実行する手段が無かった）。

上の `scripts/check-method-addition.sh` の行の訂正: M0 で止まると表と組の検査（M1・M2）は実行されないので、「違反は 0」は表の側の確認にならない。表の側はこの script では未検証。

## 3/10（#5433）: OAuth 2.0 と SAML の登録の固有の項目の検査

`external_login/` に `oauth_connection_check.rs`（表の OAuth 2.0 の固有の 8 行）と `saml_connection_check.rs`（SAML の固有の 5 行）を置き、3 方式で共有する部品を `connection_check.rs` へ移した（OIDC の振る舞いと試験の期待は変えていない）。名前と置き場は仮称で〔提案〕、人の確認待ち。呼び出し元はまだ無く、`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

| 段 | 項目 | 扱い |
|---|---|---|
| 登録（固有・OAuth 2.0） | `ClientId`・`AuthorizationEndpoint`・`TokenEndpoint`・`UserinfoEndpoint`・`PkceS256Support`・`SubjectSource`・`ClientSecretMethod`・`DestinationAllowlist` | この段で検査を実装 |
| 登録（固有・SAML） | `IdpEntityId`・`IdpVerificationKey`・`AllowedSigningAlgorithms`・`SpAudience`・`AcsUrl` | この段で検査を実装。署名方式の候補は空で、どの値も拒否する |
| 登録（共通） | 共通の 5 項目 | 未実装（#5434） |
| 実行時・契約テスト | 両方式の行 | この段では足していない（#5435〜#5438） |

残りと引き継ぎ:

- `PLG-42` の期待のうち、項目の揃った SAML の接続が登録を通る部分は満たしていない（`D-2026-12-19-12`）。
- 署名方式の候補に値が入ると SAML の固有の検査は通るようになる。登録の口（#5434）の側に SAML を明示して拒む腕が要る。

読み（Claude の読みで、決定ではない。人の確認待ち）:

- OAuth 2.0 は認可のエンドポイントも許可リストと照合する（`PLG-42` が 3 つを名指す）。`HOST-8` の許可リストの一覧に認可のエンドポイントは無い。代償は、Plugin の外向き通信の宛先に認可の URL が加わることと、クエリを持つ認可の URL の提供元を登録できないこと。
- SAML の検証鍵は 1 つの不透明な文字列で受ける。形式・複数の鍵・鍵の交代は決めていない。
- ACS の URL は未設定だけを拒み、scheme などの形は見ていない。SAML の扱いを決めるときに足すかを決める。
- 2 節の「SAML の `state` の運び方」: 全方式で必須の行は変えない。`04-behavior/` に運び方の定めは見当たらない。PoC の SAML の模擬 Plugin は `RelayState` に `state` を載せ、`InResponseTo` と別に扱っている〔モック〕。これに沿えば照合は成り立つと読めるが、確定の根拠にしない。実装は SAML の開始を認める決定の後。

変異（それぞれ `cargo test -p fandhe-auth-core --locked --lib` が終了コード 101 になり、戻した）:

- 表の OAuth 2.0 の `UserinfoEndpoint` の登録の行を外す。
- 表の SAML の `AcsUrl` の登録の行を外す。
- OAuth 2.0 の照合から認可のエンドポイントを外す。
- SAML の署名方式の候補に `RS256` を足す。
- OAuth 2.0 の出所の検査を常に合格にする。

`scripts/check-method-addition.sh` が終了コード 2 になる件（2/10 の節）は、`method_check_tests.rs` の文字列 `"pub enum ExternalAuthMethod {"` を定義と数えることが原因とみる（Plan の段の確認。この段では直していない）。

3/10 の実行結果（2026-12-26。基準は `origin/main` の `133e0037`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3942・failed 0） |
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6939・failed 0・ignored 330） |
| `make secret-scan` | 終了コード 0（0 件） |
| `API_BASELINE_REV=133e0037 make api-diff`（`cargo-public-api` を PATH に足した） | 終了コード 0（比較 4 crate、公開 API のシグネチャの変化 0） |
| `make method-add` | 終了コード 2（検査不能。2/10 の節と同じ M0）。合格ではない |

この後に `oauth_connection_check.rs` の局所変数の名前を `*_endpoint` に揃えた（秘密情報の検査の代入形の誤検知を避ける）。流し直したのは `make lint`・`cargo test -p fandhe-auth-core --locked`（passed 3942・failed 0）・`make check` で、いずれも終了コード 0。

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は未実施（実行する手段が無かった）。

## 4/10（#5434）: 接続の登録の検査の入口と登録の口

`external_login/` に `connection_validate.rs`（`validate_connection` と検査済みの型 `ValidConnection`）と `connection_registry.rs`（`ValidConnection` だけを受ける登録の口）を置いた。全て crate 内で、公開 API は変えていない。名前と置き場は仮称で〔提案〕、人の確認待ち。`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

| 共通の登録の行 | 検査 |
|---|---|
| `ConnectionId` | 空は `ConnectionId::new` が拒む。空白だけの値は検査が未設定として拒む（値は切り詰めない） |
| `PluginId` | `PluginRegistry` で記述子が引ける（`PLG-23`） |
| `DescriptorMethodConsistency` | 記述子の方式と設定の方式が一致する |
| `SelfIssuerCollision` | 外部の `issuer`・IdP のエンティティ ID が自社の発行者の並びと一致しない（`PLG-29`） |
| `ConfigCheck` | 方式の固有の検査を流す。SAML は通っても `MethodNotRegistrable` で拒む |

読み（Claude の読みで、決定ではない。人の確認待ち）:

- `ConfigCheck` の意味は spec に定義が見当たらず、「その方式の設定の検査を全部通ること」と読んだ。
- 自社の発行者と許可リストの値は、引数の並びで受ける。並びが空か空白の要素を含めば方式によらず拒む。OAuth 2.0 は `issuer` を持たないので一致の比較をしない。
- 比較でそろえるのは、前後の空白、scheme と authority の大文字小文字、port の先頭ゼロと空の port、https の `:443`、末尾の `/`。percent-encoding と host の末尾の `.` はそろえない（限界）。`://` の無い値は前後の空白を除いて比べる。
- 接続 ID の重複は登録の口が拒む。検査の側では見ない（保存先から読み直した接続を再検査できなくなるため）。
- 値の有無の確かめは、空白だけの値も未設定として拒む（値は切り詰めない）。
- SAML は署名方式の候補が空のため、`SpAudience`・`AcsUrl` の欠けは署名方式の行が先に拒む。SAML の Plugin は `PluginRegistry` に登録できないので、入口では `PluginId` の行で拒まれる。

走査の表: `crates/core/tests/free_text_judgement_scan.rs` の `CARRIER_CLASSES` に 3 方式の設定の型を `PUBLIC` で足した（74 → 77 行）。`register` の引数が文字列を運ぶ型を持つため。値は有無の確かめ・完全一致・宛先の許可リストの照合に使う。加えて OIDC の `issuer` と SAML の IdP のエンティティ ID は表記をそろえて自社の発行者と比べ、OIDC の `issuer` は discovery の URL の組み立てにも使う。分類は Claude の案で、人の確認待ち。

残り:

- `PLG-42` の期待のうち、SAML の登録が通る部分は満たしていない（`D-2026-12-19-12`）。
- 公開の登録・有効化の API と `disable_connection` との対、公開の `RegisteredConnection::new`・`ExternalRegistration::new` の置き換え、保存先から読み直した接続の再検査の結線、同じ接続 ID の内容の更新（`Q-2026-11-02-13`）は未実装。
- `VerifiedEvidence` と照合（#5435・#5436）、組の割り当て（#5437・#5438）、件数をそろえた負の試験（#5439）。

変異（それぞれ `cargo test -p fandhe-auth-core --locked --lib external_login` が終了コード 101 になり、戻した）: 表の `SelfIssuerCollision` の行を外す、`PluginId` の検査を常に合格にする、方式の一致の比較を外す、`refuse_saml` を素通しにする、登録の口の重複の検査を外す、SAML の署名方式の候補に `RS256` を足す。

4/10 の実行結果（2026-12-26。基準は `origin/main` の `8e8bfbfa`。流したのは `b0234c05c` にレビュー指摘の修正〔コメント・試験・走査の表の理由の文〕を加えた内容。`api-diff` だけは行に書いた別の時点の値）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3967・failed 0） |
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6983・failed 0・ignored 333） |
| `make secret-scan` | 終了コード 0（0 件） |
| `API_BASELINE_REV=8e8bfbfa make api-diff`（`cargo-public-api` を PATH に足した） | 終了コード 0（比較 4 crate、公開 API のシグネチャの変化 0）。レビュー指摘の修正の前の値で、修正の後は流し直していない（`cargo-public-api` が見当たらなかった） |
| `make method-add` | 終了コード 2（検査不能。2/10 の節と同じ M0）。合格ではない |

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は未実施（実行する手段が無かった）。

## 5/10（#5435）: 自己申告で省けない照合の型

`external_assertion/verified_evidence.rs` に観測値の型 `VerifiedEvidence`、`external_login/evidence_match.rs` に照合済みの印 `EvidenceMatched` と OIDC の照合 `verify_oidc_evidence` を置いた。全て crate 内で、公開 API は増やしていない。名前と置き場は仮称で〔提案〕、人の確認待ち。`PLG-42`・`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

読み（Claude の読みで、決定ではない。人の確認待ち）:

- 型を 2 つに分けた。`PLG-43` の「作る側は Plugin」は `VerifiedEvidence`、#5435 の「本体の照合の後でだけ作れる」は `EvidenceMatched` が受ける。
- `nonce` は同じ ID トークンの観測値として根拠に含め（無ければ無いまま）、`verify_oidc_evidence` の中で `verify_id_token_nonce` に掛ける。`PLG-43` は `nonce` の照合結果を根拠に含め、別の流れの値を受けないことを求める。照合の印を別の引数で受ける形は、別の応答の `assertion` に印が付くので、PR の監査の指摘（中 1 件）でやめた。
- 照合の順は、接続・方式・根拠の有無の後、`alg`・`iss`・`aud`・`azp` の前。単独の失敗の分類は変えていない。接続や方式の違い・根拠なしと `nonce` の失敗が重なるときは、前者の分類になる。
- 根拠の `nonce` は秘密値の型で持つ。値を取り出して比べないので、`==` は同じ観測値の複製だけが真。公開の `ExternalAssertion`・`AuthEvidence` の `PartialEq`・`Eq`・`Clone` は残した。
- 根拠の `iss` に加えて `assertion.issuer()` も接続の `issuer` と照らす。
- `azp` は本体でも厳しい側にした（`azp` が違えば `aud` が 1 要素でも拒否。無いときは `aud` が 1 要素のときだけ通す。重複も数える）。
- `AcceptedLogin::new` は `EvidenceMatched` を受け、認証根拠の種別だけを写す（観測値を運ばない）。照合の印なしで作る道は crate 内のほかの module に無い。

残り:

- OAuth 2.0 の照合、検査表の実行時の行・登録簿・記述子の方式との接続（#5436）。今は OAuth・SAML の根拠を OIDC の照合で拒否する。
- 件数をそろえた負の試験（#5439）。
- 完了の入口をつなぐこと（#7168）。今 `AcceptedLogin::new` を呼ぶのは試験だけ。OAuth・SAML は照合が無いので `AcceptedLogin` を作れない。
- 型の公開と Plugin への `VerificationScope` の受け渡し（#7788）。
- 同じプロセスの Plugin が偽の観測値を作ることは防げない（`PLG-22`）。
- SAML の照合（`D-2026-12-19-12` の先）。OAuth の発行先が無いときの扱い（`D-2026-12-17-5` の (5)(b) は未決）。
- 「不明」の欄は足していない。

走査の表: `free_text_judgement_scan.rs` の `CARRIER_CLASSES` に 4 型（`ExternalSubject`・`OAuthEvidence`・`OidcEvidence`・`SamlEvidence`）を足した（80 → 84 行。分類は Claude の案）。`external_strength_scan.rs` の `EXTERNAL_WORDS` に `VerifiedEvidence`・`EvidenceMatched` を足した（走査を強める向き）。

変異（それぞれ `cargo test -p fandhe-auth-core --locked --lib external_` が終了コード 101 になり、戻した）: `alg`・根拠の `iss`・`assertion.issuer()`・`aud`・`azp`（不一致・欠落）の比較を 1 つずつ外す、根拠の中身なしを通す、方式の確かめを外す、接続の接続 ID と流れの比較を外す、結果の接続 ID の比較を外す、`OidcEvidence` の `Debug` を導出に変える。`nonce` の照合を外す（`--lib evidence_match` が終了コード 101。戻した）。

5/10 の実行結果（2026-12-27。基準は `origin/main` の `f7b56037`、spec の pin は `dfac15e`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0 |
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 7540・failed 0・ignored 374。この後に `Debug` の試験 1 件へ確かめを 1 つ足し、流し直したのは lint・core の試験・check） |
| `make secret-scan`・`make secret-expose` | 終了コード 0 |
| `crates/trial-deps/fuzz` の `cargo check` | 終了コード 0 |
| `make lib-api`・`API_BASELINE_REV=f7b56037 make api-diff` | 終了コード 2（`cargo-public-api` が無く未検証） |
| `make non-exhaustive` | 終了コード 2（64 件。この段で足したファイルの指摘は 0） |
| `make method-add` | 終了コード 2（検査不能。2/10 の節と同じ M0）。合格ではない |

この段は実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施。

`nonce` を根拠に含める直し（2026-12-27。上の表と監査の文は直す前の時点）: `cargo fmt --all --check`・`cargo clippy --locked --workspace --all-targets -- -D warnings`・`cargo test --locked -p fandhe-auth-core`・`make secret-expose`（201 件で変化なし）・`make secret-impl`・`make audit-ids` が終了コード 0。`attempt_gate_scan` の G7 の表に `AuthEvidence` を 1 行足した。直した後の監査は未実施。

`AcceptedLogin::new` が印を受ける直し（2026-12-27）の後も、同じ fmt・clippy・core の試験・`make secret-expose`・`make audit-ids` が終了コード 0。
