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

## 2/10〜4/10（#5432〜#5434）: 接続の登録の検査

TASK-743 の `-registration-check` の記録（同じディレクトリ）に移した（原文のまま）。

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

## 6/10（#5436）: 照合を検査表と登録の検査に接続

照合の入口を `verify_evidence` の 1 つにし、`verify_oidc_evidence` は置き換えた。接続は流れが固定した接続 ID で `ConnectionRegistry` から引き、記述子の方式との一致を確かめ、方式の検査表の本体の実行時の行に沿って照らす。OAuth 2.0 の項目の照合を足した。ただし OAuth 2.0 の根拠は、項目が全て合っても印を出さず拒否する（下の「監査の後の修正」）。全て crate 内で、公開 API は増やしていない。名前は仮称で〔提案〕、人の確認待ち。`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

実行時の行の受け持ち:

| 行 | 受け持ち |
|---|---|
| `EvidenceMatch` | 方式と根拠の対を作る段 |
| `Nonce`・`Iss`・`Aud`・`Alg`・`Azp` | OIDC の照合 |
| `AccessTokenAudience`・`UserinfoSubject` | OAuth 2.0 の照合 |
| `StartSelectionBinding` / `FlowResultBinding` | 開始の入口 / `completion_target` |
| `State`・`SingleUse`・`FlowExpiry` | `flow_store` |
| `StableSubject`・`SecretRedaction` | 型（`ExternalSubject`・各型の `Debug`） |
| `DisabledConnectionRejection` / `UniformOutwardRejection` | `connection_status` / `complete_error` |
| `PkceS256` / `UnsignedStrengthRejection` / `StepUpSatisfaction` | `pkce_exchange` / `oidc_strength` / `reauth_check`（完了の流れへの結線は #7168） |
| その他 | 拒否 |

「別の段」の行がここを通っても、その段が済んだことにはならない。表から照合の行が消えると、コンパイル時の下限の確かめで落ちる。

読み（Claude の読み・案で、決定ではない。人の確認待ち）:

- 記述子が無い場合も、方式の不一致と同じく拒否する。
- `nonce` を持つ流れ（OIDC で始めた流れ）は、OAuth 2.0 の照合を拒否する。
- OAuth 2.0 の発行先は接続の `client_id`、`userinfo` の識別子は `assertion.subject()` と照らす。
- 発行先を観測できない根拠は拒否する（`D-2026-12-17-5` の (5)(b) は未決。厳しい側）。`PLG-14` の「弱い根拠として扱う」経路は作らない。
- OAuth 2.0 は `assertion.issuer()` を照らす値が接続に無いので、常に拒否する（`EvidenceMismatch`。厳しい側）。接続への識別子の名前空間の追加は `D-2026-12-27-1` で決まり、当てる方式・名前・形は未決（同 (5)(c)）。
- OIDC の照合の順は、表の行の順の `nonce`・`iss`・`aud`・`alg`・`azp` に変わった。単独の失敗の分類は変えていない。
- 流れの接続が登録簿に無いときの分類は、`ConnectionMismatch` から `ConnectionUnknown` に変わった。

監査の後の修正: 独立の監査（AI による一次監査。人のレビューではない）で中 3・低 3 が出た。中 3 件と低 2 件を直し、残る低 1 件（開始と別の登録簿を渡せる点）は下の「残り」に置いた。再監査は高 0・中 0・低 4 で、低の文と試験を直した。

- 中: OAuth 2.0 が、外部 Identity の鍵の一部の `issuer` を照らさずに印を出していた。名前空間の項目ができるまで拒否する。項目の照合のコードと試験は残した。修正前の `main` も OAuth 2.0 の根拠は通していない。
- 中: 登録済みの接続が 2 件ある取り違えの試験が無かった。OIDC は 2 件を両方の順で登録して正常系と相手の `iss`・`aud` の拒否を、OAuth 2.0 は `client_id` の違う 2 件で項目の照合を見る。
- 中（以前からの分）: `verify_evidence` が接続の状態の印を求めていなかった。`ConnectionActiveVerified` を引数に足し、同じ流れでなければ `FlowMismatch` で拒否する。`nonce` の照合に `BrowserBindingVerified` が要るので両方を受ける（この分類を使うのは Claude の読み）。
- 低: 行の受け持ちの期待値を、表の根拠 ID から導かず項目名で直接並べた。
- 低: この節を今の形に合わせた。

残り:

- OAuth 2.0 の外部ログインは、名前空間の項目ができて `assertion.issuer()` を照らすまで通らない。
- `PLG-14` は、発行先を観測できない根拠の拒否と項目の照合まで。「弱い根拠」の経路は無い。
- 接続の状態の印を、Plugin の検証の呼び出しと本人・連結の作成に求めることは未対応（#7168）。`PLG-40` を満たしたとは扱わない。
- 開始と同じ登録簿を渡すことは完了の入口の責務（#7168）。この関数では防げない。
- Plugin の trait・型の公開・`VerificationScope` の受け渡し（#7788）。
- 契約テストの組の割り当てと実行（#5437・#5438）、件数をそろえた負の試験（#5439）。
- 公開の `RegisteredConnection::new` があるので、開始の側の固定は登録済みの保証にならない。置き換えは未対応。（→ 2026-12-29: 削除した。開始は `ConnectionRegistry` だけから固定する。入口は crate 内のまま）
- SAML の照合（`D-2026-12-19-12`）。同じプロセスの Plugin が偽の観測値を作ることは防げない（`PLG-22`）。

走査の表: `free_text_judgement_scan.rs` の `OAuthEvidence` の行の理由文を、本体が読む形に直した。

監査の後の変異（同じコマンドが終了コード 101 になり、戻して `cmp` で一致を確かめた）: 期待値を根拠の `iss` に合う接続から取る（無ければ流れの接続）、OAuth 2.0 の `issuer` の拒否を外す、別の流れの印の拒否を外す、発行先の比較・`userinfo` の識別子の比較・`nonce` を持つ流れの OAuth 2.0 での拒否を外す。

修正前の変異（`cargo test -p fandhe-auth-core --locked --lib external_` が終了コード 101 になり、戻した）: OIDC の表の `Iss` の実行時の行を外す（コンパイル時の下限）、`Azp` を「別の段」へ移す、照合の無い行を合格にする、記述子の方式の確認を外す、発行先の比較を外す、`userinfo` の識別子の比較を外す、接続を `assertion.connection_id()` で引く、`nonce` を持つ流れの OAuth 2.0 での拒否を外す。

6/10 の実行結果（監査の前。2026-12-28。基準は `origin/main` の `07eec5d30`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked`・`make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 7614・failed 0・ignored 389） |
| `make secret-scan` | 終了コード 0（0 件。記録を分けた直後はファイル名の当たり 2 件で、書き方を直した） |
| `make secret-expose` | 終了コード 0（201 件で変化なし） |
| `API_BASELINE_REV=<基準> make api-diff` | 終了コード 2（`cargo-public-api` が無く未検証） |
| `make method-add` | 終了コード 2（検査不能。M0）。合格ではない |
| `make non-exhaustive` | 終了コード 2。この段で変えたファイルの指摘は 0 |

この段は実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施。合格は〔モック〕の範囲で、確定の根拠にしない。

追記（2026-12-28。#7788。上の文は記録した時点のもの）: 接続に名前空間の項目を足し、OAuth 2.0 の根拠は `assertion.issuer()` が一致し、同じ流れのコード交換の印があれば印が出るようになった（接続の登録の検査の記録の #7788 の節）。

監査の後の修正の実行結果（2026-12-28）: `cargo fmt --check`・`cargo clippy --locked -p fandhe-auth-core --all-targets -- -D warnings`・`cargo test --locked --no-fail-fast -p fandhe-auth-core`（passed 4189・failed 0）・`make secret-scan` は終了コード 0。`make test` などは流し直していない。修正後の監査は未実施。

## 7/10（#5437）: 方式ごとの契約テストの組の割り当て

`crates/db-tests/src/suite/plugin/assignment.rs` に、組の割り当ての表と引く関数を置いた。目印は `// method-check: suite`（形と置き場は `D-2026-12-25-1` の (3)(d)）。全て crate 内で、公開 API は増やしていない。型・関数・ファイルの名前は仮称で〔提案〕、人の確認待ち。`PLG-36`・`PLG-43`・`PLG-44` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

- 引数は方式だけで、戻り値は共通の組と方式の組の 2 要素。組が無い方式は `None`（共通の組だけを返さない）。
- 表は `PLG-36` の「割り当ての一覧」の写しで、2026-12-28 に spec の pin `e9731554` の行と 1 行ずつ照合した（Claude の照合で、人の確認ではない）。行の ID は一致した。
- 組を流す側（`plugin_report`）は表をまだ読まない。結線は #5438。→ TASK-743 の `-registration-check` の記録の 8/10。

今のケース表と一覧の差（ケースは動かしていない）:

- `PLG-13/evidence` は共通の表にある。一覧の `PLG-13` は OAuth の組で、`PLG-43`（共通の組）の種別の部分も同じケースで見る。
- `PLG-30/id-token-claims` は OIDC の表にある。一覧の `PLG-30` は共通の組。
- `PLG-24/descriptor`・`HOST-8/allowlist`・`LIB-7/transport` は一覧に無い行のケース。

見るケースが無い行（充足ではない）:

| 組 | 行 | 追跡先 |
| --- | --- | --- |
| 共通 | `PLG-2`〜`PLG-4`・`PLG-12`・`PLG-29`・`PLG-32`・`PLG-40`〜`PLG-42`、`PLG-5` の `state`・結び付けの値の保存（`state` が認可要求に載ることだけは方式の組のケースが見る） | `t718-plugin-suite.md` の対応表の追跡先 |
| OIDC・OAuth | `PLG-16`・`PLG-42` | `TASK-743` |
| SAML | 全行（組は 0 件） | `TASK-743` |

ケースがある行も、`t718-plugin-suite.md` の対応表のとおり多くは一部だけを見る。1/10 の記録が本 issue に送った `PLG-20`・`PLG-21` は共通の組の行に置き、`PLG-41` はケースの無い行、`PLG-5` の結び付けの値の保存は上の表のとおり。

`make method-add`:

- `method_check_tests.rs` の文字列 1 つを enum の定義と数え、M0 の検査不能になっていた。文字列を `concat!` で分けた（値は同じ）。
- 終了コード 0 は、目印が読め、足した方式の欠けが無いことまで。基準の 3 方式の行の欠けは見ないので、それは表の試験が受け持つ。

残り: 組の実行への反映と版の照合（#5438）、件数をそろえた負の試験（#5439）、`make method-add` の `make check`・CI への結線と名前の確定（人が決める）。core の検査表の `suites` との一致は機械で突き合わせていない。→ 反映と照合は TASK-743 の `-registration-check` の記録の 8/10。

変異（`cargo test --locked -p fandhe-auth-db-tests --lib assignment` が終了コード 101 になり、戻して `cmp` で一致を確かめた）: 共通の `PLG-21` の行を外す、SAML の腕を `None` にする、OAuth の腕に OIDC の組を返す、`PLG-13` を OAuth から共通へ移す、行のケース名を 1 文字変える。使い捨ての複製で列挙子を 1 つ足すと、同じ走査が M1・M2 の違反（終了コード 1）になった。

この段は実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施。合格は〔モック〕の範囲で、確定の根拠にしない。

7/10 の実行結果（2026-12-28。基準は `origin/main` の `4d6cf41d3`）:

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make check`・`make test-hooks` | 終了コード 0（test-hooks は passed 4474・failed 0） |
| `make test` | 終了コード 0（passed 7619・failed 0・ignored 389） |
| `make method-add` | 終了コード 0（`violations=0 cannot-inspect=0 added=0`） |
| `make secret-scan`・`make secret-expose` | 終了コード 0（0 件・201 件で変化なし） |
| `make db-contract`・`make secret-impl` | 終了コード 0 |

2026-12-28 追記（#5440）: 検査表と照合の使い方と全体の確認は `docs/records/task-743-usage.md` にある。
