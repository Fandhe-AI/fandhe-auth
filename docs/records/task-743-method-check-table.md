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
