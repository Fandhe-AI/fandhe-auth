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
組は `PLG-36` の割り当ての一覧に照らした。CI には載せない。

| 表の項目の根拠 ID | 組 | `PLG-36` の割り当て |
|---|---|---|
| `PLG-1`〜`PLG-3`・`PLG-5`（`state`）・`PLG-15`・`PLG-29`・`PLG-38`・`PLG-40`・`PLG-42`（共通）・`PLG-43` | 共通 | 一致 |
| `PLG-5`（`nonce` は `PLG-7`）・`PLG-6`〜`PLG-10`・`PLG-42`（OIDC） | OIDC | 一致 |
| `PLG-6`・`PLG-14`・`PLG-42`（OAuth） | OAuth | 一致 |
| `PLG-33`・`PLG-34`・`PLG-42`（SAML） | SAML | 一致 |

差と読み（Claude の読みで、決定ではない）:

- `PLG-36` の割り当てにあり、`PLG-41` の検査の一覧に無い行（`PLG-4`・`PLG-12`・`PLG-13`・`PLG-16`・`PLG-20`・`PLG-21`・`PLG-30`・`PLG-32`・`PLG-39`）は表に足していない。
- SAML の契約テストの項目には、`PLG-36` の追記の否定の試験の最小の 4 種類（署名の包み替え・parser の解釈の差・コメントの差し込み・KeyInfo の鍵を使わせる入力。`D-2026-12-19-8` の (3)(b)）を置いた。種類ごとの具体の入力は未決。
- `HOST-17` は登録の共通の項目の根拠に入れた（組の割り当ての対象の行ではない）。
- `iss`・`aud` は本体の実行時と契約テストの両方（`D-2026-12-19-6` の (3)(c)）、`alg`・`azp` も両方に行を置いた（`D-2026-12-19-4` の (3)(b)）。
- OAuth の固有の項目に `state` の照合は無い（冒頭の表のとおり）。開始と完了の結び付けは共通の項目で見る。

## 3. 残り

- 各項目の検査の実行と欠けたときの拒否: #5432・#5433。`VerifiedEvidence` と照合: #5435・#5436。組の割り当てと組の目印: #5437・#5438。
- SAML の表を置いても、登録の口の SAML の拒否は変えていない。
- 公開する名前の確定、検査表を crate の外へ公開するか、SAML の署名方式の候補、`make method-add` の結線は未決。

## 4. 実行結果（2026-12-26）

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6474・failed 0・ignored 309） |
| `make test-hooks` | 終了コード 0（passed 4455・failed 0） |
| `make method-add` | 終了コード 2（検査不能）。残るのは M2（契約テストの組の目印が無い）だけで、違反は 0。合格ではない |
| `make non-exhaustive` | 失敗（既存の NE1 違反 63 件）。足した `ClientSecretMethod` は理由の行で違反に数えられていない |
| `cargo semver-checks`（`core`・`plugin-oidc`。基準は `origin/main` との merge-base を `git archive` で展開） | どちらも終了コード 0 |
| `make api-diff`・`make lib-api` | 未検証（`cargo-public-api` が無い） |
