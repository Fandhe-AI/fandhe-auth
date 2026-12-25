# TASK-792 署名鍵の部品の依存の検査と、外部 IdP の JWT の拒否の記録

`TASK-792` の記録の置き場。根拠は `SIGN-62`・`SIGN-63`（どちらも検討中）。6 段のうち、2/6（#5342）〜6/6（#5346）の節がある。
1/6（#5341）の内容は契約の文書 `docs/rules/makefile/sign-deps-contract.md` にある。

この文書は時点の記録で、規則の正本ではない。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
`LIB-15` の判定の記録にも、置き場の移し替えの確認（`D-2026-12-03-20` の (4)(c)(i)）の記録にも当たらない。
spec の本文は転記せず ID で引く。

## 2/6 依存の検査の結果（#5342）

### 1. 目的と範囲

- 1/6 で入れた依存の検査（`make sign-deps`。契約は `docs/rules/makefile/sign-deps-contract.md`）を流し、結果と対象の部品の一覧を記録する。
- 関連する ID: `SIGN-41`・`SIGN-42`・`DPOL-1`・`LIB-2`。
- 範囲外: `SIGN-63` の試験（#5343〜#5345）、検査と試験の文書化と全体の実行（#5346）。

### 2. 基準

- 実行した日: 2026-12-23。
- base: `origin/main` の `f805e5e2`。
- spec の pin: `e28b49f5e2c91de86b8f8f6541a26b7ee8ae07a7`（`docs/spec`）。`SIGN-62` の行と `TASK-356`・`TASK-792` の見出しは、この ref を GitHub の API で読んだ。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 実行したコマンドと結果

| 順 | 対象 | コマンド | 終了コード・結果 |
|---|---|---|---|
| 1 | `gate` の 4 crate の依存 | `make sign-deps` | 0。自己試験 G1〜G8 合格、各 crate 0 件 |
| 2 | `core` の木（補助の照合） | `cargo tree --locked -p fandhe-auth-core --all-features -e normal,build --target all --prefix none` | 0。該当 0 件 |
| 3 | `db-tests` の木 | 同上（`-p fandhe-auth-db-tests`） | 0。該当 0 件 |
| 4 | `adapter-pg` の木 | 同上（`-p fandhe-auth-adapter-pg`） | 0。該当 0 件 |
| 5 | `minimal-host` の木 | 同上（`-p fandhe-auth-minimal-host`） | 0。該当 0 件 |
| 6 | workspace の member | `cargo tree --locked --workspace --depth 0 --prefix none --format '{p}'` | 0。14 件 |

順 2〜5 は script と別の数え方で、各行の 1 列目（crate 名）を、`scripts/check-lib-deps.sh` の区分 `http` の名前
（完全一致 12 件と接頭辞 `fandhe-backend-` の 1 件）に照らして数えた。script は `-e features,normal,build` で流す。

順 1 の出力（全行）:

```text
[check-sign-deps.sh] selftest ok (G1-G8)
[check-sign-deps.sh] scan fandhe-auth-core: 0
[check-sign-deps.sh] scan fandhe-auth-db-tests: 0
[check-sign-deps.sh] scan fandhe-auth-adapter-pg: 0
[check-sign-deps.sh] scan fandhe-auth-minimal-host: 0
[check-sign-deps.sh] ok: no HTTP framework dependency in signing key crates (SIGN-62)
```

### 4. 対象の部品の一覧

`SIGN-62` の仮称（`KeyStore`・`SigningKeyProvider`）と下の型名の対応は、書き手の読みで、決定ではない。

(A) script の所在の表（`SENTINELS`）にある 7 件。順 1 で、表の全ファイルと固定の文字列があることも確かめられている。

| crate | ファイル（`src/` から） | 部品 | 役割 |
|---|---|---|---|
| `core` | `db_contract/signing_key.rs` | `SigningKeyStore`（ほかに `NewSigningKey`・`SigningKeyId`） | 登録・有効な鍵の切り替え・有効な kid の読み取りの契約 |
| `core` | `es256_sign.rs` | `Es256SignPort`・`sign_es256` | ES256 の署名の口 |
| `core` | `rs256_sign.rs` | `Rs256SignPort`・`Rs256SigningKey`・`sign_rs256` | RS256 の署名の口 |
| `core` | `jws_issue.rs` | `issue_compact`・`IssueKeys`・`issue_for_client` | 署名の口を使う発行の組み立て |
| `db-tests` | `contract/signing_key.rs` | `cases<S: SigningKeyStore>` | 契約テスト |
| `adapter-pg` | `signing_key.rs` | `PgSigningKeyStore`・`install_signing_key_schema` | PostgreSQL での実装 |
| `minimal-host` | `memory_store/ops.rs` | `impl SigningKeyStore for MemoryStore` | メモリでの実装 |

(B) 所在の表に無いが、`gate` の crate にあるため依存の検査の範囲に入るもの（例で、網羅ではない）。

- `minimal-host` の `memory_store/signing.rs`（登録と切り替えの状態変更の中身）
- `core` の `signing_alg.rs`（`SigningAlg`）

(C) `out` の crate にある、名前の似たもの（区分は変えていない。見直すかは人が決める）。

- `rp-stub` の `AssertionSigningKey`: RP の側のアサーションの鍵を持つ試験用の代役
- `client`・`plugin-oidc` の JWKS: 検証側の公開鍵

(D) まだ無いもの。この結果はそれらを含まない。

- 本番の署名の口の実装（コード内の印は `TODO(#436)`。#436 は閉じている）
- JWKS の公開（`TASK-356`）

### 5. crate の区分

| 区分 | 件数 | crate（接頭辞 `fandhe-auth-` を除く） |
|---|---|---|
| `gate`（合否に入れる） | 4 | `core`・`db-tests`・`adapter-pg`・`minimal-host` |
| `out`（対象外） | 10 | `secret`・`client`・`plugin-oidc`・`rp-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`・`backend` |

正は `docs/rules/makefile/sign-deps-contract.md`。区分は暫定で、理由は同ファイルにある。

### 6. 限界

- 見たのは依存の有無だけ。`SIGN-62` のうち、拡張点の中の DB・ネットワークへの接触の走査と、状態変更を鍵管理部だけが行うことは見ていない。
  関係する Issue は `TASK-348` の #1187・#1188（実行した日にどちらも open）。受け先とするかは人が決める。
- 表に無い名前の枠組み、dev の依存、組込み先の実装と最終バイナリは見えない。
- `--all-features` は解決を見るだけで、本番の構成の監査ではない（`DPOL-31`）。
- 署名と鍵の置き場の予定は任意の別 crate だが、今の行が有効なまま（`D-2026-12-03-20` の (4)(c)）。
- 合格は `SIGN-62` を確定にせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない。

### 7. 気づき（この段では直さない）

- 本番の署名の口の実装を指す `TODO(#436)` の追跡先（#436）は閉じている。付け替えるかは人が決める。

### 8. 受け入れ条件との対応

| 受け入れ条件（#5342） | 対応 |
|---|---|
| 検査が通る | 3 章の順 1（終了コード 0） |
| 結果の出力を記録している | 3 章の出力 |
| 対象の部品が一覧になっている | 4 章 |

判定: （空。人が記入する）

## 3/6 外部 IdP の `iss` を持つ JWT の負の試験の入力（#5343）

### 1. 目的と範囲

- `SIGN-63`（検討中）の (a) の試験に使う入力を用意する。(a) は、外部 IdP の `iss` を持つ JWT を自社の発行者の検証部へ提示する操作。
- 範囲外: 入力を検証部に掛けて拒否を確かめること（4/6。#5344）、ログ・誤り応答の漏れの確認（5/6。#5345）、文書化と全体の実行（6/6。#5346）。

### 2. 基準

- 実行した日: 2026-12-24。
- base: `origin/main` の `049c5582`。
- spec の pin: `09d2bfa4d161b2d82420658d1116a418ca07e9a9`。`SIGN-63` の行はこの ref を GitHub の API で読んだ。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)。

### 3. 入力

置き場は `crates/core/src/jws_verify/external_iss_tests.rs`。

| case id | 外部の `iss` | 狙い |
|---|---|---|
| `host_only` | `https://idp.example.com` | ホストだけの形 |
| `tenant_path` | `https://idp.example.com/tenant-a/v2.0` | テナントを含むパス |
| `realm_path` | `https://idp.example.com/realms/main` | 領域を含むパス |
| `trailing_slash` | `https://idp.example.com/` | 末尾の `/` |
| `no_scheme` | `idp.example.com` | スキームなし |
| `own_as_prefix` | `https://issuer.example.idp.example.com` | 自社の値で始まる |
| `own_host_in_path` | `https://idp.example.com/issuer.example` | 自社のホスト名を含む |

- 自社の値は `https://issuer.example`。行ごとに種別 3 × 方式 2 × 2 件（件数は要件の値ではない）。
- 対照（自社の `iss`）と違うのは `iss` だけ。鍵・`kid`・`typ`・`aud`・期限・必須のクレームは揃える。
  外部 IdP の ID トークンの実際の形は、`iss` の照合より前の検査で落ちうるので、この段の入力には入れていない。
- 鍵とトークンは試験の実行時に作る。JWT の文字列はコミットしない。

### 4. 実行したコマンドと結果

自己検査は 3 件。表の形、対照との差が `iss` だけであること、対照が 2 段を通り外部の入力が署名の段を通ることを見る。

| 順 | コマンド | 終了コード・結果 |
|---|---|---|
| 1 | `cargo test -p fandhe-auth-core --locked external_iss` | 0。3 件合格 |
| 2 | 順 1 で `host_only` の値を自社の `iss` に変えた場合（戻した） | 101。表の形の試験が失敗 |
| 3 | 順 1 で外部の行だけ `aud` を変えた場合（戻した） | 101。差が `iss` だけかを見る試験が失敗 |
| 4 | `cargo test -p fandhe-auth-core --locked jws_verify` | 0。162 件合格、失敗 0 |
| 5 | `make lint`・`make build`・`make test`・`make check` | いずれも 0 |
| 6 | `make secret-scan` | 0。検出 0 件 |
| 7 | `make html-scan` | make は 2（走査の script は 1 = 違反あり）。違反 242 件で、この段の変更を外した `049c5582` と同じ件数。この段のファイルは出ない |

### 5. 限界と残り

- 拒否はまだ確かめていない（4/6）。RS256 は合成の署名と既知の組の口〔モック〕。
- 外部 IdP の実際の形の入力を足すか、`client` の薄い検証部にも掛けるかは、4/6 で判断する。
- `SIGN-63` の (b) と (c) は、6 段の Issue の題と受け入れ条件からは受け先を読み取れない（書き手の読み）。
  (c) の `AuthConfig::validate` は未実装（実装の Issue の #5294 は実行した日に open）。受け先は人が決める。
- 自己検査の合格は `SIGN-63` を確定にせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない。

### 6. 受け入れ条件との対応

| 受け入れ条件（#5343） | 対応 |
|---|---|
| 入力が 3 件以上ある | 3 章の 7 件 |
| 外部の `iss` の例を含む | 3 章の表 |
| 秘密値を含まない | 鍵とトークンは実行時に作る。4 章の順 6 |

判定: （空。人が記入する）

## 4/6 外部 IdP の `iss` を持つ JWT を検証部が受理しないことの確認（#5344）

### 1. 目的と範囲

- 3/6 の入力を本体の検証部（`verify_compact` → `check_claims`）に最後まで通し、受理 0 件と拒否の理由を確かめる。`SIGN-63`（検討中）の (a) だけを扱う。
- 本番のコードは変えていない。試験は `crates/core/src/jws_verify/external_iss_rejection_tests.rs`。

### 2. 基準

- 実行した日: 2026-12-24。
- base: `origin/main` の `550aff38`。
- spec の pin: `09d2bfa4d161b2d82420658d1116a418ca07e9a9`。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)。

### 3. 試験の内容と判断

- 陽性対照: 自社の `iss` の全件が、同じ鍵・口・設定・時刻で 2 段とも通る。
- 外部の入力は 7 行 × 種別 3 × 方式 2 × 2 件の 84 件（件数は要件の値ではない）。受理 0 件、理由は 84 件とも `iss_mismatch`。
- 署名の口の呼び出し（ES256 と RS256 の合計。対照の分は除く）が 84 回で、拒否は署名の段を通った後。
- 次の読みと判断は Claude の案で、決定ではない。
  - 「理由が揃っている」は、外部の `iss` の形・種別・方式によらず理由が 1 種類、と読んだ。
  - 外部の鍵・`kid`・`typ` を持つ実際の形の入力は足さない。`iss` より前の段で別の理由で落ち、`iss` の照合の試験にならない。
    各段の拒否は `key_mixup_tests`・`external_typ_tests` にあり、`aud`・期限も誤るときに理由が `iss_mismatch` になる順序は
    `claims_stage_tests::check_order_is_iss_then_aud_then_exp` にある。今の入力は署名まで通る場合に当たる。
  - `client` の薄い検証部には掛けない。`client` は本体に依存できず（`LIB-16`）、入力を共有できない。
    `client` の `iss_mismatch` の試験は `SIGN-63` の証拠に数えない。

### 4. 実行したコマンドと結果

| 順 | コマンド | 終了コード・結果 |
|---|---|---|
| 1 | `cargo test -p fandhe-auth-core --locked external_iss` | 0。4 件合格 |
| 2 | 順 1 で `claims_stage.rs` の `iss` の照合を外した場合（戻した） | 101。新しい試験が失敗（84 件を受理） |
| 3 | 順 1 で照合を前方一致に緩めた場合（戻した） | 101。新しい試験が失敗（12 件を受理、72 件は `iss_mismatch`） |
| 4 | `cargo test -p fandhe-auth-core --locked jws_verify` | 0。163 件合格、失敗 0 |
| 5 | `make lint`・`make build`・`make test`・`make check` | いずれも 0 |
| 6 | `make secret-scan` | 0。検出 0 件 |
| 7 | `make html-scan` | make は 2（走査の script は 1 = 違反あり）。違反 247 件で base `550aff38` と同じ件数。この段のファイルは出ない |

### 5. 限界と残り

- RS256 は合成の署名と既知の組の口〔モック〕。
- `SIGN-63` の (b)（外部ログイン Plugin の側）と (c)（設定の検査）はこの段で確かめていない。(c) の実装の Issue の #5294 は実行した日に open。受け先は人が決める。
- `client` の薄い検証部にも同じ入力を足すかは、人の判断。
- 合格は `SIGN-63` を確定にせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない。

### 6. 受け入れ条件との対応

| 受け入れ条件（#5344） | 対応 |
|---|---|
| 負の試験が合格する | 4 章の順 1（受理 0 件） |
| 拒否の理由が揃っている | 3 章（84 件とも `iss_mismatch`） |
| `SIGN-63` に沿う | (a) だけ。(b)・(c) は 5 章の残り |

判定: （空。人が記入する）

## 5/6 拒否の経路にログと秘密が漏れないことの確認（#5345）

### 1. 目的と範囲

- 4/6 の拒否の経路から、トークンとその各部、外部の `iss`、設定の `iss`・`aud`、`kid` が外へ出ないことを確かめる。
  根拠は `SIGN-63`（検討中）の (a)、`SECR-11`・`SECR-23`・`AAUD-30`・`AAUD-31`。
- 本番のコードは変えていない。試験は `crates/core/src/jws_verify/external_iss_leak_tests.rs`。
  走査は `external_login/secrecy_scan.rs` を使い、試験専用のまま crate 内の別 module から使えるようにした。

### 2. 基準

- 実行した日: 2026-12-24。
- base: `origin/main` の `cdc7d158`。
- spec の pin: `09d2bfa4d161b2d82420658d1116a418ca07e9a9`。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)。

### 3. 試験の内容と判断

`core` はログも HTTP 応答も持たないので、受け入れ条件は次のように読んだ（Claude の案で、決定ではない）。

| 条件 | この段の確かめ方 |
|---|---|
| ログの走査が 0 件 | 組込み先が戻り値をそのまま書くログの代役〔モック〕の走査と、検証部の本番ソースに出力の語が無いこと |
| 誤り応答に内部の状態がない | 組込み先へ返せる材料（`reason()`）が固定値であること。応答そのものは組込み先が作る（`LIB-1`） |

- 代役の行は、`reason()` と、拒否・署名の段の印の `{:?}`・`{:#?}`。84 件の全行を、件ごとの登録簿
  （トークン全体・復号したヘッダとペイロード・署名部・外部の `iss`・設定の `iss`・`aud`・`kid`）で走査して 0 件。
- 応答の材料は全件 `iss_mismatch`、拒否の `Debug` は `IssMismatch`。署名の段の印の `Debug` は種別 × 方式で決まり、
  外部の `iss` の行に依らない。ES256 の鍵と署名を作り直しても同じ（RS256 の合成の鍵・署名と `kid` は固定値）。理由が区分ごとに違うことは `SIGN-5` のとおりで、変えていない。
- ソースの走査の試験は、本番ソースを取り込むので `#[cfg(test)]` の範囲（`mod source_scan`）に置く。
- 走査は `jws_verify.rs`・`signature_stage.rs`・`claims_stage.rs`・`claim_sets.rs`・`claim_sets/logout.rs`・`org_id_policy.rs` と、
  バイト列を渡す先の `dpop/base64url.rs`・`dpop/json_shape.rs`・`dpop/claims.rs` が対象。
  行頭の `#[cfg(test)]` の付く項目とコメント行を除く。項目の終わりを字面で決められない形は失敗にする。
  本番の子モジュール（可視性の指定は問わない）が対象の一覧に無いと失敗する。
- 走査の検出力は、同じ登録簿で漏れる形（トークンの文字列・バイト列、ヘッダ・ペイロード・署名部、各識別子を入れた文言）を試験の中だけで作って確かめる（`AAUD-31`）。

### 4. 実行したコマンドと結果

| 順 | コマンド | 終了コード・結果 |
|---|---|---|
| 1 | `cargo test -p fandhe-auth-core --locked external_iss` | 0。10 件合格 |
| 2 | 順 1 で署名の段の印の `Debug` にペイロードの部を足した場合（戻した） | 101。ログの代役の試験と固定値の試験が失敗 |
| 3 | 順 1 で `claims_stage.rs` に `eprintln!` を足した場合（戻した） | 101。ソースの走査の試験が失敗 |
| 4 | `cargo test -p fandhe-auth-core --locked jws_verify` | 0。175 件合格、失敗 0 |
| 5 | `cargo test -p fandhe-auth-core --locked external_login` | 0。232 件合格、失敗 0 |
| 6 | `make lint`・`make build`・`make test`・`make check` | いずれも 0 |
| 7 | `make secret-scan` | 0。検出 0 件 |
| 8 | `make html-scan` | make は 2（走査の script は 1 = 違反あり）。違反 254 件で base `cdc7d158` と同じ件数。この段のファイルは参考の警告（`T:`）だけで、合否に入らない |
| 9 | 順 1 で `dpop/json_shape.rs` に `eprintln!` を足した場合（戻した） | 101。ソースの走査の試験が失敗 |

### 5. 限界と残り

- ログの代役は〔モック〕で、`tracing`・`log` の実経路と実環境のログ・ダンプは見ていない。RS256 は合成の署名と既知の組の口〔モック〕。
- 署名部は base64url の文字列として照合し、復号したバイト列の形では照合していない。
- ソースの走査は字句だけで、`panic!`・`expect` の文言や、一覧の外の出力の手段は見えない。
  一覧のファイルが `use` する先は自動では辿らない。
- 復号した JSON を文字列の `Debug` で出すと引用符がエスケープされ、ヘッダとペイロードの生の形には一致しない。
- 値の一部だけの漏れは走査では拾えず、面が固定値であることで見ている。
- `SIGN-63` の (b)・(c) と `client` の薄い検証部は、この段で確かめていない。
- `security-auditor` による監査はこの段の実装者からは呼べず、行っていない。実装者の自己確認だけである。
- 合格は `SIGN-63`・`SECR-23` を確定にせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない（`CG-2`）。

### 6. 気づき（この段では直さない）

- `VerifierConfig`・`VerifyIssuer`・`VerifyAudience` は `derive(Debug)` で、期待する `iss`・`aud` を印字する。
  拒否の経路が返す値ではないので面に入れていない。変えるかは人が決める。
- 3/6・4/6 の節が open と書いた #5294 は、この段を書いた時点で closed（前の節は書き換えない）。`SIGN-63` の (c) が満たされたかは確かめていない。

### 7. 受け入れ条件との対応

| 受け入れ条件（#5345） | 対応 |
|---|---|
| ログの走査の検出が 0 件 | 3 章の代役とソースの走査（4 章の順 1） |
| 誤り応答に内部の状態がない | 3 章の固定値（本体が返す材料まで） |
| 試験が合格する | 4 章の順 1・順 6 |

判定: （空。人が記入する）

## 6/6 検査と試験の使い方と全体の確認（#5346）

### 1. 目的と範囲

- 1/6〜5/6 で入れた検査と試験の使い方を文書にし、最新の base で全体を流した結果を記録する。コード・試験・scripts・CI は変えていない。

### 2. 基準

- 実行した日: 2026-12-24〜25。
- base: `origin/main` の `d2fa54fd`。
- spec の pin: `09d2bfa4d161b2d82420658d1116a418ca07e9a9`。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 検査と試験の使い方

| 名前 | 確かめること・置き場 | 流し方（CI のジョブ） | 失敗の読み方 |
|---|---|---|---|
| 依存の検査 | `gate` の crate に HTTP の枠組みの依存が無い。`scripts/check-sign-deps.sh` | `make sign-deps`。`make lint` の末尾でも流れる（`lint`） | script の 1 は違反か自己試験の失敗、2 は検査不能。make 経由の失敗は make の終了コード 2 |
| 検査の回帰 | 依存の検査の判定と `make lint` への結線。`scripts/hooks/test-hooks-36.sh` | `make test-hooks`（`test-hooks`） | `not ok` の行。cargo が無いとローカルは SKIP（合格に数えない） |
| 外部の `iss` の試験 | 入力・拒否・漏れ。`crates/core/src/jws_verify/` の `external_iss_tests.rs`・`external_iss_rejection_tests.rs`・`external_iss_leak_tests.rs` | `cargo test -p fandhe-auth-core --locked external_iss`。`make test` にも入る（`build-test`） | 失敗した試験名。0 件の実行は合格にしない |

直すときの入口は次のとおり。

- 署名鍵の部品を移す・改名する、workspace の member を足す: 契約の文書と、script の `SENTINELS`・区分の表。
- 外部の `iss` の形を足す: `external_iss_tests.rs` の表。
- 検証部の本番ソースを足す: `external_iss_leak_tests.rs` の対象の一覧。

### 4. 段と PR

| 段 | Issue | PR |
|---|---|---|
| 1/6 依存の検査 | #5341 | #7667 |
| 2/6 検査の結果 | #5342 | #7670 |
| 3/6 試験の入力 | #5343 | #7720 |
| 4/6 拒否の確認 | #5344 | #7735 |
| 5/6 漏れの確認 | #5345 | #7803 |
| 6/6 文書と全体の確認 | #5346 | この追記の PR |

### 5. 行と証拠の対応

| 行と範囲 | 証拠 |
|---|---|
| `SIGN-62`: 本体の依存に HTTP の枠組みが 0 件 | `make sign-deps` |
| `SIGN-62`: 拡張点の中の DB・ネットワークへの接触の走査 | 証拠なし |
| `SIGN-62`: 状態変更を鍵管理部だけが行う | 証拠なし |
| `SIGN-63` (a): 自社の検証部が外部の `iss` の JWT を受理しない | 3 module の試験（RS256 は〔モック〕） |
| `SIGN-63` (b): 自社の `iss` を外部ログイン Plugin へ提示 | 証拠なし。`plugin-oidc` の `PLG-9` の試験は自社の発行者の値を対象にしないので数えない |
| `SIGN-63` (c): 設定の検査が拒否 | 証拠なし。`crates/core/src/auth_config*` に issuer の検査は見当たらない |

### 6. 実行したコマンドと結果

「全検査が通る」の対象は順 1〜7 とした（Claude の読みで、決定ではない）。

| 順 | コマンド | 終了コード・結果 |
|---|---|---|
| 1 | `make sign-deps` | 0。自己試験 G1〜G8 合格、`gate` の 4 crate が各 0 件 |
| 2 | `cargo test -p fandhe-auth-core --locked external_iss` | 0。passed 10 / failed 0 / ignored 0 |
| 3 | `cargo test -p fandhe-auth-core --locked jws_verify` | 0。passed 175 / failed 0 / ignored 0 |
| 4 | `make lint` | 0 |
| 5 | `make build`・`make test` | いずれも 0。test は passed 6010 / failed 0 / ignored 276 |
| 6 | `make test-hooks` | 0。passed 4401 / failed 0。`sign-deps` の 19 件は合格で、SKIP ではない |
| 7 | `make check`・`make secret-scan`（この追記の後） | いずれも 0。`secret-scan` は検出 0 件 |

合否の対象に入れないもの。

| 順 | コマンド | 結果 |
|---|---|---|
| 8 | `make html-scan` | 合格していない。make は 2（script は 1 = 違反あり）、違反 259 件。この段は `crates/`・`scripts/` を変えていないので、この段による増加は無い。`make check` へ未結線のため対象から外した |

順 8 の追跡先: `.claude/rules/verification.md` は `make check` への結線を #5802 とするが、#5802 はこの節を書いた日に closed で、`task-771-nojs-test-spec.md` の 12 章は結線していないと記録する。親の #5794（`TASK-771`）は open。受け先とするかは人が決める。

順 1 の出力（全行）:

```text
[check-sign-deps.sh] selftest ok (G1-G8)
[check-sign-deps.sh] scan fandhe-auth-core: 0
[check-sign-deps.sh] scan fandhe-auth-db-tests: 0
[check-sign-deps.sh] scan fandhe-auth-adapter-pg: 0
[check-sign-deps.sh] scan fandhe-auth-minimal-host: 0
[check-sign-deps.sh] ok: no HTTP framework dependency in signing key crates (SIGN-62)
```

### 7. 残りと関係する Issue

次は関係しうるもので、受け先とするかは人が決める。状態はこの節を書いた日のもの。

| 残り | Issue |
|---|---|
| `SIGN-63` の (b)、自社と外部の応答を区別する契約 | #5722・#5723・#5730（`TASK-740`。open） |
| `SIGN-63` の (c) | #5297・#5300（`TASK-726`。open）。骨組みの #5294 は closed |
| `SIGN-62` の呼び出しの走査 | #1187・#1188（`TASK-348`。open） |

`client` の薄い検証部（4/6）、本番の署名の口と閉じている `TODO(#436)` の追跡先（2/6）は、前の節のとおり残る。
`VerifierConfig`・`VerifyIssuer`・`VerifyAudience` の `derive(Debug)`（5/6 の節の 6 章）も残り、変えるかは人が決める。

### 8. 限界

- 合格は `SIGN-62`・`SIGN-63` を確定にせず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない（`CG-2`）。
- ignored の試験は未検証。
- `security-auditor` による監査はこの段の実装者からは呼べず、行っていない。実装者の自己確認だけである。

### 9. 受け入れ条件との対応

| 受け入れ条件（#5346） | 対応 |
|---|---|
| 文書がある | 3 章・5 章 |
| 全検査が通る | 6 章の順 1〜7（順 8 は対象外） |
| 結果の出力を記録している | 6 章 |

判定: （空。人が記入する）
