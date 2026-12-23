# TASK-324 `REQ-16` のポリシーの値の組み立ての記録

`TASK-324`（親 #1227）の記録の置き場。段ごとの節を各 issue が追記する。関連は `OCL-54`・`SIGN-50`・`OCL-59`・`SIGN-6`。
この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`OCL-54`・`SIGN-50` を満たしたとは言わない（未評価。`CG-2`）。
規則 1 の確認の記録にも、`LIB-15` の判定の記録にも当たらない。spec の本文と `REQ-16` 側の名前は写さず ID で引く。

## 1/6 ポリシーの値の型（#1228）

### 1. 型の形

- `crates/client/src/policy_values.rs` の `PolicyValues`（仮称。`pub(crate)`）が `iss`・`aud`・`typ`・許可する署名方式を持つ。
- 部品は薄い検証部の検査済みの型（`ExpectedIssuer`・`ExpectedAudience`・`TokenKind`・`AllowedAlg`）を使い、検査を二重に書かない。文字列を受ける入口は無い。
- 全て必須の引数で、`Default` と外から作る trait は置かない。空の許可リストは `PolicyRejected::NoAllowedAlg`。
- `VerifierPolicy` と分けた理由: `VerifierPolicy` は `max_token_len` も持ち、これは契約の 4 つの値の外（`TASK-370` の記録）。
  一本化するか受け渡すだけにするかは 6/6 で決める。

### 2. 受け入れ条件と根拠

- 4 つの値を持つ型: `policy_values/tests.rs`（読み戻し・全種別の空の許可リストの拒否・`typ` の固定値）。
- 署名の検証を自作しない: 型は値を持つだけで、暗号の計算も依存も足していない。`OCL-54` の字句のままでも、2026-12-12 の追記の読みでも成り立つと読む（記録者の読み）。網羅的な走査は 5/6。
- 走査: `derivation_scan.rs` の D3（外から作る口）と D6（認可の開始が触れない）の対象に `PolicyValues` を足した。

### 3. 限界・範囲外

- 本番の呼び出し元は無い。登録の設定からの組み立ては 2/6、discovery から導く経路の確かめは 3/6、`iss`・`aud`・`typ` の組み立て（`REQ-16` 向けの `typ` をアクセストークンに限ることを含む）は 4/6、走査と CI は 5/6、薄い検証部への受け渡しは 6/6。
- 試験と走査は発見的で、安全の確定ではない。

### 4. 未決（ここでは決めない）

- 渡す署名方式の本数（1 つか 2 つか）。
- `typ`・`aud` の出どころと、`iss` の一致をどこで確かめるか。
- 許可できない名前が混じる列の扱い（除外か拒否か）。
- `REQ-16` への依存の形（`TASK-672` の記録の 6/6 の前提 (b)）。

### 5. 判定

- 読んだ spec の版: 主 checkout の `docs/spec`（`9d9f12c`）の `OCL-54`・`SIGN-50`・`OCL-59`。この repo の pin（`e28b49f`）の本文はこの段の実装では読んでいない。
- 判定者・日付・結果: （空。人が記入する）

## 2/6 許可する署名方式の組み立て（#1229）

### 1. 組み立ての形

- `policy_values.rs` の `RegisteredAlgs`（仮称）が、RP の登録の設定が挙げる署名方式を表す。
- `PolicyValues::from_registration` はそれをそのまま許可する方式にする。方式を足さず、未設定を既定で補わない。
- `PolicyValues::new` は非公開にした。crate 内の本番の入口は `from_registration` だけである。
- 文字列からの変換は足していない。`AllowedAlg::from_exact_name` の呼び出し元を固定する走査（D2）の期待の表も変えていない。

### 2. 受け入れ条件と試験

- 登録の方式から許可する方式を作る: `ocl54_sign6_allowed_algs_are_exactly_the_registered_ones`（ES256・RS256・両方 × 全種別）。
- 未設定の拒否: `ocl59_unset_registration_is_rejected_without_a_default`。
- `iss`・`aud`・`typ` の読み戻し: `sign50_from_registration_keeps_iss_aud_typ`。
- 走査: `derivation_scan.rs` の D3 と D6 の対象に `RegisteredAlgs` を足した。
- 陰性の確かめ（手元で変えて戻した。コミットしていない）: 空のとき ES256 を補う形で 1 件、常に両方式を渡す形で 2 件の試験が失敗した。

### 3. 未決（ここでは決めない）

| 項目 | この段の扱い |
| --- | --- |
| 渡す方式の本数（`SIGN-5`・`SIGN-6` と `SIGN-50` の読みの差） | 決めない。登録が挙げたものだけを渡す。両方の場合の試験は、そのまま渡ることを見るだけ |
| 登録の方式が未設定のとき | 拒否する。`SIGN-1` の「指定なしは ES256」は発行側の規則と読み、RP 側に当てない（記録者の読み） |
| 許可できない名前が混じる列の扱い・文字列の変換の置き場 | この入口に届かないので未決。変換を足すときは D2 の表を人が見直す |
| 重複した方式 | そのまま渡す。許可の範囲は変わらない |

### 4. 限界・範囲外

- 本番の呼び出し元は無く、登録の設定の読み込みも無い。`RegisteredAlgs::new` に別の出どころの値を渡す誤りは型では防げない（確かめは 3/6 と人のレビュー）。
- 3/6〜6/6 は 1/6 の節のとおり。
- この段で `security-auditor` の監査は流していない。OWASP Top 10 の観点の確かめは実装の担当が自分で行った。試験と走査の合格は安全の確定ではない（`CG-2`）。

### 5. 判定

- 読んだ spec の版: この repo の pin（`e28b49f`）の `04-behavior/` の `OCL-54`・`OCL-59`（冒頭の一部）・`SIGN-1`・`SIGN-5`・`SIGN-6`・`SIGN-50`。
  `D-2026-10-17-61` の (3) は、これらの行の引用として読んだだけで、決定の本文は読んでいない。
- 判定者・日付・結果: （空。人が記入する）

## 3/6 discovery から導く経路の確かめ（#1230）

試験と記録だけの段で、本番の `.rs` は変えていない。

### 1. 読み

- 既にある走査（`thin_verifier/tests/derivation_scan.rs`）: D1（本番の discovery のメタデータの名指し 0 件）・D2（文字列から `AllowedAlg` を作る呼び出し 1 件）・D3（外から作る trait と derive 0 件）・D6（認可の開始が許可リストと署名方式の欄に触れない）。受け入れ条件の字句は D1 と D6 で数えていた。
- この段で足した確かめ: 登録の型へ別の出どころの値を渡す呼び出し（D11）、名前と方式の対応を別に書く形（D12）、D1・D6 の語を避けた名前の欄を `ProviderMetadata` に足す形（欄の固定）、出どころを変える対照の試験。D2 は型名を問わない検出に広げた。

### 2. 受け入れ条件と試験

| 見るもの | 試験 |
| --- | --- |
| 許可する方式・方針を作る入口の呼び出し（D11） | `ocl54_sign6_d11_allowlist_entry_points_match_the_expected_table` |
| 名前と `AllowedAlg` の対応が 1 箇所（D12） | `ocl54_sign6_d12_alg_names_are_mapped_in_one_place` |
| メタデータに署名方式の欄が無い | `ocl54_sign6_metadata_has_no_signing_alg_field` |
| 対照: 同じ型に広告の列を渡すと結果が広告に従う（型だけでは防げない） | `ocl54_sign6_control_advertised_algs_would_follow_the_advertisement` |

- 登録の値がそのまま許可する方式になることは、2/6 の `ocl54_sign6_allowed_algs_are_exactly_the_registered_ones` が見る。登録の入口は広告を引数に取らないので、広告を変える側の試験は置かない。
- D11 の期待の表（定義の行・コメント行・`#[cfg(test)]` の項目を除く）: `RegisteredAlgs::new`・`RegisteredAlgs(`・`from_registration`・`PolicyValues::new`・`IdTokenVerifier::new` は 0 件。`VerifierPolicy::new` は `thin_verifier/id_token.rs` の 1 件。`policy_values.rs` の中の `Self(` と `Self::new(` は各 1 件。`thin_verifier.rs`・`thin_verifier/id_token.rs` の `Self::new(` は 0 件。
- D12 の期待の表: `::Es256`・`::Rs256`・`"ES256"`・`"RS256"` は `thin_verifier.rs` の各 1 件。`AllowedAlg::{`・`AllowedAlg::*` は 0 件。

### 3. 陰性の確かめ（手元で変えて戻した。コミットしていない）

件数は、重複していた試験 1 件を削る前の時点のもの。

| 変えた内容 | 結果（client crate の lib の試験） |
| --- | --- |
| `policy_values.rs` に `RegisteredAlgs::new` の呼び出しを足す | D11 の 1 件が失敗（194 件成功） |
| `policy_values.rs` に `"ES256"` の別の対応を足す | D12 の 1 件が失敗（194 件成功） |
| `thin_verifier.rs`・`thin_verifier/id_token.rs` のそれぞれに、型の中の `Self::new(` の呼び出しを足す | D11 の 1 件が失敗（194 件成功） |
| `ProviderMetadata` に署名方式の欄を足す | 試験のコンパイルが失敗。欄の固定の分解（E0027）のほか、既にある 2 箇所の構築の式（E0063）も失敗する |
| `policy_values.rs` の文字列に discovery の署名方式の欄の名前を足す | D1 の 1 件が失敗（194 件成功） |

### 4. 限界

- 発見的な走査で、`Ok(Self { .. })`・マクロ・行をまたぐ式・別名の import は見ない。
- `Self(` の件数は `policy_values.rs`、`Self::new(` の件数は D11 に挙げた 3 ファイルだけを見る。
- D11 の語のうち `(` を含むものは、構築子を関数値として渡す形（`.map(Self)`・`.map(Self::new)`・`.map(RegisteredAlgs)`）を数えない。人のレビューで見る。
- client crate だけを見る。core は `TASK-353`。
- 人のレビュー（`TASK-83`）の代わりにならない。試験と走査の合格は安全の確定ではない（`CG-2`）。
- 試験は実装の担当が自分で書いた。この段で `security-auditor` の監査は流していない（未実施）。

### 5. 未決（ここでは決めない）

`iss`・`aud`・`typ` の出どころ。`TASK-370` の記録にある読みの差のまま残す。

### 6. 申し送り

- 4/6・6/6 と登録の設定の読み込みで入口の呼び出しが増えたら、値の出どころを確かめてから D11 の表を直す。
- D12 は `::Es256`・`::Rs256`・`"ES256"`・`"RS256"` の出現数を固定するので、後続の段で本番の行にこれらを書くと失敗する。対応を書く場所が増える理由を確かめてから表を直す。
- 自前の署名検証の走査と CI は 5/6。

### 7. 判定

- 読んだ spec の版: この段の実装では spec の本文を読んでいない。根拠の ID は計画・issue・1/6 と 2/6 の節から引いた。
- 判定者・日付・結果: （空。人が記入する）

## 4/6 iss・aud・typ の組み立て（#1231）

### 1. 組み立ての形

`PolicyValues` はアクセストークン専用にした。型は全て `pub(crate)`（欄は非公開）で、公開 API は変えていない。

| 値 | 形 |
| --- | --- |
| `iss` | `VerifiedIssuer`（仮称）だけを受ける。`ProviderMetadata::verify` が、メタデータの `issuer` と設定の発行者のバイト列の一致を確かめた後に作る |
| `typ` | 引数にせず、`TokenKind::Access` の固定値。綴りを書くのは `TokenKind::typ` の 1 箇所 |
| `aud` | 必須の引数 `ExpectedAudience`。既定値は持たず、`client_id` やメタデータから補わない |
| 署名方式 | 2/6 のまま（`RegisteredAlgs`） |

`PolicyValues` へ渡すのは発行者だけの型で、メタデータ全体は渡さない（`SIGN-6`）。

前の節から変わった点: 2/6 の節の「全種別」にわたる確かめは、種別の引数が無くなったのでアクセストークンだけになった。
1/6 の節の「全種別の空の許可リストの拒否・`typ` の固定値」も同じ。3/6 の節の D11 の表には `VerifiedIssuer(` の行が増えた。
走査の D3 の対象に `VerifiedIssuer` を足した（`for VerifiedIssuer` の外から作る trait の実装と、`Default`・`Deserialize` の derive）。
2/6 の節が引く `sign50_from_registration_keeps_iss_aud_typ` は、`sign50_iss_aud_typ_do_not_depend_on_the_registered_algs`（ES256 の場合が同じ確かめを含む）に置き換えた。

### 2. 受け入れ条件と試験

| 見るもの | 試験 |
| --- | --- |
| 取得と照合を通った発行者から 4 つの値を組み立てる（`SIGN-50`・`OCL-54`） | `sign50_policy_values_are_built_from_the_verified_issuer` |
| `aud` はサービスごとの値 | `sign50_each_service_keeps_only_its_own_audience` |
| 登録の方式を変えても `iss`・`aud`・`typ` は変わらない | `sign50_iss_aud_typ_do_not_depend_on_the_registered_algs` |
| 発行者の不一致では値を作れない | `issuer_must_match_byte_for_byte`（既存） |
| `https` でない発行者は作れない | `sign50_issuer_production_entry_accepts_https_only`（既存） |
| 空の `aud` は作れない | `audience_must_be_non_empty`（既存） |
| `VerifiedIssuer` を作る本番の箇所は 1 件（D11） | `ocl54_sign6_d11_allowlist_entry_points_match_the_expected_table` |
| `typ` の綴りを別に写さない（D13） | `sign50_d13_access_typ_is_spelled_in_one_place` と陽性対照 |

### 3. 記録者の読み（人の確認待ち）

- `iss` は照合済みの値なので、出どころを discovery と読んでも設定と読んでも同じ値になる。
- `typ` は種別で固定し、`aud` は引数で受けた。`D-2026-10-17-61` の (3) は `iss`・`aud`・`typ` を discovery からと書く（`OCL-54`・`SIGN-50` の引用として読んだ）ので、`typ`・`aud` には字句との差が残る。

### 4. 未決（ここでは決めない）

渡す署名方式の本数、`typ`・`aud` の出どころの確定、`REQ-16` への依存の形、`VerifierPolicy` との一本化（6/6）。

### 5. 申し送り

- `ExpectedIssuer::new_development` の `cfg(test)` を外すときは、`http` の localhost の発行者がこの経路に入らないかを見直す（契約の外。`OCL-53`）。
- 6/6 は、`PolicyValues` がアクセストークン専用である前提で結ぶ。

### 6. 限界

- 本番の呼び出し元は無い。
- `client_id` の値を `aud` に渡す誤りは、型では防げない。
- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。`OCL-54`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。
- D11 は `VerifiedIssuer` の構築を `VerifiedIssuer(` の綴りと、`provider_metadata.rs` の `Self(`（期待は 0 件）で数える。`Self { 0: .. }` や型の別名を経て作る形は数えない。
- 試験は実装の担当が自分で書いた。
- この段で `security-auditor` の監査は流していない（未実施）。OWASP Top 10 の観点の確かめは実装の担当が自分で行った。

### 7. 判定

- 読んだ spec の版: この repo の pin（`e28b49f`）の `SIGN-50`・`OCL-54`・`OCL-59` の行と、`05-tasks.md` の `TASK-324` の項。`D-2026-10-17-61` の決定の本文は読んでいない。
- 判定者・日付・結果: （空。人が記入する）

## 5/6 自前の署名検証の走査（#1232）

### 1. 読み

`OCL-54` の 2026-12-12 追記（`D-2026-12-12-13` の (3)(b)）と `05-tasks.md` の `TASK-324` の扱いにより、「検証を自前で実装する件数が 0 件」は、署名の検証（暗号の処理）を crate の中で自作しないことと読む。薄い検証部（`thin_verifier.rs`）があること自体は違反に数えない。

### 2. 規則と期待の表

試験は `crates/client/src/thin_verifier/tests/signature_scan.rs`。対象は client crate の本番の行。

| 規則 | 数えるもの | 期待 | 試験 |
| --- | --- | --- | --- |
| 錨 | 口の trait・`verify_signature`・2 つの成功の型の定義 | `thin_verifier.rs` に各 1 件 | `ocl54_signature_scan_anchors_are_present` |
| D14 | `ThinJwsVerifyPort` の実装と別名の取り込み | 0 件 | `ocl54_d14_signature_port_has_no_production_impl` |
| D15 | `SignatureAccepted`・`AcceptedClaims` の構築、trait の実装、derive、別名、2 つの型の impl 内の `Self {`、`SignatureAccepted` の inherent impl | 構築と Debug の実装は各型 `thin_verifier.rs` の 1 件。ほかは 0 件 | `ocl54_d15_accepted_marks_are_built_in_one_place` |
| D16 | 口の呼び出し（`port.verify(`・`signature.verify(`・`ThinJwsVerifyPort::verify(` の合計）・`signature.expose`・`signing_input.expose` | `thin_verifier.rs` の 1 件・1 件・0 件 | `ocl54_d16_signature_value_stays_behind_the_port` |
| D17 | 検証を組み立てる演算の語（語の表は試験の `ARITHMETIC_WORDS`） | 0 件 | `dpol4_d17_no_verification_arithmetic_in_production` |

対照は `ocl54_d14_controls`・`ocl54_d15_controls`・`ocl54_d16_controls`・`dpol4_d17_controls`。

CI の経路は `ci.yml` の `build-test` ジョブ → `make test`。暗号の基本処理の自作は別の層（`check` ジョブ → `make crypto-scan`）が見る。

`TASK-672` で既存の crate に委ねる実装を足すと D14 が失敗する。計算を任せていることを人が確かめてから、期待の表をファイル名と件数で直す。

### 3. 陰性の確かめ（手元で変えて戻した。コミットしていない）

`thin_verifier.rs` の末尾に足して流した。どれも対応する規則の試験だけが失敗した（8 件成功・1 件失敗）。

| 足したもの | 失敗の表示 |
| --- | --- |
| 口の実装 | D14 が 1 件 |
| 口を呼ばずに `SignatureAccepted` を返す関数 | D15 の構築が 3 件（期待 1。値で返す戻り値の型の行も数える） |
| `signing_input.expose()` を読む関数 | D16 の署名の対象が 1 件 |
| `modpow` という名前の関数 | D17 の `modpow` が 1 件 |
| `From<ClaimSet>` の `AcceptedClaims` への実装 | D15 の trait の実装が 1 件 |
| `Default` の `SignatureAccepted` への実装 | D15 の trait の実装が 1 件 |
| `impl AcceptedClaims` の中の `Self { .. }` を返す関数 | D15 の `Self {` が 2 件（値で返す戻り値の型の行も数える） |

### 4. 限界

- 字句の発見的な走査で、名前を変えた実装・マクロで生成したコード・型の別名（`type`）を経た構築・構築子を経ない演算は見落としうる。
- 行の途中のコメントをはさんだ綴りは、空白を除いても一致しない。
- trait の実装・inherent impl の頭は、型名の直前のパスが `crate::`・`super::`・`self::`・`thin_verifier::` の組み合わせのときだけ見分ける。ほかのパス（再公開した別の module 経由など）・型引数の中の型名・`where` 句をはさむ impl の中の `Self {` は見落としうる。
- D16 は受け手と変数の名前（`port`・`signature`・`signing_input`）の綴りに依存し、別の名前に束縛し直すと見落とす。`<T as ThinJwsVerifyPort>::verify(` の形の呼び出しも数えない。
- 対象は client crate の `.rs` だけで、`plugin-oidc` と `core` は含まない。
- 合格は安全の確定ではなく、人のレビュー（`TASK-83`）の代わりにならない。`OCL-54` を満たしたとは言わない（`ACPT-7`・`CG-2`）。
- 試験は実装の担当が自分で書いた。
- この段で `security-auditor` の監査は流していない（未実施）。OWASP Top 10 の観点の確かめは実装の担当が自分で行った。

### 5. 申し送り

- 6/6: 口の呼び出しや成功の型の構築が増えたら、理由を確かめてから D15・D16 の表を直す。
- `TASK-672`: 口の本番の実装を足す PR で D14 の表を直す。

### 6. 判定

- 読んだ spec の版: この作業ツリーの submodule は未取得。メインの作業コピーの `docs/spec`（HEAD `9d9f12c`）の `OCL-54` の行と `05-tasks.md` の `TASK-324` の項を読んだ。この repo の pin（`e28b49f`）の版は読み直していない。
- 判定者・日付・結果: （空。人が記入する）

## 6/6 薄い検証部への受け渡し（#1233）

### 1. 受け渡しの形

- `PolicyValues::into_verifier_policy`（仮称。`pub(crate)`）が `VerifierPolicy` を作る。種別は `TokenKind::Access` に固定し、`max_token_len` は呼び出し側が渡す（既定値なし。0 は `MaxLenZero`）。
- 一本化せず受け渡すだけにした（〔提案〕で、決定ではない）。`VerifierPolicy` は ID・Logout にも使って 4 つの値の外の長さの上限を持ち、`PolicyValues` は `REQ-16` へ渡す値としても残る。
- `lib.rs` の `TODO(TASK-324)` は消した。`expect(dead_code)` は本番の呼び出し元が無いので残した。

### 2. 受け入れ条件と試験

試験は `thin_verifier/tests/policy_values_wiring.rs`。値は全て `from_registration` で作る。

| 見るもの | 試験 |
| --- | --- |
| 組み立てた値が欠けず変わらず渡る | `ocl54_sign50_values_reach_the_verifier_policy_unchanged` |
| 登録にある方式だけが通る（無い方式は口を呼ばない） | `ocl54_sign6_only_registered_algs_pass_the_wired_policy` |
| 別の発行者・別のサービスの `aud` の拒否 | `sign50_wired_policy_rejects_other_issuer_and_audience` |
| ID・Logout のトークンの拒否 | `sign50_wired_policy_rejects_other_token_kinds` |
| 長さの上限が必須 | `ocl59_wired_policy_requires_a_nonzero_length_limit` |

D11 の期待の表は、`VerifierPolicy::new` に `policy_values.rs` の 1 件を足した。渡す値は `from_registration` が作ったものだけである（人の確認待ち）。`into_verifier_policy` の本番の呼び出しは 0 件の行を足した。

### 3. 陰性の確かめ（手元で変えて戻した。コミットしていない。client crate の lib の試験）

| 変えた内容 | 失敗した試験 |
| --- | --- |
| 種別を `TokenKind::Id` にする | 受け渡しの 4 件 |
| 許可する方式を常に両方にする | 受け渡しの 2 件と D12 |
| `max_token_len` を固定値にする | 受け渡しの 2 件 |
| `policy_values.rs` に `VerifierPolicy::new` の呼び出しを足す | D11 |

### 4. 位置づけ・未決・限界

- `SIGN-49`・`OCL-54` の追記では固定した版の `REQ-16` が第一で、薄い検証部は通らない区分を包む・補う場合に限る。この結線はどちらを主体にするかの判定ではない。`REQ-16` を流した結果は `task-370-req16-run.md`。
- 未決: 渡す方式の本数、`typ`・`aud` の出どころ、`REQ-16` への依存の形、`max_token_len` の値、差し替えの時期。
- 本番の呼び出し元は無く、署名と解析は偽の口〔モック〕。署名の口は 1 方式なので、2 方式を登録したときの口の選び分けは未実装。
- `OCL-54`・`SIGN-49`・`SIGN-50` を満たしたとは言わない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録と `LIB-15` の判定に当たらない。

### 5. 申し送り

- 起動の口への結線と `REQ-16` への差し替え（`TASK-372`）。`task-672-thin-verifier.md` が挙げる `TODO(TASK-324)` はこの段で消えた。残る結線の追跡先の振り直しは人が決める。

### 6. 判定

- 試験は実装の担当が自分で書いた。この段で `security-auditor` の監査は流していない（未実施）。OWASP Top 10 の観点の確かめは実装の担当が自分で行った。
- 読んだ spec の版: この段の実装では spec の本文を読んでいない。根拠の ID は計画・issue・前の節から引いた。
- 判定者・日付・結果: （空。人が記入する）
