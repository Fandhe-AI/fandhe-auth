# TASK-197 RP ID・origin の起動時の検査: 本番の 20 組の記録

## 位置づけ

- 対象: `TASK-197` の 7/8（#408）。行は `PKEY-19`・`PKEY-40` の (c)。
- 記録の取得時のコミット: `58f5beb`（PR の merge-base ではない。base は後に main へ追随した）。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・理由の名前は仮称。
- 検査関数は `Err` を返すまでが本体。拒否時の起動停止は組込み先の担当で、この記録では未確認（`DPOL-1`・`HOST-22`・`D-2026-10-30-1`）。

## 20 組の結果

本番の区分で、公開サフィックスの RP ID の 10 組（A 群）と http の origin を許可リストに入れた 10 組（B 群）。値は試験のリテラルと同じ仮の値。

| # | 群 | RP ID | origin の許可リスト | 検査関数の結果 | 試験 |
|---|---|---|---|---|---|
| 1 | A | `com` | `https://app.com` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 2 | A | `test` | `https://app.test` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 3 | A | `jp` | `https://app.jp` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 4 | A | `co.uk` | `https://app.co.uk` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 5 | A | `co.jp` | `https://app.co.jp` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 6 | A | `ne.jp` | `https://app.ne.jp` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 7 | A | `herokuapp.com` | `https://app.herokuapp.com` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 8 | A | `cloudfront.net` | `https://app.cloudfront.net` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 9 | A | `netlify.app` | `https://app.netlify.app` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 10 | A | `foo.kawasaki.jp` | `https://app.foo.kawasaki.jp` | `Err(ProductionRpIdPublicSuffix)` | `production_rejects_ten_public_suffix_pairs` |
| 11 | B | `auth.example.test` | `http://auth.example.test` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 12 | B | `auth.example.test` | `http://auth.example.test:8080` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 13 | B | `auth.example.test` | `http://app.auth.example.test` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 14 | B | `auth.example.test` | `https://auth.example.test, http://auth.example.test` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 15 | B | `auth.example.test` | `http://auth.example.test, https://auth.example.test` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 16 | B | `auth.example.test` | `https://app.auth.example.test, https://auth.example.test:8443, http://a.b.auth.example.test` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 17 | B | `example.com` | `http://example.com` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 18 | B | `example.com` | `http://auth.example.com:8443` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 19 | B | `example.co.jp` | `http://a.example.co.jp` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |
| 20 | B | `foo.herokuapp.com` | `http://foo.herokuapp.com` | `Err(ProductionOriginNotHttps)` | `production_rejects_http_origin_pairs` |

## 結果の要約

- 20 組のうち受理は 0 件、拒否は 20 件。
- B 群は、http を https に替えた同じ組が受理されることを同じ試験で確かめ、拒否の原因が http だけであることを示した。
- B 群の判定は host の一致の検査より先に行う（`production_http_is_checked_before_suffix_match`）。既定の port の明示（`:80`）は形式不正のまま（`production_http_default_port_is_malformed`）。
- `cargo test -p fandhe-auth-core --lib rp_config` を実行: 36 件が通り、失敗 0（終了コード 0）。

## 残り

- #409: 対照の試験と組ごとの終了コードの確かめ。
- `PKEY-17` と `PKEY-18` の食い違い（`rp_config.rs` の module doc に記載。人の確認待ち）。
- 特別用途の TLD の下位の扱い（人が決める）。
- `PKEY-19` は検討中のまま。

## 対照と組ごとの結果（#409。2026-12-14 追記）

- 対象: `TASK-197` の 8/8（#409）。行は `PKEY-17`・`PKEY-18`・`PKEY-24`・`PKEY-40`。記録を取った時点の base は `791a772`。spec の pin は上の記録と同じ（この worktree では spec を取得していない）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・理由の名前は仮称。`#409` は本追記で対応した。
- 本体は検査関数の結果（`Ok` は受理、`Err(理由)` は拒否）までを持つ。`Err` を終了コード 2 に、`Ok` を受理に対応づけることと起動の停止は組込み先の担当で、この repo では未確認（`DPOL-1`・`HOST-22`）。

### 組の結果

| # | 区分 | 群 | RP ID | origin の許可リスト | 検査関数の結果 | 試験 | 行の期待との一致 |
|---|---|---|---|---|---|---|---|
| 1 | 開発 | (a) | `auth.example.test` | `https://localhost:18201` | `Err(DevelopmentRpIdNotLocalhost)` | `pkey40_pair_outcomes_by_profile` | 一致 |
| 2 | 開発 | (a) | `auth.example.test` | `https://auth.example.test` | `Err(DevelopmentRpIdNotLocalhost)` | `pkey40_pair_outcomes_by_profile` | 一致 |
| 3 | 本番 | (a) の対照 | `auth.example.test` | `https://auth.example.test` | `Ok` | `pkey40_pair_outcomes_by_profile` | 一致 |
| 4 | 本番 | (a) の対照 | `auth.example.test` | `https://localhost:18201` | `Err(ProductionRpIdNotOriginSuffix)` | `pkey40_pair_outcomes_by_profile` | 不一致（下記） |
| 5 | 本番 | (b) | `localhost` | `https://localhost` | `Err(ProductionRpIdLocalhost)` | `pkey40_pair_outcomes_by_profile` | 一致 |
| 6 | 本番 | (b) | `auth.example.test` | `https://other.test` | `Err(ProductionRpIdNotOriginSuffix)` | `pkey40_pair_outcomes_by_profile` | 一致 |
| 7 | 開発 | 対照 | `localhost` | `http://localhost` | `Ok` | `pkey40_pair_outcomes_by_profile` | 一致 |

- suffix でない 10 組（本番はどれも `Err(ProductionRpIdNotOriginSuffix)`、開発はどれも `Err(DevelopmentRpIdNotLocalhost)`）: 兄弟・親・無関係・ラベルの境・後ろへの付け足し・localhost の origin・別 TLD・同じ private の接尾辞の兄弟・複数 origin のうち 1 つが外れる・公開サフィックスの境をまたぐ。陽性対照として origin を RP ID そのものにした組が本番で `Ok`。試験は `production_rejects_rp_id_not_origin_suffix_pairs`。
- 開発の localhost の対照: RP ID `localhost` と origin `http://localhost`・`https://localhost:18201`・`http://localhost:8080` は開発で `Ok`、本番で `Err(ProductionRpIdLocalhost)`。試験は `development_accepts_localhost_control_pairs`。
- (c) の 20 組は上の「20 組の結果」を参照し、再掲しない（同じ表を `pkey40_pair_outcomes_by_profile` が共有している）。
- `D-2026-12-12-16` で足した開発の拒否（127.0.0.1・`[::1]`・localhost でない http の origin）は、既存の `development_rejects_non_localhost_origin_hosts` が持つ。コードは足していない。

### 要約

- `pkey40_pair_outcomes_by_profile` の合計は 27 組（受理 2 件、拒否 25 件）。表の件数はリテラルで比べている。
- 行の期待と合わない組は 1 件（#4。`PKEY-17`・`PKEY-40` の対照は受理を期待、実装は `PKEY-18`・`PKEY-40` (b) に合わせて拒否）。人の確認待ちで、判定は変えていない（fail-closed）。
- `webauthn-rs` は workspace に無く、`PKEY-18` の「ライブラリの検査」はこの repo では未検証。suffix でない組は本体の検査関数が拒否することだけを確かめた（Claude の読みで、決定ではない）。
- `cargo test -p fandhe-auth-core --lib rp_config` を実行: 39 件が通り、失敗 0（終了コード 0）。

### 残り

- `PKEY-17` と `PKEY-18` の食い違い（人の確認）。
- `webauthn-rs` 側の検査の確かめ（passkey の実装の TASK）。
- 特別用途の TLD の下位の扱い（人が決める）。
- `PKEY-19` は検討中のまま。公開の範囲は #5442。
- 2027-01-01 追記（上の文は記録した時点のもので、書き換えない）: 公開の範囲は、#5442 ではなく `TASK-781` が追う。
