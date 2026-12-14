# TASK-197 RP ID・origin の起動時の検査: 本番の 20 組の記録

## 位置づけ

- 対象: `TASK-197` の 7/8（#408）。行は `PKEY-19`・`PKEY-40` の (c)。
- base: `58f5beb`。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・理由の名前は仮称。
- 検査関数は `Err` を返すまでが本体。終了コード 2 への対応づけと起動の停止は組込み先が実行する（`D-2026-10-30-1`・`HOST-22`）。

## 20 組の結果

本番の区分で、公開サフィックスの RP ID の 10 組（A 群）と http の origin を許可リストに入れた 10 組（B 群）。値は試験のリテラルと同じ仮の値。

| # | 群 | RP ID | origin の許可リスト | 検査関数の結果 | 組込み先の対応 | 試験 |
|---|---|---|---|---|---|---|
| 1 | A | `com` | `https://app.com` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 2 | A | `test` | `https://app.test` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 3 | A | `jp` | `https://app.jp` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 4 | A | `co.uk` | `https://app.co.uk` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 5 | A | `co.jp` | `https://app.co.jp` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 6 | A | `ne.jp` | `https://app.ne.jp` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 7 | A | `herokuapp.com` | `https://app.herokuapp.com` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 8 | A | `cloudfront.net` | `https://app.cloudfront.net` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 9 | A | `netlify.app` | `https://app.netlify.app` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 10 | A | `foo.kawasaki.jp` | `https://app.foo.kawasaki.jp` | `Err(ProductionRpIdPublicSuffix)` | 終了コード 2 | `production_rejects_ten_public_suffix_pairs` |
| 11 | B | `auth.example.test` | `http://auth.example.test` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 12 | B | `auth.example.test` | `http://auth.example.test:8080` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 13 | B | `auth.example.test` | `http://app.auth.example.test` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 14 | B | `auth.example.test` | `https://auth.example.test, http://auth.example.test` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 15 | B | `auth.example.test` | `http://auth.example.test, https://auth.example.test` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 16 | B | `auth.example.test` | `https://app.auth.example.test, https://auth.example.test:8443, http://a.b.auth.example.test` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 17 | B | `example.com` | `http://example.com` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 18 | B | `example.com` | `http://auth.example.com:8443` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 19 | B | `example.co.jp` | `http://a.example.co.jp` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |
| 20 | B | `foo.herokuapp.com` | `http://foo.herokuapp.com` | `Err(ProductionOriginNotHttps)` | 終了コード 2 | `production_rejects_http_origin_pairs` |

## 結果の要約

- 20 組のうち受理は 0 件、拒否は 20 件。
- B 群は、http を https に替えた同じ組が受理されることを同じ試験で確かめ、拒否の原因が http だけであることを示した。
- B 群の判定は host の一致の検査より先に行う（`production_http_is_checked_before_suffix_match`）。既定の port の明示（`:80`）は形式不正のまま（`production_http_default_port_is_malformed`）。
- `cargo test -p fandhe-auth-core rp_config` を実行: 35 件が通り、失敗 0（終了コード 0）。

## 残り

- #406: 本番の localhost の RP ID の名前付きの理由（今は `ProductionRulesPending`）。
- #409: 対照の試験と組ごとの終了コードの確かめ。
- `PKEY-17` と `PKEY-18` の食い違い（`rp_config.rs` の module doc に記載。人の確認待ち）。
- 特別用途の TLD の下位の扱い（人が決める）。
- `PKEY-19` は検討中のまま。
