# TASK-780 1/6 発行者の `iss` を設定で受ける変更の記録（#5317）

`AuthConfig` に任意の欄 `provider_issuer`（名前は仮称。`DPOL-48`）を足したときに広げた、走査の確認済みの一覧の記録。
判定と「確定」への変更は人が行う（`ACPT-7`）。走査と試験が通ることを、安全の確認と読まない（`CG-2`）。

## 未設定の扱い

`AuthConfig::validate` は未設定を通し、値があるときに形を検査する（空文字も拒否する）。未設定の拒否は、発行者を使う側の
`Issuer::from_config`（`Unset`）が持つ。この扱いは利用者が 2027-01-01 に認めた（番号 373。前に推奨で進めていた番号 321 と
同じ点。緩める向き。所在は https://github.com/Fandhe-AI/fandhe-auth/issues/5317#issuecomment-8275309335 ）。

- 理由: 発行者が要るのは、OIDC の発行側として使うサービスだけである。
- 代償: 設定し忘れは起動時の検査で見つからず、発行者を使う所で初めて拒否される。
- 範囲: `provider_issuer` の 1 件だけ。
- 見直しの契機（Claude の案）: 発行・検証への結線（#5316・#5321）のとき、`UNSET_ALLOWED` に別の名前を足すとき、または
  2027-06-12 のどれか早いとき。

`ValidConfig` があることは、発行者が設定済みであることを意味しない。
この時点で `Issuer::from_config` を呼ぶ本番のコードは `validate` だけで、発行・検証への結線は後の段である。未設定や既定値での
穴埋めを、結線の側で止める試験はまだ無い（固定値の走査は #5321）。

## 広げた許可の表

足すのは下の 4 行だけで、検査の規則は変えない。利用者が 2027-01-01 に、ほかの番号と合わせた一括の答え「推奨で」で認めた
（番号 351。範囲は示した文まで。表の「理由」「見逃し得る形」の書き方は Claude の案。所在は
https://github.com/Fandhe-AI/fandhe-auth/issues/5317#issuecomment-8272971961 ）。

- 理由: 発行者の URL は公開する値で、形は別の検査と試験で見る。
- 代償: 名前だけで照合する行があり、同じ名前が別の場所にできると見逃しうる。
- 範囲: この 4 行だけ。
- 見直しの契機（Claude の案）: 欄・型・引数の名前か用途が変わったとき、発行者の設定を本番へつなぐとき、または
  2027-06-12 のどれか早いとき（日付も Claude の案）。

表の「理由」の「足さないと落ちる」は走査のコードの読みで、行を外して流す確認はしていない。

| 表 | 足した行 | 理由 | この後、走査が見逃し得る形 |
| --- | --- | --- | --- |
| `config_secret_field_scan.rs` の S1 の例外 | `PROVIDER_ISSUER` = （`provider_issuer`, `Option<IssuerSetting>`） | 欄の型が許可の型に無いので S1 に当たる。値は公開する URL | 欄の名前と型だけを見て、中身は見ない。この欄の用途を変えて秘密を持たせても通る。`validate` は `@`・`?`・`#` を拒むが、path の部分に置いた秘密は受ける |
| `free_text_judgement_scan.rs` の `CARRIER_CLASSES` | `Issuer`（`PUBLIC`） | `VerifyIssuer::from_issuer` の引数が、文字列を運ぶ型 `Issuer` を受ける（R2c） | 型の名前だけで照合する。別の module や crate に同じ名前の文字列の型ができても通る。分類と中身の対応は照合しない |
| 同じファイルの `RAW_ARG_NAMES` | （`with_provider_issuer`, `value`, `PUBLIC`） | 生の文字列の引数なので、行が無いと R2c に当たる | 関数名と引数名だけで照合する。同じ名前の関数と引数なら、別の型や crate でも中身によらず通る |
| `config_boundary_points.rs` の除外 | `provider_issuer` | 大小の境界を持たない | 後で長さなどの境界を足しても、境界の表に無いことに気づけない。形の拒否は `auth_config_validate.rs` と `issuer/tests.rs` が見る |

上の 4 行のほかに、未設定の扱いに合わせて次も変えた。番号 351 の範囲には入っていない。

- `auth_config_validate.rs` の `UNSET_ALLOWED`（`provider_issuer` の 1 件）: `host_held_items_have_no_default` の期待を「`REQUIRED` と
  一致」から「`REQUIRED` との和と一致」に変えた（緩める向き。利用者が認めた。番号 373）。ここへ名前を足すと、未設定の拒否を書き忘れた欄も試験を通る。
- `host_value_copy_scan.rs` の `HOST_VALUE_SETTERS`: `with_provider_issuer` を走査の対象に足した（厳しくする向き）。

## 値が表示に出る範囲

`config_secret_field_scan.rs` には、例外を足すときは `{:?}`・`{:#?}`・`serde` の出力の照合の試験も足すという注がある
（`HOST-20`）。この変更の扱いは次のとおりである。

- 欄は `IssuerSetting`（`issuer.rs`）で包み、`Debug` は固定の文字列だけを出す。`AuthConfig` と `ValidConfig` の
  `{:?}`・`{:#?}` に値が出ないことは、試験 `issuer_value_is_not_in_debug_output` が見る。
- 試験 `rejected_issuer_is_not_echoed` は、`validate` が返す `ConfigError` の `{}`・`{:?}`・`{:#?}` を見る。
- `AuthConfig`・`ValidConfig`・`ConfigError` は `serde::Serialize` を実装せず、同じファイルの型の確認が固定する。
- 読み出し `AuthConfig::provider_issuer` は渡した値をそのまま返す。呼んだ側が出力すれば値は出る。

## 開発プロファイルの残り

`Issuer` は `http` を一律に拒否するので、開発プロファイルの `http://localhost` の発行者（`OPRV-73`）は `ValidConfig` を
通れない。緩める結線は #3570・TASK-273 の残りである。

## 人の確認待ち

- 分類 `PUBLIC` と理由の文は Claude の案。
- 大文字の host・既定のポート（`:443`）・path の `%2F` などは、正規化せずに受ける。完全一致で比べるので、別の表記の同じ URL は一致しない。
- 欄を `IssuerSetting` で包んで `Debug` の値を伏せた扱いと、型の名前（仮称）。

# TASK-780 2/6 discovery の `issuer` が設定の発行者に追随することの記録（#5318）

確かめたのは `issuer` の項目だけで、〔モック〕である（`DPOL-48`・`OPRV-57`）。行を満たした・確定にする記録ではない
（`ACPT-7`・`CG-2`）。

## 足したもの

本体に discovery の応答はまだ無い。応答の `issuer` の項目を検査済みの `Issuer` だけから作る crate 内の関数
`issuer::discovery::issuer_member` を置いた。名前・置き場は Claude の案で、人の確認待ちである（`LIB-15`）。本番の呼び出し元は無い。

## 確かめ方と結果

試験 `dpol48_discovery_issuer_follows_each_assembly` は、発行者の違う 3 つの組み立てを先に作り、1 つ目・2 つ目・3 つ目・1 つ目の順に
呼んで、毎回その組み立てに渡した値と完全一致することを見る。3 つ目は、大文字の host・`:443`・`%2f` を含み、正規化すると変わる表記である。

関数を一時的に次の 2 つに変えると、この試験は落ちた（どちらもコミットしていない）。

- 値を 1 つ目の発行者の固定値にする
- 最初に呼んだ値を使い回す

3 つ目の組み立てを足した後は、値を小文字にそろえる・`:443` を落とす・`%2f` を `%2F` に直す・`%2f` を復号する、の 4 つの変異でも、
それぞれ落ちた（どれもコミットしていない）。

## できていないこと

| 残り | 持ち主 |
| --- | --- |
| discovery の応答の型・経路と、この関数の結線 | #3654 |
| 取得した URL と `issuer` の一致、endpoint の掲載とその追随 | #3655（`jwks_uri` は #2557、`device_authorization_endpoint` は #2864） |
| ID トークン・アクセストークンの追随 | #5319・#5320 |
| 本体のソースの固定値の走査 | #5321 |
| 比較結果の記録と使い方の文書 | #5322 |
| RFC 8414 のパスの応答の `issuer`（`OPRV-59`） | #3662 |
| 認可応答と誤りのリダイレクトの `iss`（`OPRV-6`・`OPRV-71`） | 未定（引き受け先の issue を確かめていない） |
| Logout Token の `iss` | 未定（引き受け先の issue を確かめていない） |
| JWKS・introspection の比較 | 未定（`TASK-780` の 6 件の題にも、spec の `TASK-780` の内容にも挙がっていない。人が引き受け先を確かめる） |

2 つの発行者で応答の全体が追随する試験は、#3654・#3655 に引き継いだ（コメント済み）。

# TASK-780 3/6 ID トークンの `iss` が設定の発行者に追随することの記録（#5319）

確かめたのは ID トークンと、core の検証の設定だけで、〔モック〕である（`DPOL-48`・`SIGN-5`）。行を満たした・確定にする
記録ではない（`ACPT-7`・`CG-2`）。2/6 の表の ID トークンの行は、この節で受けた。

本体に ID トークンのペイロードの組み立てはまだ無く、使ったのは試験側の組み立てである。発行側の追随は、生成器が `Issuer` の
値を載せたことまでしか示さない（循環）。本番のコードとして通るのは、`AccessTokenClaims` の `iss` の受け渡し、署名の経路、
`VerifyIssuer::from_issuer`、クレームの段の `iss` の照合である。これらの部品も、本番の呼び出し元はまだ無い（確かめたのは
部品の動きで、結線ではない）。

## 足したもの

- 試験専用の生成器に、検査済みの `Issuer` を受ける `issue_provider_tokens_for` を足した。既定の発行者は変えていない。
- 試験 `jws_verify::configured_issuer_tests`。本番の行は変えていない。
- 同じファイルの `sign5_near_issuers_are_rejected_as_iss_mismatch`（前方一致・ポート・パス・表記だけが違う発行者）。

## 確かめ方と結果

発行者の違う 3 つの組み立て（3 つ目は 2/6 と同じ、正規化すると変わる表記）を先に作る。

- `dpol48_id_token_iss_follows_each_assembly`: 1・2・3・1 の順に発行し、各 4 件（2 方式 × 2 件）の ID トークンが検証を通り、
  `iss` が渡した値と完全一致する。
- `dpol48_verifier_accepts_only_its_own_assembly_issuer`: 発行と検証の設定の 3×3。鍵は発行した側に固定する。同じ組み立ては
  4 件とも受理、違う組み立ては 4 件とも `iss_mismatch`。
- `sign5_near_issuers_are_rejected_as_iss_mismatch`: 近い発行者を検証の設定に渡すと `iss_mismatch`。照合を一時的に、親のパスの
  発行者を受理する・ポートを無視する・`%2f` と `%2F` を同じとする・`:443` を落とす、の 4 つに変えると落ちた（コミットしていない）。

一時的に次の変異を 1 つずつ入れ、落ちることを確かめた（どれもコミットしていない）。

| 変異 | 落ちた試験 |
| --- | --- |
| 生成器の ID の `iss` を 1 つ目の固定値にする | 上の 2 件 |
| `from_issuer` が 1 つ目の固定値を返す | 上の 2 件 |
| `from_issuer` が小文字にそろえる・`:443` を落とす・`%2f` を `%2F` に直す | 上の 2 件（どの変異も） |
| クレームの段の `iss` の照合を外す | 3×3 の 1 件 |

## できていないこと

| 残り | 持ち主 |
| --- | --- |
| 本番の ID トークンの組み立てと `Issuer` の結線。できたら 1 つ目の試験を本番の組み立てに差し替える | `TASK-284`（#3587） |
| アクセストークンの追随（上の生成器の口を使える） | #5320 |
| 固定値の走査、比較結果の記録と使い方の文書 | #5321・#5322 |
| 生の `&str` を受ける口（`VerifyIssuer::new` など）の置き換え | #5316 の引き継ぎ |
| 下流の検証部（`crates/client`。core に依存できない。`LIB-16`）に core のトークンを通すこと。「検証側」は core の `jws_verify` と読んだ（Claude の読み） | 未定（引き受け先の issue を確かめていない。人が決める） |

# TASK-780 4/6 アクセストークンの `iss` が設定の発行者に追随することの記録（#5320）

確かめたのはアクセストークンと、core の検証の設定だけで、〔モック〕である（`DPOL-48`・`SIGN-5`・`CLM-17`）。行を満たした・
確定にする記録ではない（`ACPT-7`・`CG-2`）。3/6 の表のアクセストークンの行は、この節で受けた。

本番のコードとして通るのは、クレームの組み立てと直列化、`<iss>/claims/auth_event_id` の名前、署名の経路、
`VerifyIssuer::from_issuer`、クレームの段の `iss` の照合である。生成器が `Issuer` の値を渡すところと署名の口は試験側のもので、
本番の呼び出し元はまだ無い（確かめたのは部品の動きで、結線ではない）。「検証側」は core の `jws_verify` と読んだ（Claude の読み）。

## 足したもの

`jws_verify::configured_issuer_tests` の試験だけで、本番の行は変えていない。

- `dpol48_access_token_iss_follows_each_assembly`: 3 つの組み立てを 1・2・3・1 の順に発行し、各 4 件（2 方式 × 2 件）が
  検証を通り、`iss` と、`iss` から導くクレーム名（ちょうど 1 つ）が渡した値と完全一致する。
- `dpol48_verifier_accepts_only_its_own_assembly_issuer`・`sign5_near_issuers_are_rejected_as_iss_mismatch`: 同じ発行の束の
  中で、ID に加えてアクセストークンでも見る。件数は種別ごとに照合する。

## 変異の結果

一時的に次の変異を 1 つずつ入れ、`cargo test -p fandhe-auth-core --locked --lib configured_issuer`（5 件）を流した
（どれもコミットしていない）。表の「追随」は ID とアクセスの追随の試験、「3×3」「近い発行者」は上の 2 件、
「組み立ての値」は `issuer::tests::configured_issuer_reaches_four_consumers_unchanged`。

基準は origin/main の `d22c4a272`、試験のコードは `9c94d62db`（基準を取り込んだ `c8372a23e` で流した）、rustc は
`1.100.0 (0ef1bc386 2026-11-09)`。変異を入れない状態では、同じコマンドが終了コード 0、5 passed・0 failed だった。
下の表の変異も同じ状態に入れて流し、どれも終了コード 101 だった。

| 変異 | 落ちた試験 |
| --- | --- |
| `AccessTokenClaims::new` の `iss` を 1 つ目の固定値にする | 追随 2 件・3×3・近い発行者・組み立ての値 |
| `iss` から導くクレーム名の接頭辞を 1 つ目の固定値にする | アクセスの追随・組み立ての値 |
| `from_issuer` が 1 つ目の固定値を返す | 追随 2 件・3×3・近い発行者・組み立ての値 |
| `from_issuer` が小文字にそろえる・`:443` を落とす | 追随 2 件・3×3・近い発行者（どちらの変異も） |
| クレームの段の `iss` の照合を、アクセスのときだけ外す | 3×3・近い発行者 |
| クレームの段の照合を、アクセスのときだけポートを無視する形にする | 近い発行者 |

## できていないこと

| 残り | 持ち主 |
| --- | --- |
| 本番の発行の経路での `Issuer` の結線、生の `&str` を受ける口（`AccessTokenClaims::new`・`VerifyIssuer::new` など）の置き換え | #5316 の引き継ぎ |
| 本番の ID トークンの組み立てへの差し替えと、ID トークンの `<iss>/claims/auth_event_id` の名前の追随（`CLM-17`。試験側の ID のペイロードはこのクレームを載せていない） | `TASK-284`（#3587） |
| 本体のソースの固定値の走査 | #5321 |
| 組み立ての比較結果の記録と使い方の文書 | #5322 |
| 下流の検証部（`crates/client`。core に依存できない。`LIB-16`）に core のトークンを通すこと | 未定（人が決める） |
| JWKS・introspection・認可応答・Logout Token の `iss` | 未定（人が決める） |

# TASK-780 5/6 発行者の固定値が本体に無いことの走査の記録（#5321）

〔仮想〕の静的な走査で、`DPOL-48`（検討中）を満たした・確定にする記録ではない（`ACPT-7`）。人のレビュー（`TASK-83`）の
代わりにならない（`CG-2`）。この段は走査だけで、発行・検証への結線はしていない。1/6 の節の見直しの契機のうち
「結線のとき」は #5316 側に残る。走査の名前・規則 ID・固定の表と理由の区分は Claude の案で、人の確認待ちである。
`db-tests` を予約ドメインで認める扱い（`.test` を含めること）と、F2 で認める 3 つの関数名も案で、同じく確認待ちである。

## 範囲と規則

試験は `crates/core/tests/provider_issuer_literal_scan/`（`make test` で流れる）。対象は試験専用でない crate の `src`
（`backend`・`client`・`core`・`db-tests`・`plugin-oidc`・`secret`）で、crate の増減は一覧の照合で落ちる。コメント・
doc コメント、`#[cfg(test)]` の項目と試験の mod、`tests/`、試験専用の crate は除く。外す引数・環境変数は置かない。

- F1: `://` の後ろがある文字列は、固定の表（ファイル・リテラル・件数）と過不足なく一致する。`concat!` はつないで見る。
  `db-tests` は表でなく、末尾の差し込みと port を除いたホストが `.example`・`.invalid`・`.test` で、`@` が無いことを見る。
- F2: `://` で終わる文字列は、`strip_prefix`・`starts_with`・`split_once` の直接の引数か、表の行だけ。
- F3: `env!`・`option_env!`・`include_str!`・`include_bytes!` は 0 件（`include!` の直接の呼び出しは共有の部品が検査不能にする）。
  この 4 つと `include` の名前をマクロの呼び出しに単独の引数で渡す形（`via!(env, ..)`。`macro_rules!` の `$m!` を
  経由する呼び出し）も数える。違反の行は `;` までで探し、引数の文字列が無ければ 0 と出す。同じ名前の変数を単独で渡す場合も違反になる（安全側）。

失敗の表示はファイル・行・規則名だけで、文字列の中身は出さない（`SECR-23`）。共有の `lex` は中身を捨てるので、
前処理（`literals.rs`）で文字列を識別子に置き換える。共有の部品は変えていない。

## 表の 13 件

| 区分 | 件数 |
| --- | --- |
| 標準のイベント識別子（`client` と `core` のバックチャネルログアウト） | 3 |
| 渡された値の組み直し（`{scheme}://{authority}`） | 2 |
| 接続先の scheme だけ（`outbound_http/allowlist.rs`） | 1 |
| origin の検査で剥がす接頭辞（`rp_config.rs`） | 2 |
| 外部 IdP の issuer・JWKS・認可・token・discovery（`plugin-oidc/src/google.rs`） | 5 |

`db-tests` を除く 5 crate で、自社の発行者の固定値は 0 件だった。`db-tests` には、契約テストの入力として自社の発行者の役で渡す
予約ドメインの固定値が 1 件ある（`contract/jwks_fetch/harness.rs` の `own_issuers`）。これを `DPOL-48` の 0 件に数えないのは
Claude の案で、人の確認待ちである。`google.rs` の値を自社の `iss` に数えないのは Claude の読みで、人の確認待ちである。

## 結果

基準は origin/main の `8dd10659a`、rustc は `1.100.0 (0ef1bc386 2026-11-09)`。

- `cargo test -p fandhe-auth-core --locked --test provider_issuer_literal_scan`: 終了コード 0、7 passed。走査は
  506 ファイル・本番の文字列 9884 件。
- `attempt_gate_scan`・`key_port_scan`・`host_value_copy_scan`: 終了コード 0。`make lint`・`make check`: 終了コード 0。
- `make test` は 10 分の上限で打ち切られたため、分けて流した。`-p fandhe-auth-core` は終了コード 0（4837 passed・
  0 failed）。core 以外は 1 回目が上限で打ち切られ（打ち切りまで 0 failed）、残りの 6 crate と 4 crate の doctest を
  足して流し、終了コード 0。1 回の `make test` の通しは未検証。
- F3 にマクロへの単独の引数を足した後に流し直したのは、この走査の試験（7 passed・506 ファイル・9884 件）、
  `cargo clippy -p fandhe-auth-core --all-targets -- -D warnings`、`cargo fmt --all -- --check`。`make check` は
  時間の上限で打ち切り、`make test`・`make lint` とあわせて足した後は未検証。
- F3 に `include` の名前を足した後（2027-01-02）: この走査の試験は 7 passed・506 ファイル・9884 件で終了コード 0、同じ対象の
  `cargo clippy -- -D warnings` は終了コード 0。`include` を外した形では、`via!(include, ..)` の対照で落ちる（終了コード 101）。
- 監査の指摘を直し、main の `71c6641af` を取り込んだ後（2027-01-02）: 7 passed・506 ファイル・9904 件で終了コード 0、同じ対象の clippy は
  終了コード 0。ホストに `,` を認める形では、足した対照で落ちる（終了コード 101）。

変異（どちらもコミットしていない。終了コード 101）:

| 変異 | 落ちた所 |
| --- | --- |
| `Issuer::from_config` の未設定を固定の URL で埋める | `F1 core/src/issuer.rs` |
| `issuer/discovery.rs` に URL の定数を足す | `F1 core/src/issuer/discovery.rs` |

## 限界と残り

- `://` を含まない値（スキームの無いホスト名などを生の `&str` の `iss` の口へ直接渡す形を含む。口の置き換えは #5316）と
  断片の組み立て、バイト配列・数値・文字リテラルからの組み立て、手続きマクロ、外の crate の定数、
  実行時の環境変数、表の URL の使い回し、`src` の外（`build.rs` など）は見えない。
- マクロに渡す名前は直接の引数で、開閉の括弧・`,`・`;`（手前は `::` も）に挟まれた形だけを見る。内側の括弧の中
  （`via!((env), ..)`）や、ほかの区切り（`via!(env => ..)`）で渡す形は見えない。
- `db-tests` のホストは、リテラルの文字だけを見る。差し込み（`{..}`）は位置によらず、実行時の値が `/` などを含んでホストを
  変えても見えない。
- 実装の段では `security-auditor` の監査は未実行だった（2027-01-02 に独立の監査〔AI〕を行い、指摘 5 件をこの記録と走査に
  反映した。AI の一次の確認で、安全の確定ではない。`CG-2`）。実装した側で見たのは、依存の追加が無い、
  本番のコードを変えていない、失敗の表示に文字列の中身が出ない、足した試験の URL は予約ドメインと既存の表の値、の点だけ。
- 比較結果の記録と使い方の文書は #5322、生の `&str` を受ける口の置き換えは #5316 の引き継ぎに残る。

# TASK-780 6/6 組み立ての比較結果の記録（#5322）

〔モック〕〔仮想〕の記録で、`DPOL-48`（検討中）・`TASK-780` を満たした・確定にする記録ではない（`ACPT-7`・`CG-2`）。コードと試験は
変えていない。base は origin/main の `b9b90380d`、実行日は 2027-01-02、rustc は `1.100.0 (0ef1bc386 2026-11-09)`。spec は origin/main が
指す pin `6c34124a` の `DPOL-48` の行と `TASK-780` の内容の行だけを読み直した。

`DPOL-48` の操作は discovery・ID トークン・アクセストークン・JWKS・introspection の `iss` の比較を挙げる。
**JWKS と introspection はまだ比べていない**（`TASK-780` の内容の行が挙げるのは前の 3 つ）。

## 比べた組み立て

`https://one.example.test`・`https://two.example.test:8443/tenant`・`https://Three.Example.test:443/Tenant%2fa`。3 つ目は、
正規化すると変わる表記が保たれることを見る。題は「2 つの組み立て」だが、下の discovery・ID・アクセスの試験は 3 つで見る。

## 比較の表

すべて通った。「試験側」は本番に無く試験が用意した部品。発行・検証・discovery の応答への本番の結線は、どの行にも無い。

| 比べた対象 | 試験 | 本番のコード／試験側 | 言えないこと |
| --- | --- | --- | --- |
| discovery の `issuer` の項目 | `dpol48_discovery_issuer_follows_each_assembly` | `validate`・`from_config`・`issuer_member`／なし | 応答そのものは未実装 |
| ID トークンの `iss` | `dpol48_id_token_iss_follows_each_assembly` | 署名・検証の部品／ペイロードの組み立て | 発行側の追随は循環する。`validate` は通していない |
| アクセストークンの `iss` と、導くクレーム名（`CLM-17`） | `dpol48_access_token_iss_follows_each_assembly` | クレームの組み立て・署名・検証／生成器と署名の口 | 発行の結線。`validate` は通していない |
| 検証の設定（発行と検証の 3×3） | `dpol48_verifier_accepts_only_its_own_assembly_issuer` | `from_issuer`・`iss` の照合／鍵は発行側に固定 | 見たのは `iss` の違いだけ（同じ組み立ては受理し、違えば `iss_mismatch`） |
| 近い発行者（`SIGN-5`） | `sign5_near_issuers_are_rejected_as_iss_mismatch` | 同上／`Issuer::parse` で直接作る | 挙げた表記の差だけ |
| 4 か所への受け渡し（2 つの発行者） | `configured_issuer_reaches_four_consumers_unchanged` | `validate`・各部品／部品を直接呼ぶ | Logout Token の `iss` と `acr` は見ない |
| 本体のソースの固定値の走査 | `provider_issuer_literal_scan` | 本番の `src` を読む／走査そのもの | 5/6 の限界のとおり。`db-tests` の 1 件と外部 IdP の値を数えない扱いは人の確認待ち |

実行は `cargo test -p fandhe-auth-core --locked` に次を足した 3 つで、どれも終了コード 0・0 failed・0 ignored、`warning` で始まる行は 0。

- `--lib configured_issuer`: 5 passed
- `--lib dpol48_`: 4 passed（上と 3 件が重なる）
- `--test provider_issuer_literal_scan -- --nocapture`: 7 passed。508 ファイル・本番の文字列 9908 件

## 読み方の限界

- 1 つの組み立てで全部を並べて比べる 1 本の試験は無い。一致は、各試験が同じ値のリテラルとの完全一致を見ていることから読んだ。
- 変異の結果は 2/6〜5/6 の節のもので、この段では流し直していない。

## 残り

| 残り | 持ち主 |
| --- | --- |
| discovery の応答の全体 | #3654・#3655（`jwks_uri` は #2557、`device_authorization_endpoint` は #2864、RFC 8414 のパスは #3662） |
| 本番の ID トークンの組み立てと、そのクレーム名 | `TASK-284`（#3587） |
| 生の `&str` を受ける口の置き換えと `Issuer::from_config` の結線 | #5316 の引き継ぎ |
| 開発プロファイルの `http://localhost` | #3570・`TASK-273` の残り |
| JWKS・introspection の比較（候補は #2557・#3628）、認可応答・誤りのリダイレクト・Logout Token の `iss`、下流の検証部（`crates/client`） | 未定（人が決める） |

使い方と、全体の試験の結果は `task-780-usage.md`。
