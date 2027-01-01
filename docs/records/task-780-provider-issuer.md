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
