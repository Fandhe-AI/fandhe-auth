# TASK-780 1/6 発行者の `iss` を設定で受ける変更の記録（#5317）

`AuthConfig` に欄 `provider_issuer`（名前は仮称。`DPOL-48`）を足したときに広げた、走査の許可の表の記録。
この拡大を受け入れるかは利用者が決めることで、この記録は受け入れの記録ではない。判定と「確定」への変更は人が行う
（`ACPT-7`）。走査と試験が通ることを、安全の確認と読まない（`CG-2`）。

## 広げた許可の表

理由の「足さないと落ちる」は走査のコードの読みで、行を外して流す確認はしていない。

| 表 | 足した行 | 理由 | この後、走査が見逃し得る形 |
| --- | --- | --- | --- |
| `config_secret_field_scan.rs` の S1 の例外 | `PROVIDER_ISSUER` = （`provider_issuer`, `Option<String>`） | 欄の型が許可の型に無いので S1 に当たる。値は公開する URL | 欄の名前と型だけを見て、中身は見ない。この欄の用途を変えて秘密を持たせても通る。`validate` は `@`・`?`・`#` を拒むが、path の部分に置いた秘密は受ける |
| `free_text_judgement_scan.rs` の `CARRIER_CLASSES` | `Issuer`（`PUBLIC`） | `VerifyIssuer::from_issuer` の引数が、文字列を運ぶ型 `Issuer` を受ける（R2c） | 型の名前だけで照合する。別の module や crate に同じ名前の文字列の型ができても通る。分類と中身の対応は照合しない |
| 同じファイルの `RAW_ARG_NAMES` | （`with_provider_issuer`, `value`, `PUBLIC`） | 生の文字列の引数なので、行が無いと R2c に当たる | 関数名と引数名だけで照合する。同じ名前の関数と引数なら、別の型や crate でも中身によらず通る |

## 値が表示に出る範囲

`config_secret_field_scan.rs` には、例外を足すときは `{:?}`・`{:#?}`・`serde` の出力の照合の試験も足すという注がある
（`HOST-20`）。この変更の扱いは次のとおりで、注を全部は満たしていない。

- 試験 `rejected_issuer_is_not_echoed` が見るのは、`validate` が返す `ConfigError` の `{}`・`{:?}`・`{:#?}` だけである。
- 検査前の `AuthConfig` の `Debug` は、渡した値をそのまま出す。userinfo を誤って入れた値も出る。
  `with_provider_issuer` の rustdoc に書いてあるが、この出力を確かめる試験は無い。
- `ValidConfig` の `Debug` は、検査を通った値を出す（同じく試験は無い）。
- `AuthConfig` と `ValidConfig` は `serde` の trait を導出していない。

## 人の確認待ち

- 上の 3 行の許可の表の拡大を受け入れるか。
- 分類 `PUBLIC` と理由の文は Claude の案。
- `AuthConfig` の `Debug` が検査前の値を出す扱いのままでよいか（試験を足すか、表示を変えるかを含む）。
