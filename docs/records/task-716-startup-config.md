# TASK-716 minimal-host の構築に設定の検査を結線する（#7771）

## 目的と範囲

`crates/minimal-host`（試験専用）の組込み先を、検査を通った設定からだけ組み立てられる形にする。根拠は `HOST-17`。
`LIB-4` は依存の向きの行で設定の検査は含まず、この作業で依存を足していないことの根拠として引く。
`task-716-minimal-host.md` の「限界・残り」の「設定の検査による起動の拒否が無い」の行の続きで、同じ記録の「使い方」の 2 はこの節で読み替える。
元の記録で変えたのは、その行の末尾に足した印だけ（元の文は書き換えていない）。

本体（`crates/core` ほか）の `src`・許可表・依存・`scripts/secret-expose-list.txt` は変えていない。core に `ValidConfig` を受ける公開の口は足していない。公開の型も足していない。

## 形

- 作り方は `MinimalHost::new(&AuthConfig, HostPorts) -> Result<MinimalHost, ConfigError>` だけ。中で `AuthConfig::validate` を呼び、拒否をそのまま返す。
  値ができないので、起動（`start`）もできない。
- 欄 `config` の型は `ValidConfig` で、`validate` でしか作れない。`MinimalHost` の欄は非公開。検査を飛ばす構築子・feature・環境変数・試験用の抜け道は置いていない。
- `MinimalHost::config()` は検査を通った設定を返す。流れの判定には、この設定の値を渡していない。
- 使い方: 1 で `HostPorts::new` を作り、2 で設定と一緒に `MinimalHost::new` に渡す（以降の手順は元の記録のとおり）。

## 試験

| 対象 | 試験（`crates/minimal-host/tests/startup_config.rs`） |
| --- | --- |
| 陽性対照（正しい設定で組み立ち、起動する） | `complete_config_builds_and_starts` |
| 未設定の必須の項目（8 件のそれぞれと、全て未設定） | `each_unset_required_item_is_refused` |
| 範囲の外の値（7 例） | `out_of_range_values_are_refused` |
| 関係式の違反（7 例） | `relation_violations_are_refused` |
| 誤りに設定値が出ない（2 例） | `errors_do_not_contain_the_configured_value` |

- 範囲と関係式は代表の例で、全ての欄の境界は core の試験（`crates/core/tests/auth_config_validate.rs`）が持つ。
- 試験の設定の置き場は `tests/host_config/mod.rs` の 1 か所。値は試験用で、要件の値でも推奨値でもない。
- 落ちることの確かめ: `new` の中の検査の対象を、渡された設定から固定の正しい設定に一時的に差し替えると、`cargo test -p fandhe-auth-minimal-host --locked --test startup_config` は
  `1 passed; 4 failed`（終了コード 101。通ったのは陽性対照だけ）。差し替えは戻した。

## 範囲外と限界

- 実際の組込み先が、拒否された設定で起動を止めることは範囲外（実行は組込み先）。本体は `Result` を返すまでで、この試験専用の crate の結果は組込み先の確認の代わりにならない。
- 設定の読み込み（環境変数・ファイル）は扱わない。
- `MinimalHost` の `Debug` は設定の全ての値を出す。今の欄に秘密値は無い。秘密値の欄が足されたときは `Debug` を見直す。
- `validate` の `Ok` が保証しないものは TASK-726 の `-checks` の記録の 12.3 にある。この組込み先が組み立つことは、そこに挙がる項目の設定や検査を意味しない。
- 登録ごとの寿命の上限の検査（`load_registrations_checked`）は `AuthConfig::validate` から呼ばれず、この結線にも含まない（同 12.4）。
  - 2026-12-26 追記（#7977）: 登録の読み込みの公開の入口 `client_registry::load_registrations` を実装した（`task-726-reg-loader.md` の 12 章）。最小の組込み先は `with_registrations` で両方を呼ぶ。上の節の「公開の型も足していない」は記録した時点のもの。
- 結果は〔仮想〕〔モック〕で、`HOST-17`・`HOST-18`・`LIB-4` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。人のセキュリティレビューは `TASK-83`。

## 確かめ

`CARGO_TARGET_DIR` はこの作業専用の置き場（2026-12-25 に流した）。

| コマンド | 終了コード | 件数・出力 |
| --- | --- | --- |
| `cargo fmt --check` | 0 | 差分なし |
| `make lint` | 0 | — |
| `make build` | 0 | — |
| `make test` | 0 | `test result` 406 行の合計で 6267 passed・0 failed・285 ignored |
| `make check` | 0 | — |
| `make crate-deps` | 0 | 14 members |
| `make secret-impl` | 0 | 秘密値の型の実装は `crates/secret/src/` の 1 件 |
| `make secret-expose` | 0 | 呼び出し箇所は `scripts/secret-expose-list.txt` と一致 |
| `make secret-scan` | 0 | 0 件 |

`make secret-scan` は初回に 1 件当たった（`vendor-token`）。値ではなく、この記録に書いた別の記録のファイル名の一部が接頭辞の形に一致したもので、引き方を書き換えて流し直した。

## 人の判定

未記入。
