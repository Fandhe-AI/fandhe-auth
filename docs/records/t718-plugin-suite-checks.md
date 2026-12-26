# TASK-718 3/10 Plugin の契約テストの検証の記録（#5233）

判定の欄は人が記入し、AI は埋めない（`ACPT-7`）。本体の記録は `t718-plugin-suite.md`。

## 検証の記録

基準は `origin/main` の `d8542c1a`（取り込んだ後の作業ツリー）。実行は修正の Agent で、人の確認ではない。

- `make test`・`make build`・`make lint` は終了コード 0。`make test` の 1 回目は 598 秒の打ち切り（終了コード 124）で、ビルド済みの状態で流し直した。
- `make check` 全体の終了コードは未検証（598 秒で `storage-api` の実行中に打ち切り）。打ち切りより前の検査は出力の上では進み、`storage-api`・`sql-embed`・`secret-expose`・`set-cookie`・`console-iso`・`pid-exits` は個別に流して終了コード 0。
- `make secret-scan` は 0 件。`third-party-host` の normal・build の依存に `db-tests` は 0 件。
- `cargo semver-checks -p fandhe-auth-db-tests --baseline-rev d8542c1a --release-type minor` は破壊的変更の判定なし。版は上げていない。
- 未実行: `make api-diff`・`make lib-api`。
- `make non-exhaustive`・`make plugin-args`・`make method-add` は終了コード 2（`make non-exhaustive` の出力に Plugin の型の指摘は無い。他の 2 つは今回出力を読んでいない）。

レビューの指摘の直しと監査の指摘の 1〜8 回目の直し（`origin/main` の `6e3fcf51`、6 回目からは `624dba5f` を取り込んだ作業ツリー。実行は Agent で、人の確認ではない）。どの回も 2 crate の clippy（`-D warnings`）と `cargo fmt --all --check` は終了コード 0 で、`make` 全体と `cargo semver-checks` は流していない。`make` の個別の検査は、レビューと監査 1 が `secret-expose`・`secret-impl`・`crate-deps`、監査 2 からは `db-contract`・`crypto-scan` を足した 5 つで、全て終了コード 0。

| 回 | `cargo test`（0 failed） | `free_text_judgement_scan` | `plugin_contract`（前の版 → その版。同じ機械で続けて流した秒数） |
| --- | --- | --- | --- |
| レビュー | 823 passed | 流していない | なし |
| 監査 1 | 0（件数の記録なし） | 流していない | なし |
| 監査 2 | 828 passed | 7 passed | 15 件・21.94 秒 |
| 監査 3 | 834 passed | 6 passed・1 failed（101。R3 `inspect.rs` の `prompt` 1 件）。許可の行を足した後は 7 passed | 21 件・74 秒（直接実行） |
| 監査 4 | 834 passed | 7 passed | 80.6 → 91.3 |
| 監査 5 | 836 passed | 7 passed | 93.1 → 81.8（全部の回と形を全ケースに当てると 54.5 → 82.2 で 1.5 倍超だったので絞った） |
| 監査 6 | 842 passed | 7 passed | 48.6 → 56.2 |
| 監査 7 | 845 passed | 7 passed | 133.8 → 131.8 |
| 監査 8 | 847 passed | 7 passed | 259.7 → 286.3 |

秒数は負荷（平均 7〜52）で大きく揺れる。監査 1 で取り出しの一覧の `contract/plugin/` の 4 行（16 回）を `inspect.rs` の 1 行（1 回）にまとめ、以後は変えていない。承認の欄はどの回も埋めていない。監査 5 で、検証を省く模擬（`NoVerify`）の不合格のケースに、直前の失敗の流れを受理した `PLG-6`・`PLG-13`・`PLG-15`・`PLG-21`・`PLG-39` が増えた。

監査 9（同じ条件）: 鍵の宛先を推し量る確認をやめ、入れ替えた鍵の確認に替えた。`cargo test` は 849 passed・0 failed、`plugin_contract` は 118.4 → 124.1 秒。`free_text_judgement_scan` は、足した関数の名前が `HAPR-9` の名前と型の走査の語に当たったので、鍵を回す関数ではないことに合わせて `shows_new_keys` に改めた（表・規則は変えていない。7 passed）。

監査 10（同じ条件）: 期限の経路の受理と拒否を対にした。2 crate の `cargo test` は 850 passed・0 failed、`free_text_judgement_scan` は 7 passed。`make check` は終了コード 0。

監査 11（同じ条件）: 期限の切れた鍵を失敗の直後に使う作りなどを足して見るようにした。2 crate の `cargo test` は 850 passed・0 failed、`free_text_judgement_scan` は 7 passed。

監査 12（同じ条件）: 未知の `kid` の取り直しで `kid` が見つかる経路を足した。2 crate の `cargo test` は 851 passed・0 failed、`free_text_judgement_scan` は 7 passed。

監査 r19 までの直しの後（2026-12-26。AI が流した結果で、判定ではない）: db-tests と third-party-host の `cargo test --no-fail-fast` は 866 passed・0 failed・0 ignored、`free_text_judgement_scan` は 8 passed、`attempt_gate_scan` は 22 passed。clippy（core を含む 3 crate）・fmt・`make secret-expose`・editorconfig-checker は終了コード 0。

PR のレビューの指摘の後（`SECR-16`・`SECR-30`。2026-12-26。AI が流した結果で、判定ではない）: 生の値を返す共通の関数をやめ、取り出しの一覧の `contract/plugin/inspect.rs` の行は 1 行（1 回）から用途ごとの 10 行（12 回）になった。承認の欄は埋めていない。模擬と見本の試験の入れ物の秘密値は `SecretString` にした。db-tests・third-party-host・core の `cargo test --no-fail-fast` は 4895 passed・0 failed・1 ignored、clippy（workspace）・fmt・`make secret-expose`・`make secret-scan`・`make crate-deps`・editorconfig-checker は終了コード 0。

署名の検証を省く変異を、検証に使う鍵の経路ごとに当てた結果（`mutants_that_skip_the_signature_on_any_key_path_fail`。模擬の実装で確かめた。形は鍵の一覧を別に取る 19 形）。

| 鍵の経路 | 変異 | 当てた形 | 落ちた理由 |
| --- | --- | --- | --- |
| 初回の取得 | `LaxOnFirstFetch` | 19 | 改竄などの署名の受理 |
| 期限の中の手元 | `LaxWithHeldKeys` | 18（毎回取る形を除く） | 改竄などの署名の受理 |
| 期限の後の取り直し | `LaxAfterExpiry` | 18（同上） | 取り直しの失敗の後の改竄した署名の受理 |
| 未知の `kid` の取り直し | `LaxAfterKidRefetch` | 12（取り直さない形も除く） | 鍵の入れ替えの後の改竄した署名の受理 |
| 失敗の後の手元 | `LaxAfterFailedRefetch` | 12（同上） | 未知の `kid` の失敗の後の改竄した署名の受理 |

鍵がトークンの応答に入る形（要求 1 回）は、経路が分かれないため当てていない。

監査 13（同じ条件）: 鍵の入れ替えの後の取り直しで claim の照合を省く変異 `LaxClaimsAfterKidRefetch` を足し、12 形で別の `nonce` の受理として落ちた。上の表の形の数は試験で固定した。2 crate の `cargo test` は 851 passed・0 failed。

`main` の `b99fbb07` を取り込んだ後（本体の版の定数を 0.0.5 に合わせた）: 1 回目は `attempt_gate_scan` の 8 件が落ちた。`main` に入った `HOST-26` の走査の表に、この段の公開の関数の行が無かったため。「契約テストの部品」の行を 8 つ足し（走査の規則は変えていない）、流し直した。`core`・`db-tests`・`third-party-host`・`minimal-host` の `cargo test` は 5182 passed・0 failed・6 ignored、`make lint`、`make check` の中身の 16 種、`make secret-scan`、`make secret-expose` は終了コード 0。`cargo semver-checks`（`--release-type minor`。基準は `b99fbb07`）は、`core`・`secret`・`db-tests`・`client`・`plugin-oidc` とも破壊的変更の検出 0 件。

PR #8071 の AI レビューへの対応: 見本の Plugin はクエリと本文の値をすべて符号化し、記号を含む値の試験を足した。走査の `inspect.rs` の `prompt` の許可は、置く行まで照合する（別の行に置き換えた手元の変異で落ちることを確かめた）。

独立したコードレビューへの対応（AI の作業の記録で、判定ではない）: 宛先の口を接続ごとにし、模擬の宛先を issuer から作る形にした（discovery は `{issuer}/.well-known/openid-configuration`）。別の接続の鍵の入力は、先に通った接続の鍵にした。変異 `FirstDestination`（送る前に許可リストで止まる）・`SharedKeyTable`（受理）を 6 形に当てた。応答の既定の `iat` を流れの時刻にし、古い `iat` を拒む作りが通ることを足した。`exp` の境界は時刻を戻さない形にし、実行器は同じ接続で時刻が戻ると不合格にする。OIDC の `openid` と、再認証の値が 1 語であることを見る（1 語に限るのは、値の全体の一致を足すと通る範囲が広がるため。`login consent` を送る Plugin は `login` を宣言する）。
4 crate（core・db-tests・third-party-host・minimal-host）の `cargo test --no-fail-fast` は 5193 passed・1 failed・6 ignored で、失敗は見本の試験の `encode` が別の接続の鍵に同じ `kid` を出したもの。`kid` を接続ごとにして third-party-host を流し直し、12 passed・0 failed。

軸の監査への対応（AI の作業の記録で、判定ではない）: 軸の表は `t718-plugin-suite-axes.md`。db-tests と third-party-host の `cargo test --no-fail-fast` は core・minimal-host と合わせた 4 crate で 5196 passed・0 failed・6 ignored。

## `state`・`nonce` の例外の 3 条件と箇所（`D-2026-12-26-3` の (3)(k)）

AI が箇所を挙げた表で、条件を満たすかの判定は人がする。

| 条件 | 見本（`third-party-host/src/plugin.rs`） | 契約テスト（`db-tests`） |
| --- | --- | --- |
| 値は要求ごとに新しく作る | 作らない。`begin` は渡された `HostFlow` の `state`・`nonce` をそのまま載せ、`HostPlugin` は `id` だけを持つ | 流れごとに違う値を渡す（`flow.rs` の `marker`）。認可要求に当該の流れの値が 1 件ずつあること（`inspect.rs` の `begin_url`）と、ほかの流れの値が無いこと（`url_exits`）を見る |
| URL は秘密値の型で持つ | `begin` は `SecretString` を返す | 試験側の口 `PluginUnderTest::begin` の戻りは `SecretString` |
| ログや `Debug` に出さない | ログの呼び出しは無い。`HostFlow` の `Debug` は中身を出さない。URL は `SecretString`（`Debug` は伏せる） | 完了の結果・誤り・要求の `Debug` に `state`・`nonce` が無いことを見る（`inspect.rs` の `exits`）。`PluginFlow` の `Debug` は中身を出さない。Plugin のログは見ない |

限界: 値を実際に作るのは呼び出し側で、この PR が示すのは、流れの値をそのまま使い、使い回さないところまで（#7168）。

