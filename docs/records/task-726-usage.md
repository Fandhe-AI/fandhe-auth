# TASK-726 (10/10): 設定の検査の使い方と全体の確認の記録

## 1. 位置づけ

- 対象: `TASK-726`（#5291）の 10/10（#5301）。行は `HOST-17`〜`HOST-20`（すべて検討中のまま）。
- base: `cc34dcd0`。spec の pin: `70fde47`。実行日: 2026-12-26。`cargo 1.100.0`・`rustc 1.100.0`。spec は `TASK-726` の節だけを読み直した。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。型・欄・関数の名前は仮称で、人の確認待ち。
- 未検査の行が残るので、この段が終わっても `HOST-17`・`HOST-18`・`TASK-726` を満たしたとは書かない。
- 一覧の記録は `task-726-config-items.md` が入口。同じ接頭辞の `-limits`・`-excluded`・`-checks`・`-coverage` のファイルに分かれる。

## 2. 段ごとの対応

| 段 | Issue | PR | 内容 |
| --- | --- | --- | --- |
| 1/10 | #5292 | #6289 | 設定の型と既定値 |
| 2/10 | #5293 | #7729 | 境界と関係式を持つ項目の一覧 |
| 3/10 | #5294 | #7761 | `validate` と未設定の拒否 |
| 4/10 | #5295 | #7791 | 時間の境界と関係式 |
| 5/10 | #5296 | #7801 | 回数と件数の上限 |
| 6/10 | #5297 | #7895 | 残りの項目の検査 |
| 追加 | — | #7921・#7931 | 上限の追加と、決定の反映 |
| 7/10 | #5298 | #7957 | 初期値の照合 |
| 8/10 | #5299 | #7968 | 秘密値の欄の走査 |
| 9/10 | #5300 | #8011 | 境界の 3 点と一覧の照合 |
| 10/10 | #5301 | この段 | 使い方と全体の確認 |

## 3. 使い方（組込み先）

### 3.1 手順

1. `AuthConfig::new()` で始め、`with_*` で値を入れる。
2. 起動時に `validate()` を呼ぶ。
3. `Ok(ValidConfig)` のときだけ受付を始める。`Err` なら起動しない。

起動を止める実行と、環境変数・ファイルからの読み込みは組込み先の担当で、本体は行わない（`HOST-17`・`HOST-22`）。

### 3.2 既定値の無い必須の欄

次の 8 欄は、設定しないと `validate` が拒否する。本体は推奨値を示さない（`HOST-19`）。

- `max_partition`
- `first_passkey_grant_ttl`
- `status_probe_interval`
- `status_snapshot_max_age`
- `external_login_flow_ttl`
- `outbox_lease`
- `rp_iat_future_tolerance`
- `client_assertion_max_lifetime`

追記（`TASK-780` 1/6。上の一覧は書き換えない）: `provider_issuer`（自社の Provider の発行者の URL。`DPOL-48`。名前は仮称）は型が `Option` だが必須ではなく、上の一覧に入れない。未設定は `validate` を通る。未設定の拒否は発行者を使う側が持つ約束で、発行・検証への結線はまだ無い。欄を足すときは、試験の `REQUIRED` か `UNSET_ALLOWED`（`auth_config_validate.rs`）のどちらに入れるかを決め、後者なら使う側で拒否する箇所も書く。

追記（`TASK-780` 6/6）: `provider_issuer` の使い方は、接頭辞 `task-780-` を付けた `usage.md` にある。

### 3.3 値と境界の調べ方

- 欄ごとの既定値と境界の表は、ここに写さない。`with_*` の rustdoc、`-coverage` の 2 章、`-checks` の 13.3 を読む。
- 項目をまたぐ関係式は `task-726-config-items.md` の 5 章を読む。
- コード例は書かない。コンパイルされる例は `crates/core/src/auth_config.rs` の module の doctest、
  結線の例は `crates/minimal-host/src/host.rs`（試験専用）を読む。試験の数値は要件の値でも推奨値でもない。
- 締める側だけを受ける欄が多い。範囲の外は丸めず、既定値で埋めずに拒否する。検査を外す口は無い（`DPOL-32`）。
- 秘密値を設定に入れない（`HOST-20`）。`AuthConfig` の `Debug` は値を出すので、`delivered_code_alphabet` に秘密を渡さない。

## 4. 拒否の読み方

- `ConfigError` は項目名（`item()`）と種類（`kind()`）だけを持ち、設定の値を持たない（`SECR-23`）。
- 返るのは最初の 1 件だけで、未設定を先に見る。直してもう一度呼ぶ。複数の欠陥でどれが先に出るかに依存しない。
- `ConfigErrorKind` は `non_exhaustive`。種類は rustdoc を読み、`match` には残りの腕を置く。
- 関係式の違反では、変えた欄と報告される欄が違う組がある。`-coverage` の 2 章の 2 つ目の表の 3 組のほかに、少なくとも次の 2 組がある。
  - `api_key_max_lifetime` を既定の期限（`api_key_default_lifetime`）より短くすると、`api_key_default_lifetime`・`TooLong` が返る。
  - `change_feed_retention` を `notice_retry_cutoff` より長くすると、`notice_retry_cutoff`・`TooShort` が返る。

## 5. `Ok` が保証しないこと

- 未検査の行が 40 行ある（`-coverage` の 4 章）。試行の制限（`THRT-26`・`LIFE-63`）、招待・TOTP・クライアント認証の上限、
  DPoP の窓と長さなどを含む。行の要求は有効なままである。
- 登録ごとの寿命の上限（C7。`OPRV-39`・`OCL-7`）と `SESS-25`（C16）の起動時の拒否は、公開の口から働かない（#7914・#7976・#7977）。
  - 2026-12-26 追記（#7977）: 登録の読み込みの公開の入口 `client_registry::load_registrations` を実装した（`task-726-reg-loader.md` の 13 章）。上の行は記録した時点のもの。
- 検査だけがあり、値を使う処理が無い欄がある。`crates/*/src/` を欄の読み出しの呼び出し形
  （`.欄名()`）で検索し、`auth_config` の module と試験のファイルを除くと、読み出しがある欄は 13、無い欄は 19 だった。
  読み出し側は、欄の値を各領域の型へ移すところである。別の呼び方は拾わない発見的な数えである。
  読み出しがあることは、設定した値が実行時の処理に効くことを意味しない。
- `status_snapshot_max_age` と `delivered_code_length` は上限が無く、`InviteValueFormat`・`TokenExchangeLimits` は一覧に無い。扱いは #8021。
- `client_assertion_max_lifetime` は設定値を見るだけで、assertion の実行時の検査はしない（`OCL-25`）。

## 6. 項目を足す・変えるときの手順

期待は緩めない。数値は出典の ID を持つものだけを置き、値が未決なら置かずに未設定を拒否する。

- `crates/core/src/auth_config.rs`: 欄、`new()` と doc の一覧、`with_*` と読み出し、module の `compile_fail` の例、必須の欄なら正の doctest
- `crates/core/src/auth_config/`: `validate` の分解（`..` を使わない）と検査。種類を足すなら `Display`
- `crates/core/tests/`: `auth_config.rs`・`auth_config_validate.rs`・`config_boundary_points.rs`・`config_item_list_scan.rs`・
  `config_secret_field_scan.rs`・`host_value_copy_scan.rs`（組込み先が持つ値の口）
- 走査の確認: `no_config_reload_scan.rs`（`&mut self` の口を置かない）
- 一覧の記録。表の行を足し引きしたら `config_item_list_scan.rs` の表も直す
- 必須の欄なら `crates/minimal-host/tests/host_config/mod.rs`
- `CHANGELOG.md`

## 7. 要件と試験の対応

| 行 | 確かめたこと | 試験の所在 | 確かめていないこと |
| --- | --- | --- | --- |
| `HOST-17` | 未設定と範囲の外を項目名つきで拒否する。拒否された設定では最小の組込み先を作れない | `auth_config_validate.rs`、`crates/core/src/auth_config.rs` の `compile_fail`、`minimal-host` の `startup_config.rs` | 実際の組込み先が起動を止めること。登録の検査を公開の口から働かせること |
| `HOST-18` | 検査がある欄の内側・ちょうど・外側。一覧の行の分類。公開の設定の型の走査 | `config_boundary_points.rs`、`config_item_list_scan.rs` | 満たしていない（未検査の行がある）。C4・C6・C9 の負の試験は無い |
| `HOST-19` | 本体の既定値と従来の決定の値の照合。組込み先の値を固定しないことの走査 | `auth_config.rs`、`auth_config_validate.rs`、`host_value_copy_scan.rs` | 組込み先の実際の初期値の一式。従来の決定に値が無い欄（`-checks` の 13.3） |
| `HOST-20` | `AuthConfig` の欄に秘密値を直接持つ形が無いことの走査 | `config_secret_field_scan.rs` | 走査は発見的。秘密の欄が 0 件なので、出力の照合は対象が無い。組込み先の設定の型 |

試験のファイル名は、`minimal-host` と書いたものを除き `crates/core/tests/` の下。

## 8. `TASK-726` 全体の照合

| 対象 | 今の状態 |
| --- | --- |
| spec の成果物: 検査関数 | `AuthConfig::validate`。検査しない行がある（5 章） |
| spec の成果物: 設定項目の一覧 | `task-726-config-items.md` と分割のファイル |
| spec の成果物: 拒否の試験 | 7 章の試験 |
| #5291: sub-issue 10 件の完了 | 1/10〜9/10 は閉じている（5/10・6/10・9/10 は未検査の行を残した）。10/10 はこの段 |
| #5291: 成果物が spec とそろう | 人の判定待ち |
| #5291: 5 点の関係式と起動時の負の試験 | `OPRV-39`／`OCL-7` は、公開 API からの起動時の拒否が未充足。`SESS-47`／`SESS-39` は欄が 1 つで破る組が無い |

## 9. 記録の後に変わった点

元の文は書き換えず、ここに書く（2026-12-26）。

- `-coverage` の 3 章は、期限の検査の #1177 を未実装と書く。#1177 はその後 #8010 で閉じた。同じ state の再使用の拒否（#1178）は残る。
- `-coverage` の 6 章は、上限の無い 2 欄の追跡先が無いと書く。今の追跡先は #8021。

## 10. 結果（新規に実行）

出力の全体は記録せず、終了コードと件数だけを書く。

| コマンド | 終了コード | passed / failed / ignored | `warning` で始まる行 |
| --- | --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test config_item_list_scan` | 0 | 14 / 0 / 0 | 0 |
| `cargo test -p fandhe-auth-core --locked --test auth_config --test auth_config_validate --test config_boundary_points --test config_item_list_scan --test config_secret_field_scan --test host_value_copy_scan` | 0 | 70 / 0 / 0（13・23・4・14・10・6） | 0 |
| `cargo test -p fandhe-auth-core --locked --doc auth_config` | 0 | 5 / 0 / 0 | 0 |
| `cargo test -p fandhe-auth-minimal-host --locked --test startup_config` | 0 | 5 / 0 / 0 | 0 |
| `make build` | 0 | - | 0 |
| `make lint` | 0 | - | 0 |
| `make test` | 0 | 6782 / 0 / 316 | 0 |

- `make test` の ignored 316 件は実行していない。
- 上の表は、`auth_config.rs` の module doc の 1 行と一覧の記録の 16 章を直した後に流した。
- `make check`・`make secret-scan` はこの文書を書いた後に流すため、結果は PR 本文に書く。

## 11. 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 設定項目の一覧の文書がある | `task-726-config-items.md` と分割のファイル |
| `cargo test` が通る | 10 章の `make test`（`cargo test --workspace --locked`） |
| 結果の出力を記録している | 10 章（終了コードと件数） |

## 12. 限界と残り

- 結果は〔仮想〕〔モック〕の範囲。`compile_fail` は別の誤りでも合格になりうる。走査は人のレビュー（`TASK-83`）の代わりにならない。
- 登録の読み込みの公開: #7914・#7976・#7977。
- 上限の無い設定と一覧に無い型: #8021。
- 未検査の行: `-coverage` の 4 章の持ち主。打ち切り時間（M8）は、持ち主の候補で open なのが `TASK-401`（#1269）で、どの TASK が追うかは利用者の判断待ち。
- 外部ログインの開始の入口の公開: #7917。
- #5301 を閉じても上の残りは解消しない。

## 13. 人が決めること

- 仮称の名前
- 公開する登録の読み込みの名前・形・置き場（#7976）
- #8021 の 4 つの対象の扱い
- 打ち切り時間（M8）をどの TASK が追うか
- 親 #5291 を閉じるか

追記（2026-12-28。#8153。上の文は書き換えない）: M8 は欄 `outbound_timeout`（仮称）になった（既定 10 秒・上限 30 秒。`outbox_lease` はこれと 2 秒の長い方より長くする〔2 秒の側は利用者の答え。2026-12-28。仕様への記録は次の回〕）。
組込み先は `valid.config().outbound_timeout()` を自分の `OutboundHttp` の実装へ渡す。渡さないと効かない。失効の通知の送出と公開鍵（JWKS）の取得には、
この値でなく `outbound_http::NOTICE_AND_JWKS_TIMEOUT`（2 秒）を持たせた別の口を使う。
口を 1 つしか渡せないときは、実装が要求の宛先を見て、接続の `jwks_uri` 宛を 2 秒で打ち切る。

## 14. 判定の欄

| 項目 | 判定 |
| --- | --- |
| 使い方の文書 | 未記入 |
| 結果の扱い | 未記入 |
| 残りの扱い | 未記入 |
| 親 #5291 の成果物が spec とそろっているか | 未記入 |

## 15. 追記（#8322。上の文は記録した時点のもので、書き換えない）

- `delivered_code_length` は 6〜10 になった。`InviteValueFormat` は削除した（招待の値は 43 文字の固定）。12 章の該当の 2 件は今の状態ではない（`D-2026-12-31-3` の (3)(n)(o)。詳細は `-coverage` の 9 章）。
