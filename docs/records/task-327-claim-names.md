# TASK-327 クレーム名の最終との関係の記録

## 位置づけ

- 対象: `TASK-327` の 8/8（#453。親 #445）。行は `CLM-1`・`CLM-2`・`CLM-3`・`CLM-29`。
- 基準: 実装の base は `origin/main` の `6b1235d1`、`docs/spec` の pin は `fbc28b71`。
- 事実の記録で、判定と「確定」への変更は人が行う（`ACPT-7`）。#445 の受け入れの判定も人が行う。判定の欄は空けておく。
- 型・module の置き場と名前は仮称で、人の確認待ち（`LIB-15`。`D-2026-12-03-20` の線引きで置き場が動く予定でも、今の行の要求のまま）。
- spec の本文は写さず ID で引く。最終の文字列は書かない（名前は `<iss>/…` の形で示す）。

## 分担

| 名前・値 | 最終を持つ TASK（issue） | 根拠の ID | TASK-327 の実装が持つ範囲 |
| --- | --- | --- | --- |
| 9 クレームの名前・`auth_time`・`acr`・`amr` の名前 | 待つ文字列は無い（登録済みの名前。書き手の読み） | `CLM-1`・`CLM-2` | 定数と組み立て |
| 認証イベント ID のクレーム名 | 定数を 1 か所にまとめるのは `TASK-337`（#2618）。最終の文字列を実装と試験へ当てて流し直すのは `TASK-346`（#5001）。末尾の語の固定は `TASK-14`（#131）で済み | `CLM-17`・`D-2026-10-23-9` | `<iss>` + 末尾のパスを組み立てる定数 |
| `acr` の値と最終の文字列・合意値 X | 値は `TASK-341`（#2290）、当てはめは `TASK-346` | `CLM-21` | 呼び出し側から文字列を受けるだけ |
| `amr` の値 | `TASK-342`（#2357） | `CLM-2` | 呼び出し側から値を受けるだけ |
| 認証イベント ID の値の導出 | `TASK-337` | `CLM-17` | 値を受けるだけ |
| `jti`・認証イベント ID の長さの上限 | 当てはめは `TASK-346`。`jti` の残りは #3707・#3708（`TASK-328`） | `CLM-35`・`CLM-34` | 上限の当てはめは無し |

## 今の実装の状態

- 認証イベント ID のクレーム名の末尾は `crates/core/src/access_claims.rs` の `AUTH_EVENT_ID_CLAIM_PATH` が持ち、`iss` から名前を組み立てる。直前に `TODO(TASK-346)` を残している。
- 定数は `TASK-327` の 1/8〜2/8 で置いた。`TASK-337` が持つ定数の置き場をここのままにするか移すかは、`TASK-337` で決まる（未定）。
- 定数の値は `D-2026-10-23-9` で固定された末尾の語と同じ形。`TASK-346` は open で、当てはめ・流し直しの記録はまだ無い。
- `https://` の後のパスの中に `//` を含む名前を 0 件にする数え上げは、`TASK-327` の実装・試験に無い。持ち主は決めつけない。

## 最終の文字列が変わったときに追随するファイル

| パス | 確かめていること |
| --- | --- |
| `crates/core/src/access_claims/bulk_issuance_tests.rs` | 定数の値の `assert_eq!` |
| `crates/core/src/access_claims/tests.rs` | 組み立てた名前が `iss` + 定数に一致 |
| `crates/core/src/access_claims/payload/tests.rs` | 直列化の出力 |
| `crates/core/src/access_claims/fixtures/rp_presentation_payload.json` | RP への提示の fixture（発行者は例のドメイン） |
| `crates/rp-stub/src/presentation.rs` | stub の受け口（`<issuer>` + 末尾のパス） |
| `crates/rp-stub/tests/presentation.rs`・`crates/rp-stub/tests/core_payload_presentation.rs` | stub への提示の試験 |

## 範囲外と残り

- `TASK-337`・`TASK-346` の作業そのもの。
- 本番の自社 RP での受理（持ち主の TASK は spec の行で未確認のため書かない）。
- `CLM-17` 等を満たしたとは書かない。当てはめは `TASK-346` の後。
