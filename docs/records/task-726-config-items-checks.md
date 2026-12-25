# TASK-726 残りの項目の検査（6/10）

`task-726-config-items.md` の 12 章の本体（Issue #5297）。一覧の表は記録した時点のもので、書き換えない。
名前（欄・型・関数）は仮称で人の確認待ち。欄を `AuthConfig` に置くことは Claude の案で、`LIB-15` の判定ではない。
R の行（12.3）を除く振り分けの規則も Claude の案で、決定ではない。値と向きが決まり単独の設定値で表せる行を実装し、
値か向きが未決・伺いが要る・起動時の検査を別の open の Issue が持つ・`validate` の入力に無い行は実装しない。
この記録は `HOST-17`・`HOST-18` を満たしたことを意味しない（`ACPT-7`）。

## 12.1 この段で足した欄（23 → 32）

検査は `auth_config/time_rules.rs` と `ApiKeyLifetimePolicy::from_config`、試験は `tests/auth_config_validate.rs`。
欄を読む側はまだ無い。

| 表 B | 欄 | 検査 | 未決で置かない境界 |
| --- | --- | --- | --- |
| T5 | `session_country_retention` | 30 日以下、0 を拒否 | 下限 |
| P3 | `auth_code_ttl` | 60 秒以下、0 を拒否 | — |
| P7 | `client_assertion_max_lifetime` | 未設定・0・表せない値を拒否（値は自社 RP の側） | 上限（`validate` は 1 時間以上も受理し、`OCL-25` の 1 時間の受理 0 件の期待を保証しない。12.3） |
| P10 | `rp_jwks_max_stale` | 1 時間以下、0 を拒否 | — |
| M2 | `delivered_code_ttl` | 10 分以下、0 を拒否 | — |
| G6 | `device_code_expires_in` | 600 秒以下の整数の秒、0 を拒否 | 下限。短くしたときの、時間あたりに試せる回数と確率（`DGRT-17`・`DGRT-19`）への影響は未決（`D-2026-12-08-4` の (5)(d)）で、`Ok` はそれを保証しない |
| G7 | `device_poll_interval` | 5 秒以上の整数の秒、表せる値 | 上限 |
| M4・C15 | `api_key_default_lifetime`・`api_key_max_lifetime` | 既定 ≤ 最大 ≤ 366 日、0 を拒否 | 最短の値は置かない |

C16（`SESS-25`）は登録の値が要るので、`client_registry` の `load_registrations_checked`（crate 内）が全ての登録に当てる
（全件に当てるのは厳しい側の読み）。試験は `lifetime_limit/session_bound_tests.rs`。本番の呼び出し元は無い。

## 12.2 既に検査がある（数値を重ねて置かない）

| 表 | 検査の場所 | 拒否の試験（関数名） | `validate` から届くか |
| --- | --- | --- | --- |
| A9・A10 | `CodeFormat::from_config` | `values_outside_existing_checks_are_rejected` | 届く |
| T12 | `RpConfig::validate` | `production_rejects_non_suffix_hosts`・`development_rejects_non_localhost_origin_hosts` ほか | 届かない（型の構築時） |
| P16 | `RS256_MIN_MODULUS_BITS` | `sign3_modulus_bit_boundary` | 届かない |
| P19 | `client_registry/client_name.rs` | `length_bounds_in_scalar_values`・`ocl63_bad_client_name_is_rejected_by_the_loader` | 届かない |
| M6 | `ClockSkewTolerance` | `plg_10_tolerance_range_and_default` | 届かない |
| C7 | `client_registry/lifetime_limit` | `ocl7_loader_rejects_lifetime_over_declared_max`・`ocl7_loader_rejects_declared_max_over_common_max` | 届かない |
| C14・G9 | `DpopLimits::new` | `agcr_26_retention_below_window_is_rejected_at_the_boundary` | 届かない |
| T10（API Key） | 固定の値（`RANDOM_BYTES`）。設定の口が無い | 検査の対象なし | — |

## 12.3 この段では実装しない

行の要求は有効なまま。`validate` の `Ok` はこれらを保証しない。

#5297 の利用者の決定（含めない行を除き「それ以外は、全部検査する」）との差がこの節で、受け入れ条件「一覧の全項目に検査がある」は満たしていない。
R の行（R1〜R9）をこの段で検査しないことと持ち主は、利用者の決定（行ごとの決定 ID は表）。それ以外の行の振り分けは Claude の案で、決定ではない。
実装するか、この形で条件を満たしたとするか（#5297 を閉じてよいか）は、#7894 で伺い中（答えはまだ無い）。

| 行 | 理由 | 持ち主 |
| --- | --- | --- |
| R1・R3〜R5（`THRT-26`） | 検査を作らない（`D-2026-12-24-10`） | `TASK-476`（#3734） |
| R2・R6（`LIFE-63`） | 検査を作らない（`D-2026-12-24-10`） | `TASK-764`（#5639） |
| R7（招待・開始・challenge） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #3735 |
| R8（TOTP） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #5628 |
| R9（クライアント認証） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #3556 |
| T7・T8・T9 | 向き未決 | `TASK-250`（#2322） |
| P7 の上限（`OCL-25`） | `OCL-25` は `exp − iat` が 1 時間の assertion の受理 0 件を期待するが、上限の数値を推測で置かない。`validate` は 1 時間以上も受理し、この期待を保証しない | 上限を置くかは未決（#7894 で伺い中）。assertion の実行時の検査は `TASK-307`（#3377） |
| T13 | 向き未決。RP 側の crate の値 | `TASK-538`（#1980） |
| P8 | 向き未決 | `TASK-307`（#3377） |
| P9 | 向き未決 | `TASK-310`（#3058）・`TASK-311`（#3384） |
| G3・G4 | 向き未決 | 持ち主は未定（`TASK-428` の Issue は閉じている）。向きは #7894 で伺い中 |
| G5 | 向き未決 | `TASK-429`（#1299） |
| M5 | 上下の向きが未決 | `TASK-767`（#5664） |
| A7・A8 の数値の境界 | 値が未決（未設定・0・表せない値の拒否はある） | 持ち主は未定（`TASK-729`・`TASK-599` に、数値の境界を持つ open の Issue は見当たらない）。境界は #7894 で伺い中 |
| M7 | 値が未決。型は `plugin-oidc` にある | `TASK-740`（#5721） |
| M8 | 値が未決 | `TASK-723`・`TASK-401` |
| M9・M10 | 設定で受けるかが未決 | 伺いの置き場だった #5716 は閉じている（持ち主は未定）。設定にするかは #7894 で伺い中 |
| T6 | 本体が持つのは応答のヘッダの要求値で、下げる設定は置かない | `TASK-813`（#6485・#6486） |
| M1 | 置き場が TOTP の別 crate と判定済み | #5615 |
| P11〜P14・C12 | 関係式の起動時の検査を持つと決定済み（`D-2026-12-19-3` の (3)(d)） | #2590 |
| P15・C13 | 起動時の検査が受け入れ条件にある。式の値は自社 RP の側 | #2829 |
| P17 | 登録の件数で、`validate` の入力に無い | #2147 |
| P18 | 登録の値 | #2148 |
| P20・G1・G2・C10 | 別の TASK の受け持ち | `TASK-451`・`TASK-424` |
| T10 の復旧コードの長さ | 未確認（長さの定数を検索で見つけておらず、設定の口も無い） | 持ち主は未定。設定にするかは #7894 で伺い中 |
| G8（デバイスコードの長さ・申告した環境の長さ・`slow_down` の増分） | 固定の値で、設定の口を置かない（`D-2026-12-08-4` の (3)(d)） | 固定の値の実装は持ち主の TASK |
| 表 D の D2 | 数値の設定ではない構造の検査 | 各行の TASK |

- R7〜R9 は、`validate` が通ってもこの 3 つの上限が設定済みとは言えない。
- R7〜R9 の「未設定なら起動を拒否する」要求は持ち主の issue に残る。#3735・#5628・#3556 は保留中（`hold:boundary`。2026-12-25 に確認）で、解除まで未設定のまま検査を通りうる。
- 向き未決の行を、既定値を上限にする厳しい側で実装するかは、人に伺う（G3・G4 は #7894 で伺い中）。
- `client_assertion_max_lifetime` に上限（例えば 1 時間未満）を置くかは、#7894 で伺い中。

## 12.4 4/10 と 5/10 から引き継いだ点

- 登録の結線: crate 内の入口（`load_registrations_checked`）まで。本番の呼び出し元は無く、公開は残る（持ち主は未定。`TODO(TASK-726)`）。
  #5298〜#5301 の題名にこの結線は無い。#5297 を閉じると追跡先が無くなるので、この段の PR は `Closes` でなく `Refs` にする。
  受け先と、#5297 を閉じてよいかは、#7894 で伺い中。
- C7 は `AuthConfig::validate` から呼ばれない。`OPRV-39`・`OCL-7`（C7）と `SESS-25`（C16）の起動時の拒否は、公開 API からは未充足のまま。
- D2: 各行の TASK が持つ。
- RL7: `AuthConfig`・`ValidConfig` の `&mut self` を `core/src/` の本番ファイルの `impl` 全体で数える（対応済み）。
- `ValidConfig` を受ける公開の口と、外部ログインの開始の入口は作らない（維持）。

## 12.5 `HOST-18` の走査（`task-726-config-items.md` の 7 章 2）

7 章 2 が「#5297 で扱う案」（記録者の案）とした 2 点は、この段では扱っておらず、残り。走査の受け先は #7894 で伺い中。

| 点 | この段にあるもの | 残り |
| --- | --- | --- |
| 一覧に載らない設定項目が公開の設定の型にあるかの走査 | `every_field_has_a_rejected_setting` が `AuthConfig` の欄の名前と試験の中の表を突き合わせる | 表 A・B との突き合わせと、`AuthConfig` 以外の公開の設定の型の走査 |
| 境界を持つのに検査していない項目が 0 件であることの確認 | `validate` が `..` なしの分解で欄の追加に気付かせ、上の試験が欄ごとに 1 つの拒否（0 や空など）を見る | 欄ごとの境界の有無の確認。12.3 に未検査の行がある |

