# TASK-726 残りの項目の検査（6/10）

`task-726-config-items.md` の 12 章の本体（Issue #5297）。一覧の表は記録した時点のもので、書き換えない。
名前（欄・型・関数）は仮称で人の確認待ち。欄を `AuthConfig` に置くことは Claude の案で、`LIB-15` の判定ではない。
R の行（12.3）を除く振り分けの規則も Claude の案で、決定ではない。値と向きが決まり単独の設定値で表せる行を実装し、
値か向きが未決・伺いが要る・起動時の検査を別の open の Issue が持つ・`validate` の入力に無い行は実装しない。
この記録は `HOST-17`・`HOST-18` を満たしたことを意味しない（`ACPT-7`）。

2026-12-25 の追記: 検査しない行の扱いへの利用者の答え（2026-12-25 の一括の答え。#7894。spec の決定 ID はまだ無い）を、12.1〜12.5 に反映した。

## 12.1 この段で足した欄（23 → 32）

検査は `auth_config/time_rules.rs` と `ApiKeyLifetimePolicy::from_config`、試験は `tests/auth_config_validate.rs`。
欄を読む側はまだ無い。

| 表 B | 欄 | 検査 | 未決で置かない境界 |
| --- | --- | --- | --- |
| T5 | `session_country_retention` | 30 日以下、0 を拒否 | 下限 |
| P3 | `auth_code_ttl` | 60 秒以下、0 を拒否 | — |
| P7 | `client_assertion_max_lifetime` | 未設定・0・表せない値と、1 時間以上を拒否（1 時間以上の拒否は 2026-12-25 に足した。値は自社 RP の側） | — |
| P10 | `rp_jwks_max_stale` | 1 時間以下、0 を拒否 | — |
| M2 | `delivered_code_ttl` | 10 分以下、0 を拒否 | — |
| G6 | `device_code_expires_in` | 600 秒以下の整数の秒、0 を拒否 | 下限。短くしたときの、時間あたりに試せる回数と確率（`DGRT-17`・`DGRT-19`）への影響は未決（`D-2026-12-08-4` の (5)(d)）で、`Ok` はそれを保証しない |
| G7 | `device_poll_interval` | 5 秒以上の整数の秒、表せる値 | 上限 |
| M4・C15 | `api_key_default_lifetime`・`api_key_max_lifetime` | 既定 ≤ 最大 ≤ 366 日、0 を拒否 | 最短の値は置かない |

C16（`SESS-25`）は登録の値が要るので、`client_registry` の `load_registrations_checked`（crate 内）が全ての登録に当てる
（全件に当てるのは厳しい側の読み）。試験は `lifetime_limit/session_bound_tests.rs`。本番の呼び出し元は無い。

2026-12-25 の追記: 次の上限を足した（どれも受ける値を狭める向き。欄の数は変わらない）。出典は利用者の決定（2026-12-25 の一括の答え。300 秒は #7878 の追加の決定と #5297 の 3 回目の決定、ほかは #7894）。

| 欄 | 拒否する値 | 受ける最大 | 検査の場所 |
| --- | --- | --- | --- |
| `client_assertion_max_lifetime`（`OCL-25`） | 1 時間以上 | 1 時間未満 | `auth_config/time_rules.rs` |
| `external_login_flow_ttl`（`PLG-4`） | 15 分を超える値。既定値は置かない | 15 分 | `FlowTtl::from_config`（`validate` も通る） |
| `rp_iat_future_tolerance`（`CLM-20`・`PLG-10`） | 300 秒を超える値。「T_skew 以上」の検査は変えない | 300 秒 | `auth_config/time_rules.rs` |

- 通知の送信の貸出の期限（`outbox_lease`。`AUDB-23`）には、数値の上限を置かない（同じ決定）。
- 上の決定の記録先は spec の `D-2026-12-25-4` の (3)(b)（`rp_iat_future_tolerance` の 300 秒は同 (3)(h)）。`external_login_flow_ttl` と `outbox_lease` に数値の下限を置かないことは `D-2026-12-25-5` の (3)(d)（#7916）で、0・未設定・表せない値の拒否は変わらない。
  短すぎる値はログインの期限切れと通知の送り直しの側に倒れる。設定の誤りは、起動時でなく動かしてから分かる。
- `rp_iat_future_tolerance` の受ける範囲は「T_skew 以上 300 秒以下」。T_skew は `TSkew::INITIAL`（5 秒）を超える値を拒否するので、範囲が空になる設定は無い。`time_rules.rs` の `const` の表明が、T_skew の上限が 300 秒を超える変更をコンパイルで止める。
- `client_assertion_max_lifetime` の上限は設定値だけを見る。assertion の実行時の検査は `TASK-307`（#3377）で、`validate` の `Ok` は `OCL-25` の受理 0 件の期待を保証しない。この設定値を実行時に必ず使う検査は #3377。
- 試験は `tests/auth_config_validate.rs` と `external_login/flow_ttl_tests.rs`。

2026-12-28 の追記（#8153）: 関係式（C17）で、`outbox_lease` が `outbound_timeout` 以下の設定を拒否する（`D-2026-12-28-2` の (3)(e)）。通知の送出の 2 秒以下も拒否する。2 秒の側は実質の下限になり、`D-2026-12-25-5` の (3)(d) を改めた（利用者の答え。2026-12-28。仕様への記録は次の回）。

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

P16 への注（2027-01-01・#8367。上の行と 13 章の一覧は書き換えない）: 定数 `RS256_MIN_MODULUS_BITS` は `RS256_MODULUS_BITS` に改名し、受け入れは 3072 bit ちょうどに固定した。

## 12.3 この段では実装しない

行の要求は有効なまま。`validate` の `Ok` はこれらを保証しない。

#5297 の利用者の決定（含めない行を除き「それ以外は、全部検査する」）との差がこの節で、受け入れ条件「一覧の全項目に検査がある」は満たしていない。
R の行（R1〜R9）をこの段で検査しないことと持ち主は、利用者の決定（行ごとの決定 ID は表）。それ以外の行の振り分けは Claude の案で、決定ではない。
2026-12-25 の追記: 利用者は、下の表の行をそれぞれの TASK が受け持つと認め、答えを反映したら #5297 を閉じてよいと決めた（2026-12-25 の一括の答え。#7894）。#5297 を閉じるのは、期限の下限を置くか（#7916）の答えを反映した後で、この段の PR は `Refs` にする（Claude の割り当て）。
受け入れ条件の字句（一覧の全項目に検査がある）に対しては緩める向きで、表の行の検査がそろったことも、`HOST-18` を満たしたことも意味しない。行の要求は有効なまま。
2026-12-25 の追記の 2: #7916 の答え（下限を置かない）を反映した。決定の記録先は、行の受け持ちが `D-2026-12-25-4` の (3)(a)、下限が `D-2026-12-25-5` の (3)(d)。

| 行 | 理由 | 持ち主 |
| --- | --- | --- |
| R1・R3〜R5（`THRT-26`） | 検査を作らない（`D-2026-12-24-10`） | `TASK-476`（#3734） |
| R2・R6（`LIFE-63`） | 検査を作らない（`D-2026-12-24-10`） | `TASK-764`（#5639） |
| R7（招待・開始・challenge） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #3735 |
| R8（TOTP） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #5628 |
| R9（クライアント認証） | 値が未決（`D-2026-12-24-10`・`D-2026-12-25-1`・`D-2026-12-25-2`） | #3556 |
| T7・T8・T9 | 向き未決 | `TASK-250`（#2322） |
| T13 | 向き未決。RP 側の crate の値 | `TASK-538`（#1980。→ 2026-12-26: `Max-Age` の 1〜600 秒の検査は入った。`-coverage` の記録の 3 章。上限の向きは未決のまま） |
| P8 | 向き未決 | `TASK-307`（#3377） |
| P9 | 向き未決 | `TASK-310`（#3058）・`TASK-311`（#3384） |
| G3・G4（DPoP の窓と長さ。`AGCR-26`） | 今の初期値を上限にし、短くする側だけ受けると決定（2026-12-25 の一括の答え。#7894）。検査はまだ無い。#7173 も保留中（`hold:boundary`）で、解除まで検査は無い | #7173 |
| G5 | 向き未決 | `TASK-429`（#1299） |
| M5 | 上下の向きが未決 | `TASK-767`（#5664） |
| A7・A8 の下限 | A7 の上限は 15 分で実装した（12.1）。A8 の上限は置かないと決定。下限の数値は置いていない（未設定・0・表せない値の拒否はある） | 下限を置くかは #7916 で伺い中（推奨は置かない。答えはまだ無い）（→ 2026-12-25: 置かないと決まった。`D-2026-12-25-5` の (3)(d)） |
| M7 | 値が未決。型は `plugin-oidc` にある | `TASK-740`（#5721） |
| M8 | 値が未決 | `TASK-723`・`TASK-401` |
| M9・M10（JWKS の保持 10 分・取り直しの間隔 30 秒。`PLG-21`） | 固定のままにし、設定の口を作らないと決定（2026-12-25 の一括の答え。#7894）。検査は要らない | 固定の値は `plugin-oidc` の `jwks/cache.rs` の定数 |
| T6 | 本体が持つのは応答のヘッダの要求値で、下げる設定は置かない | `TASK-813`（#6485・#6486） |
| M1 | 置き場が TOTP の別 crate と判定済み | #5615 |
| P11〜P14・C12 | 関係式の起動時の検査を持つと決定済み（`D-2026-12-19-3` の (3)(d)） | #2590 |
| P15・C13 | 起動時の検査が受け入れ条件にある。式の値は自社 RP の側 | #2829 |
| P17 | 登録の件数で、`validate` の入力に無い | #2147 |
| P18 | 登録の値 | #2148 |
| P20・G1・G2・C10 | 別の TASK の受け持ち | `TASK-451`・`TASK-424` |
| T10 の復旧コードの長さ（128 ビット。`SECR-2`） | 固定のままにし、設定の口を作らないと決定（2026-12-25 の一括の答え。#7894）。検査は要らない。固定の値の定数は検索で見つけていない。→ #1739: `recovery_code_issue.rs` の `SECRET_BYTES` | `TASK-256`（発行は #1739） |
| G8（デバイスコードの長さ・申告した環境の長さ・`slow_down` の増分） | 固定の値で、設定の口を置かない（`D-2026-12-08-4` の (3)(d)） | 固定の値の実装は持ち主の TASK |
| 表 D の D2 | 数値の設定ではない構造の検査 | 各行の TASK |

- R7〜R9 は、`validate` が通ってもこの 3 つの上限が設定済みとは言えない。
- R7〜R9 の「未設定なら起動を拒否する」要求は持ち主の issue に残る。#3735・#5628・#3556 は保留中（`hold:boundary`。2026-12-25 に確認）で、解除まで未設定のまま検査を通りうる。
- 向き未決の行を、既定値を上限にする厳しい側で実装するかは、人に伺う。G3・G4 は 2026-12-25 に決まった（#7173 が受け持つ）。

## 12.4 4/10 と 5/10 から引き継いだ点

- 登録の結線: crate 内の入口（`load_registrations_checked`）まで。本番の呼び出し元は無く、公開は残る（`TODO(TASK-726)`）。
  2026-12-25 の追記: 受け先は #7914（`ValidConfig` を渡さないと登録を読み込めない形の案を作る。公開する名前と形は、案ができたら伺う）。2026-12-25 の一括の答え。#7894。#7914 は案まで。実装の issue は #7914 で作る。
  2026-12-26 の追記（#7914）: 案は `task-726-reg-loader.md`、伺いは #7976、実装は #7977。公開の口はまだ無い。
  2026-12-26 追記（#7977）: 登録の読み込みの公開の入口 `client_registry::load_registrations` を実装した（`task-726-reg-loader.md` の 13 章）。`load_registrations_checked` はこの入口に置き換えた。
- C7 は `AuthConfig::validate` から呼ばれない。`OPRV-39`・`OCL-7`（C7）と `SESS-25`（C16）の起動時の拒否は、公開 API からは未充足のまま。
- D2: 各行の TASK が持つ。
- RL7: `AuthConfig`・`ValidConfig` の `&mut self` を `core/src/` の本番ファイルの `impl` 全体で数える（対応済み）。
- `ValidConfig` を受ける公開の口と、外部ログインの開始の入口は作らない（維持）。
- 2026-12-25 の追記: 外部ログインの開始の入口（`begin_external_login`・`start`）は crate の中のまま。期限の上限は検査に入ったが、公開するかは決まっていない。開始の入口を公開する形の案は #7917（完了の入口の #7168 は公開を範囲外とする）。

## 12.5 `HOST-18` の走査（`task-726-config-items.md` の 7 章 2）

7 章 2 が「#5297 で扱う案」（記録者の案）とした 2 点は、この段では扱っておらず、残り。
2026-12-25 の追記: 受け先は #5300（9/10）の受け入れ条件（2026-12-25 の一括の答え。#7894）。
→ 走査と結果は、同じ名前で末尾が `-coverage` のファイル（12.3 の未検査の行は残る）。

| 点 | この段にあるもの | 残り |
| --- | --- | --- |
| 一覧に載らない設定項目が公開の設定の型にあるかの走査 | `every_field_has_a_rejected_setting` が `AuthConfig` の欄の名前と試験の中の表を突き合わせる | 表 A・B との突き合わせと、`AuthConfig` 以外の公開の設定の型の走査 |
| 境界を持つのに検査していない項目が 0 件であることの確認 | `validate` が `..` なしの分解で欄の追加に気付かせ、上の試験が欄ごとに 1 つの拒否（0 や空など）を見る | 欄ごとの境界の有無の確認。12.3 に未検査の行がある |

## 13. 初期値の照合（7/10。#5298）

### 13.1 目的と範囲

- `HOST-19`（検討中）・`A-2026-10-30-6` の「初期の設定値は 2026-10-29 までの決定の値と同じ」を、本体の既定値（`AuthConfig::new()`）の側から欄ごとに照合した記録。判定ではなく、行を確定にしない（`ACPT-7`）。
- 読んだ spec は `70fde47`。組込み先の名前・ID・値は書かない。数値はすべて初期値で、要件の値として確かめたものではない。

### 13.2 手順

- 欄ごとに、行の根拠の決定を拾い、2026-10-29 以前の決定の値と `new()` の値を突き合わせた。
- 既定値の固定は `crates/core/tests/auth_config.rs` の `new_has_*`（24 欄）と `new_leaves_undecided_values_unset` など（8 欄）。assert は足していない。
- `crates/core/tests/auth_config_validate.rs` に 2 件を足した。
  - `initial_values_cannot_be_loosened`: 初期値から 1 欄だけを最小の単位で緩めると、項目名と種類つきで拒否される。`api_key_default_lifetime` だけは例外で、既定（30 日）が境界でないため最小の単位の増加は受理され、上限（`api_key_max_lifetime`）を超える値で拒否を見る。表の欄と除外の 2 欄の和が、型が `Option` でない欄の全体と一致することも確かめる。緩める前の値は `new()` から取るので、既定値と境界が一緒に変わる変更は検出しない（`new_has_*` などが見る）。
  - `host_held_items_have_no_default`: 型が `Option` の欄は `REQUIRED` の 8 欄と一致し、`new()` はどれも埋めない。（→ 2027-01-01 追記 #5317: 今は `REQUIRED` と `UNSET_ALLOWED`〔`provider_issuer` の 1 欄〕の和と一致）
- 組込み先の値の固定は、構造の走査 `crates/core/tests/host_value_copy_scan.rs`（規則 V1〜V3。数値の一覧は持たない。対象は寿命の上限の 3 型、`client` の `RefreshIntervals`、8 欄の設定の口）。V1 は `::new`・`型名(..)`・`型名 {..}` と、対象の型の `impl`（trait の実装を含む）の中の `Self::new` を見る。走査する 4 つの型名は、`src/` の本番部に `struct` の定義があることを確かめる。`#[cfg(test)]` が項目以外（欄・`match` の腕・引数・式）に付くと検査不能（U）で失敗し、後続の本番コードは除かない。設定の口の一覧は、`AuthConfig` の型が `Option` の欄と一致することを確かめる。
- 時間・件数・長さの上下限の定数は、次で列挙し、定数・型・module の doc の出典を手で読んだ。試験だけの項目、乱数と形式の固定の長さ、タグ、版、文字列の集合、HTTP の状態とポートは数えない。

```bash
git grep -nE '^\s*(pub(\([a-z]+\))? )?const [A-Z0-9_]+: *(Duration|u8|u16|u32|u64|usize|i32|i64|u128)\b|^\s*(pub(\([a-z]+\))? )?const [A-Z0-9_]*(TTL|MAX|MIN|LIMIT|SECS|MS|MILLIS|WINDOW|LIFETIME|INTERVAL|TIMEOUT|DEFAULT|INITIAL|SKEW|RETENTION|BOUND)[A-Z0-9_]*:' -- crates/core/src crates/client/src crates/secret/src crates/plugin-oidc/src ':!*tests.rs' ':!*test_support.rs'
```

- 本体の行の ID が出典（定数・型・module の doc のどれか。`auth_config.rs` 19、ほか 19 の計 38 件）:
    - `auth_config.rs`: `DEFAULT_` で始まる定数のうち文字集合を除く 19 件
    - `auth_config/time_rules.rs`: `MIN_FIRST_PASSKEY_GRANT_TTL`・`MAX_FIRST_PASSKEY_GRANT_TTL`・`CLIENT_ASSERTION_LIFETIME_BOUND`・`MAX_RP_IAT_FUTURE_TOLERANCE`
    - `core` のほか: `DEFAULT_LIFETIME`・`LIFETIME_LIMIT`・`INITIAL_T_SKEW_MS`・`MAX_FLOW_TTL`・`MAX_CHARS`・`MIN_LENGTH`・`CODE_LEN`・`USER_CODE_INPUT_MAX_LEN`・`RS256_MIN_MODULUS_BITS`・`FIXED_WORD_MAX_LEN`・`SID_MAX_CHARS`・`PENDING_AUTHZ_KEY_MIN_CHARS`
    - `plugin-oidc`: `MAX_SECS`・`MAX_AGE_MS`・`REFETCH_INTERVAL_MS`
- 実装の内部の値（8 件）: `client_secret.rs` の `MAX_LEN`・`MAX_LANES`、`delivered_code.rs` の `REJECT_LIMIT`・`CHUNK`、`user_code.rs` の `GROUP_LEN`・`REJECT_LIMIT`・`CHUNK`・`MAX_FILLS`
- 出典が読み取れない定数は 0 件。組込み先の値と疑われるものは見つからなかった。

### 13.3 結果

(a) 2026-10-29 までの決定の値と同じ: 14 欄（不一致 0 件）。

| 欄 | 本体の既定値 | 行 | 従来の決定 |
| --- | --- | --- | --- |
| `notice_retry_cutoff`・`change_feed_retention` | 各 7 日 | `RVPG-30`・`RVPG-43` | `D-2026-10-17-28` の (1)・`D-2026-10-27-4` |
| `session_absolute_lifetime` | 24 時間 | `SESS-18` | `D-2026-10-16-24` の (1) |
| `session_idle_timeout` | 1 時間 | `SESS-19` | `D-2026-10-16-24` の (1) |
| `session_touch_interval` | 1 分 | `SESS-20` | `D-2026-10-17-7` の (4) |
| `reauth_window` | 5 分 | `SESS-39`・`SESS-47` | `D-2026-10-17-7` の (1)(2) |
| `passkey_state_ttl` | 5 分 | `PKEY-12` | `D-2026-10-17-8` の (1) |
| `auth_code_ttl` | 60 秒 | `OPRV-36` | `D-2026-10-17-8` の (2) |
| `pending_authz_ttl` | 10 分 | `OPRV-24` | `D-2026-10-17-4` |
| `clock_skew` | 5 秒 | `CLM-20` | `D-2026-10-17-19` の (2) |
| `logout_token_lifetime` | 120 秒 | `RVPG-9` | `D-2026-10-17-48` の (1) |
| `rp_jwks_max_stale` | 1 時間 | `OCL-34` | `D-2026-10-17-20` の (2) |
| `device_code_expires_in`・`device_poll_interval` | 600 秒・5 秒 | `DGRT-21` | `D-2026-10-17-9` の (2) |

(b) 既定値の決定が 2026-10-30 以後で、従来の値と比べられない: 10 欄。

| 欄 | 本体の既定値 | 決定 |
| --- | --- | --- |
| `delivered_code_length`・`delivered_code_alphabet`・`delivered_code_ttl`・`delivered_code_max_failures` | 6・数字だけ・10 分・5 回 | `D-2026-12-19-5` の (3)(c) |
| `pending_authz_capacity`・`authz_requests_per_source` | 60,000・1,000 | `D-2026-12-23-3` の (3)(e)（従来は `D-2026-10-17-4` の (3) で数値を持ち越し） |
| `api_key_default_lifetime`・`api_key_max_lifetime` | 30 日・366 日 | `D-2026-12-22-7` の (3)(h)・`D-2026-12-23-3` の (3)(f) |
| `session_country_retention` | 30 日 | `D-2026-12-03-8`・`D-2026-12-03-16`・`D-2026-12-08-5` の (3)(e)（従来の `D-2026-10-17-37` の (4) に保持期間の値が無い） |
| `logout_receiver_clock_skew` | 5 秒（T_skew の初期値） | `D-2026-12-19-4` の (3)(d)（元の値は `D-2026-10-17-19` の (2)） |

(c) 本体に既定値が無く、この repo では値を照合できない: 8 欄。

| 欄 | 理由 |
| --- | --- |
| `max_partition` | 組込み先の値（B）。F・R が B の制約を満たすことは `RVPG-30`・`D-2026-10-27-4` |
| `client_assertion_max_lifetime` | 自社 RP の側の値（`OCL-25`・`D-2026-10-17-47` の (3)） |
| `rp_iat_future_tolerance` | RP の受理側の値（`CLM-20`・`D-2026-10-21-17` の (1) は関係だけ） |
| `outbox_lease` | 組込み先が値を決める（`AUDB-23`） |
| `external_login_flow_ttl`・`first_passkey_grant_ttl`・`status_probe_interval`・`status_snapshot_max_age` | 2026-10-30 以後に足された項目で、従来の決定に値が無い |

追記（`TASK-618` 2/8）: `ledger_mark_interval` の本体の既定値は 1 分（`AUDB-70`・`D-2026-10-17-25` の (2)）。

### 13.4 食い違いの一覧（直さず、判定しない）

1. 値の不一致は 0 件（(a) の 14 欄の範囲）。
2. (b) の 10 欄の既定値は、従来の決定に値が無い。`HOST-19` の前提の文はこの欄に当てられない。
3. (c) の 8 欄はこの repo で照合できない。組込み先の側の確認が残る。`TASK-410`（#5024）は B の当てはめを持つ。
4. 従来の決定に本体の値があるが `AuthConfig` に欄が無く、`validate` で照合できないもの（持ち主は 12.3）。
    - 招待・bootstrap・登録開始の結び付け・復旧セッション（`LIFE-17`・`D-2026-10-17-8` の (3)）
    - 端末認可の固定の長さ（`DGRT-21`・`D-2026-10-17-9` の (2)）
    - client assertion の時計のずれ（`OCL-26`・`D-2026-10-17-19` の (1)）
    - 自社 RP の JWKS の取得の周期と下限（`OCL-32`・`OCL-33`・`D-2026-10-17-20` の (1)）
    - DPoP の窓・長さと nonce の区切り（`AGCR-26`・`AGCR-25`・`D-2026-10-17-33` の (2)・`D-2026-10-17-49` の (1)）。窓と長さの初期値は `crates/core/src/dpop/limits.rs` の試験用の定数にある
    - エージェントの寿命（`AGCR-4`〜`AGCR-6`・`D-2026-10-17-1`・`D-2026-10-17-33` の (1)）
    - 失敗の回数と窓（`THRT-26`・`D-2026-10-17-10`）
    - 送出の再送・取り出しの間隔（`D-2026-10-17-28` の (3)〜(5)）
5. 従来の決定の値が後の決定で変わったもの: ユーザーコードの失敗の上限（`D-2026-10-17-10` の (1) → `D-2026-12-03-4`。`DGRT-19`）。`AuthConfig` に欄は無い。
6. `HOST-19` の「1 項目だけを境界の外へ」のうち、数値の外側が無い側がある。
    - `notice_retry_cutoff`・`change_feed_retention` の長い側
    - `outbox_lease` の長短（0・未設定・表せない値だけを拒否）
    - `status_probe_interval` は写しの有効期間との関係式だけ
    - `api_key_default_lifetime` は既定が境界でなく、最小の単位の増加は受理される（拒否は `api_key_max_lifetime` を超える側）

2026-12-28 の追記（#8153。上の 6 は書き換えない）: `outbox_lease` の短い側は、C17 で拒否する値がある（`outbound_timeout` 以下は決定済み、2 秒以下は利用者の答え。2026-12-28。仕様への記録は次の回。12.1 の同じ日の追記）。

### 13.5 限界と残り

- 組込み先の実際の初期値の一式を `validate` に通す確認は、組込み先の側に残る。`complete_config_is_accepted_unchanged` の (c) の 8 欄は試験用の仮の値で、組込み先の値ではない。
- 走査が見るのは 13.2 の型と設定の口だけ。`HOST-19` の L は寿命の上限の型、U は `RefreshIntervals` の `max_stale` に当たると読む（Claude の読み）。T_hb に当たる型や設定の口は、対象の `src/` を `heartbeat` で探して見当たらなかった。
- 走査は数値の一致・別の名前の定数・`Self(..)`・`Self {..}`・`<Self>::new` で組む関数・マクロを見ない。人のレビュー（`TASK-83`）の代わりにならない。
- 走査は `tests/` の下・`tests.rs`・`*_tests.rs`・`test_support.rs` を除く。ほかの試験用のファイル（`fake.rs` など）は本番として数える。今は 0 件だが、そこで対象を呼ぶと失敗する。
- V1 は、`match` の腕や引数の分解（`型名 {..}`）も組み立てと区別できず違反にする（`let` の分解と戻り値の型は除く）。
- V1 は、組込み先から渡された値を包むだけの本番コードの組み立ても違反にし、外す口は無い。今は該当する経路が無いが、結線（`TODO(TASK-372)` など）で該当する組み立てを足すと失敗し、そのときに規則の見直しが要る。
- 境界の両側の網羅と一覧の走査は #5300。`HOST-17`〜`HOST-19` は検討中のまま。

### 13.6 確かめ

- `cargo test -p fandhe-auth-core --locked --test auth_config --test auth_config_validate --test host_value_copy_scan`: 終了コード 0（13・23・6 件が成功、失敗 0）。
- 変異 3 件（一時的に入れて戻した）。どれも終了コード 101。
  - 再認証の窓の既定値を変える: `new_has_default_time_values`・`time_setters_change_only_their_field`・`upper_bounded_items_accept_the_bound_and_reject_beyond` が失敗
  - `outbox_lease` に既定値を入れる: `new_leaves_undecided_values_unset`・`host_held_items_have_no_default`・`each_missing_item_is_rejected_by_name` が失敗
  - 本番コードに `CommonLifetimeMax::new(1)` を足す: `production_code_does_not_fix_host_held_values` が失敗
- `make lint`・`make build`・`make test`・`make check`・`make secret-scan`: 終了コード 0（`make test` は失敗 0 件、`make secret-scan` は 0 件）。

## 14. 秘密値の欄の走査（8/10。#5299）

- 対象は `AuthConfig` の module（`src/auth_config.rs`・`src/auth_config/`）。走査は `crates/core/tests/config_secret_field_scan.rs`。規則の名前・語の一覧は仮称で、人の確認待ち。

| 規則 | 違反にするもの |
| --- | --- |
| S1 | `AuthConfig` の欄の型が `Duration`・`Option<Duration>`・`u8`・`u32`・`delivered_code_alphabet: String` のどれでもない |
| S2 | 欄の名前が `secret`・`password`・`passwd`・`passphrase`・`private_key`・`pepper`・`kek`・`credential`・`connection_string`・`dsn` を含む（大文字小文字を区別せず、語の `_` が無い綴りも数える） |
| S3 | `AuthConfig`・`ValidConfig`・`ConfigError`・`ConfigErrorKind` のほかの型の定義 |
| S4 | 残り 3 つの型の欄・列挙子が想定と違う |
| U | 型が無い・重複・欄 0 件・読めない行・読めない形の型の定義の候補（コメントでない行の `struct`・`enum`・`union`・`type` の語）・ブロックコメント・下位のディレクトリ |

- 結果: `AuthConfig` の 32 欄で違反 0 件。
- 4 つの型が `serde::Serialize` を実装しないことを否定の型試験で固定した。
- `{:?}`・`{:#?}` の秘密値の照合は、秘密の欄が 0 件の間は対象が無い（合格として数えない）。欄を足すと S1 が止めるので、その時に出力の試験を足す。この扱いは Claude の案で、人の確認待ち。
- 対象外: 一覧に載らない設定項目の走査（#5300）、crate 全体の生の型の秘密値（`SECR-21`・`TASK-514`）、他の module の設定に近い型。
- 限界: 整数や時間に符号化した秘密、名前を付け替えた型、マクロで作る欄は見えない。`AuthConfig` の `Debug` は値を出すので、`delivered_code_alphabet` に秘密を渡すと検査の前は出る。組込み先の設定の型は組込み先が確かめる。人のレビュー（`TASK-83`）の代わりにならず、`HOST-20`・`SECR-30` は確定にしない（`ACPT-7`）。
- 過剰に当たる形: `impl` の中の関連型と試験 module の型（ファイル内の module も、`src/auth_config/` の `tests.rs`・`*_tests.rs` も走査する）は S3 になる。S2 は部分一致で、秘密でない名前も当たる。行末のコメントや文字列の中の `struct`・`enum`・`union`・`type` の語は U になる。どれも失敗の側で、外す口は無い。
- 変異 3 件（一時的に入れて戻した）はどれも終了コード 101: `String` の欄（S1）、`Duration` の `client_secret_ttl`（S2）、`validate.rs` の構造体の追加（S3）。
- 確かめ: `config_secret_field_scan`・`auth_config`・`auth_config_validate`・`host_value_copy_scan`・`--doc auth_config`、`make lint`・`make build`・`make test`・`make check`・`make secret-scan` が終了コード 0（`make secret-scan` は 0 件）。
