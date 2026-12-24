# TASK-726 境界と関係式を持つ設定項目の一覧

`HOST-18` が前提にする一覧（`TASK-726` 2/10。Issue #5293）。対象の ID は `HOST-17`〜`HOST-20`。後続の段（#5294〜#5300）の入力にする。

この文書は ID と値の対応だけを書く。spec の本文は転記しない。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
一覧があることは `HOST-18` を満たしたことを意味しない。名前（`AuthConfig`・各欄・型）は仮称。根拠の行の多くは検討中である。
突き合わせは `docs/spec` の commit `e28b49f` で行い、2026-12-24 に `065b6c2` までの差（`D-2026-12-23-*`・`D-2026-12-24-*`）と実装 repo の `550aff38` の `crates/core`・`plugin-oidc` を読んで直した（8 章）。読みが分かれる点は厳しい側で書き、「記録者の読み」と付けた（利用者の決定ではない）。

## 1. 構成と読み方

| 章 | 内容 | ファイル |
| --- | --- | --- |
| 2 | 共通の規則と記法 | 本ファイル |
| 3 | 表 A: 今の `AuthConfig` の欄 | 本ファイル |
| 4 | 表 B: 欄がまだ無い項目 | 同じ名前で末尾が `-limits` のファイル |
| 5 | 表 C: 項目をまたぐ関係式 | 本ファイル |
| 6 | 表 D: 一覧に入れない行と理由 | 同じ名前で末尾が `-excluded` のファイル |
| 7 | 食い違い・未決・残り | 本ファイル |
| 8 | 突き合わせの手順と件数 | 本ファイル |

数値は、同じ行の根拠の列にある ID が出典。「初期値」は要件の値として確かめたものではない。
組込み先・自社 RP の側が持つ値は式だけを書く（`HOST-19`）。「置き場は未決」の項目（任意の別 crate の予定のもの）を
表に載せることは、`AuthConfig` に欄を足す決定ではない（`D-2026-12-03-20`・`LIB-15`。人の判定）。

## 2. 共通の規則と記法

- 本体は新しい境界を作らない。出典が本体の行の数値だけを置く（`HOST-17`・`HOST-19`）。
- 既定値は本体が持つ。緩めるのは組込み先が設定で明示したときだけで、行ごとの上端を超える値・0・無制限は拒否する。締める側はいつでも設定できる。上端の値は行ごとの決定による（`D-2026-12-08-3` の (3)(e)）。決定の無い行は表 B で「向き未決」と書く。
- 値が未決で既定値の無い項目は、未設定なら拒否する（起動しない。`HOST-17`・`IDLK-22`・`RVPG-62`・`D-2026-12-19-2` の (3)(b)(ii)）。「未決」は「制限なし」ではない。
- 誤りは項目名つきで、秘密値を含めない（`HOST-17`・`HOST-20`）。

「型」の列は、`HOST-18` の 3 点（内側・ちょうど・外側）の期待を決める。δ は項目の最小の単位。

| 型 | 意味 | 内側 | ちょうど | 外側 |
| --- | --- | --- | --- | --- |
| 上限 X | X 以下を受ける | X−δ 受理 | X 受理 | X+δ 拒否 |
| 下限 X | X 以上を受ける | X+δ 受理 | X 受理 | X−δ 拒否 |
| 範囲 a〜b | 両端で上の 2 つを当てる | 受理 | a・b とも受理 | a−δ・b+δ 拒否 |
| 固定 | 設定で変えない（または一致だけ受理） | 3 点ではなく一致・不一致の検査 | | |
| 境界未決 | 数値の境界が決まっていない | 未設定と 0 の拒否だけを確かめる | | |

時間の項目の「上限 X」は、短くする側だけを受ける形（0 は拒否）。

## 3. 表 A: `AuthConfig` の欄

`crates/core/src/auth_config.rs`（`550aff38` の版。行番号は引かない）。受け持ちの `#n` は Issue 番号。

| # | 欄 | 根拠 | 既定 | 型 | 関係 | 既存の検査 | 置き場の予定 | 受け持ち |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | `notice_retry_cutoff`（R） | `RVPG-30` | 7 日（初期値） | 下限 F。0・無期限を拒否。上端は置かない（`D-2026-12-08-5` の (3)(h)） | C1 | 検索で見つからず | core | #5295 |
| A2 | `change_feed_retention`（F） | `RVPG-30`・`RVPG-43` | 7 日（初期値） | 下限 B。0・無期限を拒否。上端は置かない | C1 | 検索で見つからず | core | #5295 |
| A3 | `max_partition`（B） | `RVPG-30`・`HOST-19` | 無し（未設定は拒否） | 値は組込み先。式の右辺 | C1 | 検索で見つからず | core | #5294・#5295 |
| A4 | `first_passkey_grant_ttl` | `IDLK-22`・`D-2026-12-18-5` の (3)(c) | 無し（未設定は拒否） | 範囲 5 分〜1 時間 | C9 | 検索で見つからず | core | #5295 |
| A5 | `status_probe_interval` | `RVPG-62` | 無し（未設定は拒否） | 境界未決（式だけ） | C2 | `StatusTiming::from_config` | core | #5295 |
| A6 | `status_snapshot_max_age` | `RVPG-62` | 無し（未設定は拒否） | 下限は A5 の値 | C2 | 同上 | core | #5295 |
| A7 | `external_login_flow_ttl` | `PLG-4`・`AUDB-73` | 無し（未設定は拒否） | 境界未決（`FlowTtl` はミリ秒で表せない値と 0 になる値を拒否する形） | — | `FlowTtl::from_config` | core | #5295 |
| A8 | `outbox_lease` | `AUDB-22`・`AUDB-23` | 無し（未設定は拒否） | 境界未決 | — | `outbox_lease_ms`（`db_contract/revocation.rs`） | core | #5295 |
| A9 | `delivered_code_length` | `AMTH-8`・`LIFE-63`・`D-2026-12-19-5` | 6 | 下限 6。上限は spec に値が無い | — | `CodeFormat::from_config` | 生成は core・対応表は方式の別 crate | #5297 |
| A10 | `delivered_code_alphabet` | `AMTH-8` | 数字だけ | 固定（数字以外を拒否） | — | 同上 | 生成は core・対応表は方式の別 crate | #5297 |
| A11 | `logout_token_lifetime`（`exp − iat`） | `RVPG-9`・`D-2026-12-19-4` の (3)(d) | 120 秒（初期値） | 範囲は C11 の下限〜120 秒。秒未満の端数を拒否 | C11 | `LogoutTokenLifetime::from_config` | provider の別 crate | `TASK-379` |
| A12 | `logout_receiver_clock_skew`（受け手の許容幅） | `RVPG-9`・`CLM-20` | T_skew の初期値 | 下限 T_skew の初期値。上は C11 | C11 | 同上 | provider の別 crate | `TASK-379` |

A5〜A8 の既存の検査が境界のどこまでを見るかは、各段で負の試験を足して確かめる（#5300）。

## 5. 表 C: 項目をまたぐ関係式

※ は親 #5291 と #5295 が名指しする 5 点（`D-2026-12-09-2` の (3)(V-02) の (1)）。C3・C5・C6・C7・C8 の 5 点がそろっている。

| # | 関係式 | 根拠 | 破る組の扱い・注 | 受け持ち |
| --- | --- | --- | --- | --- |
| C1 | R ≥ F ≥ B | `RVPG-30`・`RVPG-43` | 拒否。R < F も拒否（`D-2026-12-11-3` の (4)(g)） | #5295 |
| C2 | 写しの有効期間 ≥ 確認の周期 | `RVPG-62` | 拒否 | #5295 |
| C3 ※ | 保留の T ≥ passkey の state の有効期間 | `OPRV-24`・`PKEY-12` | 拒否。T は 10 分、state は 5 分（いずれも初期値） | #5295 |
| C4 | state の有効期間 ≥ `options.timeout`。4 種の state は同値 | `PKEY-12`・`D-2026-12-09-2` の (3)(V-06) | 拒否。固定の下限値は置かない | #5295 |
| C5 ※ | 無操作の期限 > T_touch | `SESS-19`・`SESS-20` | 等しい値も拒否 | #5295 |
| C6 ※ | `SESS-47` の承認の窓 = `SESS-39` の W（1 つの設定） | `SESS-39`・`SESS-47` | 別の値を持てない形にする | #5295 |
| C7 ※ | クライアントごとの寿命 ≤ 宣言した上限 ≤ 共通の上限。自社 RP 向けは ≤ L、「ステートレス検証のみ」の印は ≤ 例外の上限 | `OPRV-39`・`OCL-7`・`OCL-9`・`OCL-10` | 拒否。共通の上限・L・例外の上限は組込み先側の値。`client_registry` の `lifetime_limit` に検査がある | #5295 |
| C8 ※ | 受理側の `iat` の未来側の許容 W ≥ T_skew。`AVLB-31` の警報の閾値は T_skew の半分（設定にしない） | `CLM-20`・`AVLB-31`・`D-2026-12-09-2` の (3)(V-02) | 「連動」を本体の設定の検査でどう表すか（W を設定で受けるか）は spec に形が無い（7 章） | #5295 |
| C9 | 最初の passkey の許可の期限 ≥ 登録の state の有効期間 | `IDLK-22`・`PKEY-12` | 拒否 | #5295 |
| C10 | bearer の登録の絶対期限 ≤ 認証セッションの絶対期限 | `AGCR-4`・`SESS-18` | 拒否。`AGCR-5` にも当て、`AGCR-6` には当てない | `TASK-424`（`D-2026-12-19-3` の (3)(c)） |
| C11 | `logout_token` の `exp − iat` ≥ 受け手の許容幅 × 2。許容幅 ≥ T_skew。`exp − iat` は 10 秒を下回らない | `RVPG-9`・`D-2026-12-19-4` の (3)(d) | 拒否。許容幅の既定は T_skew。`LogoutTokenLifetime::from_config` に検査がある | `TASK-379` |
| C12 | R ≤ 取得の周期 ≤ `max-age` ≤ min(自社 RP の TTL, 周期の上限)、`max_stale` ≥ R | `SIGN-20`・`SIGN-47`・`D-2026-12-09-2` の (3)(V-09) | `max-age` < R は起動を拒否。この R は JWKS の取り直しの下限で、C1 の R とは別の量 | #5295 |
| C13 | 事前公開 ≥ 取得の周期 + 取得の間隔の下限。退役の時期 ≥ 本人トークンの最大の寿命 + JWKS のキャッシュの TTL | `SIGN-33`・`SIGN-34` | 拒否。取得の周期・下限・TTL は自社 RP の値 | #5295 |
| C14 | 使用済み `jti` の保持 ≥ `iat` の窓（過去 + 未来） | `AGCR-26`・`AGCR-56` | 拒否。`DpopLimits::new` に検査がある | #5297 |
| C15 | API Key の既定の期限 ≤ 上限 ≤ 366 日 | `AMTH-19` | 拒否。`ApiKeyLifetimePolicy::new` に検査がある | #5295 |
| C16 | 認証セッションの絶対期限 ≥ 本人トークンの寿命 | `SESS-25` | 拒否（仮称 `SessionPolicy::validate`） | #5295 |

ユーザーコードの長さ・字母を変えられる形にする場合は失敗の上限を導き直す（`DGRT-19`）。今は固定（`DGRT-17`）で、関係式の対象にしない。

## 7. 食い違い・未決・残り

いずれも本段では直さない。

1. `auth_config.rs` の冒頭は `IDLK-22` の期限を未決と書くが、境界と関係式は `D-2026-12-18-5` で決まった（値と既定値を本体に置かない点は同じ）。反映は #5295。
2. `HOST-18` の「一覧に載らない項目が公開の設定の型にあるか」の走査と、「境界を持つのに検査していない項目 0 件」の確認は、受け持ちの段が Issue に書かれていない。#5297 で扱う案（記録者の案で、決定ではない）。
3. #5297 の「一覧の全項目に検査がある」は、置き場が未決の項目まで `AuthConfig` に足す意味にも読める。範囲は人の確認が要る。
4. passkey の state を 1 時間より長くした構成は、`IDLK-22` の上限と C9 を同時に満たせない（`IDLK-22` の追記の記録者の読み）。
5. C8 の W は自社 RP の受理側の値で、本体の設定の検査にどう渡すかの形が決まっていない。
6. 次の型は境界の検査が無いか一部だけである。`ProofLengthLimits`（値を検査しない）、`DiscoveryLimits`・`JwksFetchLimits`・`JwksUriLimits`（値が未決）、`RefreshIntervals`（0 の拒否だけ。`SIGN-47` の上限と C12 は未実装）、`IatWindow`（`new` は任意の値を受け、`DpopLimits::new` が見るのは保持と窓の関係だけ。表 B の G3 の上限は未検査）。
7. 表 B で「向き未決」とした行は、締める側・緩める側の決定が行に無い。厳しい側（短く・少なくする側だけ受ける）で実装するかは、各 TASK の着手前に人に伺う。
8. 試行の制限の行は組込み先の前段へ移る予定で、受け先の確認の記録が行に無いものは今の要求値が効く（`D-2026-12-03-20` の (4)(c)(i)）。#5296 は着手の時点の移管の状態を行ごとに確かめる。表 B の R1・R3〜R5 には「決まった値だけ確認する」の答えがある（`D-2026-12-23-3` の (3)(d)）が、規則 1 の記録に数えるかは未決（同 (5)(d)）。
9. `THRT-26` の (c) を本体に残すかは未決（`D-2026-12-10-4` の (5)(b)）。
10. `crates/core` の `client_secret.rs` にある argon2id の形の長さの上限は、出典の行が見当たらないコード内部の定数で、設定ではない。
11. `OPRV-26` は `D-2026-12-09-2` の (3)(V-02) の (2) で締める側だけの設定の口を足す向きの行だが、口の対象の値がどれかは行から読めない（記録者の読み）。値は置かず、表 B に行を足していない。値が未決の点は、関わる TASK に着手する前に伺う（同 (3)(V-02) の (4)(5)）。
12. 認可要求の値は `D-2026-12-23-3` の (3)(e) と `D-2026-12-23-4` の (3)(g) で決まった（表 B の P2・P21〜P23）。固定の窓か滑る窓か、掃除の周期と T の関係は `docs/records/` の `TASK-23` の記録の 4/4-5 で未決。
13. 外部ログインの鍵の一覧の 10 分と 30 秒（表 B の M9・M10）を、設定の型で受けるか定数のままにするかは未決（`D-2026-12-24-2` の (5)(a)。決める人は利用者）。

## 8. 突き合わせの手順と件数

spec から一覧へ:

- 対象は `04-behavior/` の表の行（優先度が Must・Should・Could の 1,149 行）。この母集団の外の移管の行も、一覧には 2 件現れる（表 D7 の `LGUI-23` と、表 B の R7 が言及する `THRT-24`）。
- 行の全文を次で検索した。(a) `AuthConfig`・`HOST-17`〜`HOST-19`・`Config::validate`・`LifetimePolicy`・`DpopLimits`・「設定の検査」・「検査関数」・「境界を検査」。(b) 期限・保持・寿命・上限・下限・周期・猶予・窓・閾値・間隔・有効期間・有効時間・打ち切りの後の数値と単位。(c) 数値と単位の後の「以内・以下・以上・を超え」など。(d)「設定」と「既定・初期値・上限・下限・未設定」の近接。
- 該当は 287 行。`migration/library-boundary-map.md` の「validate・既定値・関係式」を含む 62 行のうち、検索に無い 7 行を加えて 294 行。
- これに、検索に当たらないが読んだ 4 行を足した 298 行を候補にし、表 A〜D と 2 章に出ない行が 0 件であることを、ID の差集合で確かめた。表 D のうち抜粋の行だけで分類したものは、全文を読んでいない。

コードから一覧へ:

- `AuthConfig` の 12 欄は表 A に全て載せた（`550aff38`）。
- `crates/core`・`plugin-oidc`・`client` の設定の型と境界の定数（`TSkew`・`ApiKeyLifetimePolicy`・`DpopLimits`・`ProofLengthLimits`・`LogoutTokenLifetime`・`CommonLifetimeMax`・`FirstPartyRpLifetimeMax`・`StatelessExceptionLifetimeMax`・`ClockSkewTolerance`・`PendingAuthzCapacity`・`JtiRetention`・`DiscoveryLimits`・`JwksFetchLimits`・`JwksUriLimits`・`RpConfig`・`RS256_MIN_MODULUS_BITS`・表示名の長さの定数・`RefreshIntervals`）は表 B に対応させた。`LogoutTokenLifetime` は表 A の A11・A12 に移した。後で足された `plugin-oidc` の `jwks/cache.rs` の定数は表 B の M9・M10。ユーザーコードの長さ・字母の定数は固定（表 D の D3 の `DGRT-17`）。`api_key.rs` の `RANDOM_BYTES` は表 B の T10。`SID_MAX_CHARS`（`sid` の文字数の上限）と `PENDING_AUTHZ_KEY_MIN_CHARS`（保留の鍵の最短の文字数。仮の値で人の確認待ち）は、設定の型ではないコードの定数なので、表に行を足していない（書き手の読み）。
- `client` の `VerifierPolicy` の `max_token_len`（0 の拒否だけ）は、境界の数値を持つ行を確かめていないため、表 B に行を足していない。
- `adapter-pg` と試験用の crate の定数は、本体の設定の型ではないので対象外にした。

2026-12-24 の直しでは、`e28b49f` から `065b6c2` の差で `04-behavior/` の表に足された行は 0 件だったので、上の検索は流し直していない。一覧にある ID の行の追記を読み、値か境界に関わるものを表に当てた（追記の抜粋で読んだ行がある）。コードは、`550aff38` で定数の宣言を前の版と比べた範囲で、型の「検索で見つからず」は全件を流し直していない。

検索は語に依存する発見的なもので、漏れが 0 件である証明ではない。

## 9. 検査関数の骨組み（3/10）

`AuthConfig::validate` を `crates/core/src/auth_config/validate.rs` に置いた（名前・置き場は仮称で人の確認待ち）。上の 1〜8 章は記録した時点のもので、書き換えない。

- 欄の数: コードの `AuthConfig` は 13 欄。表 A は 12 欄の時点で、増えた `session_absolute_lifetime` は表 B の T1 に当たる。
- 未設定を拒否する欄: `max_partition`・`first_passkey_grant_ttl`・`status_probe_interval`・`status_snapshot_max_age`・`external_login_flow_ttl`・`outbox_lease`。
- 結線した既存の検査: `StatusTiming`・`FlowTtl`・`outbox_lease_ms`・`CodeFormat`・`LogoutTokenLifetime`・`SessionAbsoluteLifetime`。
- まだ検査しない項目: `notice_retry_cutoff`・`change_feed_retention` を含む時間の境界と関係式（#5295）、試行の制限（#5296）、残りの項目と登録の結線（#5297）。`Ok` はこれらを保証しない。
- 誤りは最初の 1 件だけを返す仮の形。
- `client_registry` の結線は `AuthConfig` の欄ではなく公開の範囲も人の判断待ちのため、追跡先を #5297 に付け替えた。
- 数値の境界ではない構造の検査（対象外の一覧の D2）は、この段では結線していない。受け手は #5297 と各行の TASK。
- ほかの記録（`task-298-config-reload.md`・`task-296-client-reg.md` など）が #5294 を引く箇所のうち、登録の検査の結線は #5297、時間の境界は #5295 が受ける。元の文は書き換えない。

## 10. 時間の境界と関係式（4/10。#5295）

上の 1〜9 章は記録した時点のもので、書き換えない。名前・置き場は仮称で人の確認待ち。

- 欄は 13 から 20 になった。足したのは `session_idle_timeout`・`session_touch_interval`・`reauth_window`（T2〜T4）、`passkey_state_ttl`（T11）、`pending_authz_ttl`（P1）、`clock_skew`（P5）、`rp_iat_future_tolerance`。
- passkey・Provider・RP の側の欄（T11・P1・`rp_iat_future_tolerance`）を足すことと、その名前は Claude の案で、人の確認待ち（1 章。`LIB-15` の判定ではない）。
- `rp_iat_future_tolerance` は既定値の無い必須の欄にした（C8 の形。7 章 5。Claude の案で、決定ではない）。
- 締める側だけを受ける上限は各行の初期値。C1 の上端は置かない。ミリ秒で 0 の周期は `StatusTiming` が拒否する。

| 関係 | 実装 | 試験 |
| --- | --- | --- |
| C1・C3・C5・C8 | `auth_config/time_rules.rs` | `tests/auth_config_validate.rs` |
| C2 | `StatusTiming::from_config` | `timing_tests.rs` |
| C4・C6 | 欄は 1 つ（`passkey_state_ttl`・`reauth_window`） | 欄の一覧（`compile_fail` の例） |
| C9 | `time_rules.rs`（公開 API からは範囲が先に拒否する） | 比較の補助関数の単体試験 |
| C8 の T_skew | `TSkew::from_config` | `threshold/tests.rs` |
| C7 | `client_registry/lifetime_limit`（`load_registrations` が呼ぶ。本番の呼び出し元は無い） | `ocl7_loader_rejects_lifetime_over_declared_max`・`ocl7_loader_rejects_declared_max_over_common_max` |

限界と残り:

- C7 は `AuthConfig::validate` から呼ばれない。`OPRV-39`・`OCL-7` の結線は済んでいない（#5297）。`load_registrations` の再公開は `#[cfg(test)]` だけで本番の呼び出し元は無く、起動時の拒否にもなっていない。
- このため #5295 の受け入れ条件の 4 つ目（5 点の関係式）は、`OPRV-39`／`OCL-7` が未充足。`validate` は検査せず、公開 API からの起動時の拒否の負の試験も無い。#5295 を完了扱いにしない（PR は `Closes` を使わず `Refs` にする）。#5297 の Issue 本文にこの関係式は明記されていない（2026-12-24 に確認）。#5297 への追記か受け先の確定は利用者の承認が要る。
- 追跡先の付け替え: 外部ログインの開始の入口の公開と、`external_login_flow_ttl`・`outbox_lease` の数値の境界を指す TODO・`dead_code` の理由（`external_login`・`db_contract/revocation.rs`）を #5295 から #5297 にした。C7 の結線の追跡先も #5297（9 章）。`task-722-secret-provider.md` の「公開は #5295」は記録した時点の文で、書き換えない。
- #5297 の Issue 本文（残りの項目の検査）には、入口の公開は挙がっていない（2026-12-24 に確認）。
- 次の表の項目はこの段で扱っていない: T7〜T9・T13・P3・P8〜P15・G6・G7・M2・M4、C12・C13・C15・C16。理由は、欄や使う側が無い、向きが未決、値が RP の側にある、別の型の検査がある、のいずれか。C16 は C7 と一緒に扱う。受け手は #5297 とする案（Claude の案で、決定ではない）。
- `external_login_flow_ttl`・`outbox_lease` の数値の境界は未決のままで、値を置いていない。

## 11. 回数と件数の上限（5/10。#5296）

上の 1〜10 章は記録した時点のもので、書き換えない。名前（欄・種類）・`u32`・`AuthConfig` に置くことは Claude の案で、人の確認待ち（`LIB-15` の判定ではない）。

- 欄は 20 から 23 になった。足したのは `pending_authz_capacity`・`authz_requests_per_source`・`delivered_code_max_failures`。
- 下げる側だけを受ける（上限は初期値と同じ。0 と超過を拒否）。欄どうしの関係式は足していない。

| 表 B | 扱い |
| --- | --- |
| P2・P21・M3 | 実装した（`auth_config/limit_rules.rs`。試験は `tests/auth_config_validate.rs`） |
| P22 | 固定の値なので欄を作らない（P21 の doc に書く） |
| P23 | 欄を作らない。設定で受けるのは件数だけと読む（`D-2026-12-24-3` の (3)(h)。Claude の読み）。実行は組込み先で、契約は `TASK-279` |
| R1・R3〜R5 | 作らない。`THRT-26` の検査は保留中の `TASK-476`（R3 は `TASK-421` も）に残り、置き場の予定は組込み先の前段。外すのは Claude の読みで、利用者の決定ではない |
| R2・R6 | 作らない。検査の持ち主は組込み先の前段（`D-2026-12-08-4` の (3)(b)）。本体側は `TASK-476`・`TASK-764` |
| R7〜R9 | 作らない。値が未決で、推測の値も必須欄の形も置かない |

限界と残り:

- 作らない行の要求値は今のまま有効で、`validate` の `Ok` はこれらを保証しない（`D-2026-12-03-20` の (4)(c)(i)）。
- R1・R3〜R5 の「決まった値だけ確認する」の答え（`D-2026-12-23-3` の (3)(d)）をこの段に当てるかは、利用者の確認が要る。#5297 の「一覧の全項目」に R の行を含めるかも同じ。
- `PendingAuthzCapacity::new` は公開のままで、60,000 を超える値も作れる。`ValidConfig` からの受け渡しは `TASK-279` で、この段の欄を使う。
- コードの失敗の回数が前段の単位ごとの上限以下かは、本体が前段の値を持たないので検査できない。
- 3 欄を読む側はまだ無い。`OPRV-24`・`THRT-30`・`AMTH-9`・`LIFE-63` を満たしたことを意味せず、件数の値は実測していない初期値（`ACPT-7`）。
