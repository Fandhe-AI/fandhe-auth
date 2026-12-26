# TASK-726 境界の 3 点と一覧の照合（9/10。#5300）

`task-726-config-items.md` の 15 章。対象の ID は `HOST-17`・`HOST-18`（どちらも検討中のまま）。
判定・「確定」への変更は人が行う（`ACPT-7`）。分類・規則の名前・ファイル名は仮称で、人の確認待ち。

## 1. 受け入れ条件の読み（Claude の読み。決定ではない）

- 「一覧の全項目に負の試験がある」は、検査がある行の全部に負の試験がある、と読む。
  ただし C4・C6・C9 は負の試験を作れない（2 章）ので、この読みでも字句どおりには満たさない。
- 検査が無い行（`-checks` の記録の 12.3）には負の試験を作れないので、持ち主と並べて示す（4 章）。
- 未検査の行は 0 件ではなく、`HOST-18` を満たしていない。
- 受け入れ条件の追加（一覧に載らない項目の走査・未検査の行を持ち主と示す）の出所は、`-checks` の記録の 12.5 の 2026-12-25 の追記（#7894）。

## 2. 境界の 3 点

試験は `crates/core/tests/config_boundary_points.rs`。`AuthConfig` の 32 欄について、内側・ちょうどの受理と、外側の拒否（項目名と種類）を確かめる。
端を含まない境界（`session_idle_timeout` > T_touch、`client_assertion_max_lifetime` < 1 時間）は、ちょうども拒否を確かめる。
`delivered_code_alphabet` は固定の値で、一致と不一致を見る。境界の無い側は試験を作らない。

| 欄 | 確かめた境界 |
| --- | --- |
| `notice_retry_cutoff`・`change_feed_retention` | 下限は F・B の値（±1 ms） |
| `max_partition` | 上は F（±1 ms）、下は 1 ms |
| `first_passkey_grant_ttl` | 5 分・1 時間 |
| `status_probe_interval` | 1 ms・写しの有効期間 |
| `status_snapshot_max_age` | 下は確認の周期。上は無い |
| `external_login_flow_ttl` | 1 ms・15 分 |
| `outbox_lease` | 1 ms・`u32` のミリ秒の最大 |
| `delivered_code_length` | 下は 6。上は無い |
| `logout_token_lifetime` | 120 秒・許容幅の 2 倍（1 秒刻み） |
| `logout_receiver_clock_skew` | 5 秒・期限の半分（60 秒） |
| `session_absolute_lifetime`・`session_touch_interval`・`reauth_window`・`passkey_state_ttl`・`clock_skew`・`session_country_retention`・`auth_code_ttl`・`rp_jwks_max_stale`・`delivered_code_ttl` | 各上限（±1 ns）と 1 ms |
| `session_idle_timeout` | 1 時間・T_touch より長い |
| `pending_authz_ttl` | 10 分・passkey の state の値 |
| `rp_iat_future_tolerance` | T_skew・300 秒 |
| `client_assertion_max_lifetime` | 1 ms・1 時間未満 |
| `pending_authz_capacity`・`authz_requests_per_source`・`delivered_code_max_failures` | 1・各初期値 |
| `device_code_expires_in` | 1 秒・600 秒（秒未満の端数は拒否） |
| `device_poll_interval` | 下は 5 秒。境界の上端は無い（秒未満の端数は拒否） |
| `api_key_default_lifetime`・`api_key_max_lifetime` | 1 ms・最大の値、366 日 |

`notice_retry_cutoff`・`change_feed_retention`・`max_partition`・`device_poll_interval` は、`i64` のミリ秒で表せない値を
`NotRepresentable` で拒否する（`auth_config/time_rules.rs`）。これは 3 点の境界には数えない。

違反した欄と、報告される項目名が違う組:

| 違反させる入力 | 報告 |
| --- | --- |
| `status_probe_interval` が写しの有効期間より長い | `status_snapshot_max_age`・`TooShort` |
| `max_partition` が F より長い | `change_feed_retention`・`TooShort` |
| `logout_receiver_clock_skew` が期限の半分より長い | `logout_token_lifetime`・`TooShort` |

検査がある行（V）のうち、次の 3 行は負の試験を作れない。

- C4・C6: 欄が 1 つ（`passkey_state_ttl`・`reauth_window`）で、破る組が無い。
- C9（許可の期限 ≥ 登録の state）: 期限の下限（5 分）が state の上限（5 分）以上で、範囲の検査が先に拒否する。
  `auth_config/time_rules.rs` の単体試験は比較の補助関数だけを見ており、C9 の行そのものは見ない。
  C9 の行を消しても落ちる試験は無い（8 章）。

## 3. 一覧の行の分類

試験は `crates/core/tests/config_item_list_scan.rs`。一覧の 91 行（表 A 12・表 B 63・表 C 16）を次の 1 つに割り当てる。
割り当ての無い行・二重の割り当て・記録に無い ID は失敗する。記録の表を変えたら、この試験の表も直す。

| 分類 | 件数 | 内容 |
| --- | --- | --- |
| V | 40 | `validate` が検査する。欄の集合は `AuthConfig` の 32 欄と一致する |
| E | 12 | 別の場所の検査（T12・T13・P4・P16・P19・G9・M6・C7・C14・C16。1 行に 1 つ以上の試験を指し、関数があることを確かめる）か、設定の口が無い（P22・P23。`task-726-config-items.md` の 11 章で欄を作らないとした行） |
| N | 39 | 検査していない（4 章） |

G8・M9・M10・T10（復旧コードの長さ）は固定値で、検査は要らないか設定の口を置かないと決まった行だが、
`-checks` の 12.3（実装しない行）に載るので N に置く（Claude の分類で、人の確認待ち）。
このため検査を足しても N は 0 件にならない。

E の行は、その場所の検査があることを指すだけで、`validate` を通ることはその検査が済んだことを意味しない。
C7・C16・P4・P19 の登録の検査は `pub(crate)` で本番の呼び出し元が無く、公開の口からは起動時の拒否に届かない（公開の口に結ぶ形の案は #7914。open）。

T13 は、分岐点のコードでは N だった。取り込んだ `main` の `TASK-321`（2/6）が `client` の `StateCookieMaxAge`（`pub(super)`）で
1〜600 秒の外を設定の組み立て時に拒むので、E へ移した（Claude の分類で、人の確認待ち）。
一覧の表 B の T13 は上限 10 分（向き未決）で、600 秒を上限にするのは実装側の厳しい側の読み（`task-321-state-cookie.md` の 2/6。
人の判定欄は空）。`-checks` の記録の 12.3 の T13 の行は取り込みの前の状態を書いたもので、向きが決まったことも意味しない。
`authorization_start` は非公開のモジュールで、公開の口からはこの拒否に届かない。

## 4. 未検査の行（N）と持ち主

持ち主は `-checks` の記録の 12.3 の表による（受け持ちは同節の 2026-12-25 の追記）。issue の状態は 2026-12-26 に `gh` で確かめた。
行の要求は有効なままで、`validate` の `Ok` はこれらを保証しない。

| 行 | 持ち主 | issue（注の無いものは open） |
| --- | --- | --- |
| R1・R3〜R5 | `TASK-476` | #3734（`hold:boundary`） |
| R2・R6 | `TASK-764` | #5639（`hold:boundary`・`hold:value`） |
| R7・R8・R9 | — | #3735・#5628・#3556（いずれも `hold:boundary`） |
| T6 | `TASK-813` | #6485・#6486 |
| T7・T8・T9 | `TASK-250` | #2322 |
| T10（復旧コードの長さ。固定値と決定。12.3） | `TASK-256` | #1739 |
| P8 | `TASK-307` | #3377 |
| P9 | `TASK-310`・`TASK-311` | #3058・#3384 |
| P11〜P14・C12 | — | #2590 |
| P15・C13 | — | #2829 |
| P17・P18 | — | #2147・#2148 |
| P20 | `TASK-451` | #4347（`owner:joint`） |
| G1・G2・C10 | `TASK-424` | #2878 |
| G3・G4 | — | #7173（`hold:boundary`） |
| G5 | `TASK-429` | #1299 |
| G8（固定値） | 固定値の実装を持つ各 TASK | — |
| M1 | — | #5615（`hold:boundary`） |
| M5 | `TASK-767` | #5664 |
| M7 | `TASK-740` | #5721 |
| M8 | `TASK-723`・`TASK-401` | #5262（closed。完了は 2026-12-24）・#1269 |
| M9・M10（固定値で、検査は要らないと決定。12.3） | `plugin-oidc` の定数 | — |

M8 の持ち主のうち `TASK-723` は閉じていて、`core` の `outbound_http` に打ち切り時間の設定の欄は無い。
`TASK-401` は open。M8 をどの TASK が追うかは利用者の判断を待つ。

## 5. 公開の設定の型の走査

- 対象は `core`・`client`・`secret`・`plugin-oidc` の `src/`（`tests/` の下・`tests.rs`・`*_tests.rs` は除く）。
- 裸の `pub struct` の欄の型に `Duration`・整数・浮動小数・`NonZero*` を含むものを数える。`Vec<u8>`・`[u8; N]` は数えない。
- 名前が `*_at_ms`・`at_ms`・`now_ms`・`auth_time_ms` の `i64` は時点として数えない。
- 読めない形（`where` 節・行末のコメントつきの欄・ブロックコメントなど）は U で失敗する。外す口は無い。
- 当たりは試験の中の `STRUCTS` の表と欄の単位で一致させる。`AuthConfig` のほかに 17 型。

| 分類 | 型 |
| --- | --- |
| 一覧にある | `PendingAuthzCapacity`（P2）・`ClockSkewTolerance`（M6）・`DiscoveryLimits`・`JwksUriLimits`・`JwksFetchLimits`（M7） |
| 一覧に無い | `InviteValueFormat`（招待の値の長さの下限と上限）・`TokenExchangeLimits`（応答の本文の上限） |
| 設定ではない | `StartedAt`・`AuditCopyReport`・`StoredCredential`・`LedgerSeq`・`OutboundResponse`・`PluginContractVersion`・`HaltEventDetail`・`PendingAuthzRequest`・`OidcReauthParams`・`SendMark`（送信前の印の番号） |

一覧に無い 2 型は、一覧の表への行の追加も値の決定もしていない。持ち主の候補は、前者が `TASK-245`、後者が M7 と同じ `TASK-740` で、
どちらも Claude の案。扱いは利用者の判断を待つ。

## 6. 所見（境界を足すかは未決で、決める人は利用者）

- `status_snapshot_max_age` に上端が無く、`Duration::MAX` を受理する。
- `delivered_code_length` に上限が無く、255 を受理する。

この 2 点の追跡先は無い（2026-12-26 に欄の名前で open の issue を検索して 0 件）。起票は利用者の承認が要る。

## 7. 限界

- 関数の引数だけで受ける設定、`pub(crate)`・`pub(super)` の型、公開の enum・型の別名・マクロや型引数の欄、`bool` や文字列の設定は見ない。
- crate の外から届く型かの判定はしない。
- このため「一覧に無い」2 型は公開の struct に限った結果で、一覧に無い設定の全部ではない。走査が見ない `pub(crate)` の型には、
  `client` の `RefreshIntervals`・`VerifierPolicy`（`max_token_len` は一覧の 8 章が表に無いと記す）、`core` の `DpopLimits`・`IatWindow`・
  `ProofLengthLimits`・`JtiRetention`・寿命の上限の 3 型がある（`VerifierPolicy` のほかは一覧の 8 章が表 B に対応させている）。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

## 8. 確かめ

`origin/main`（fa90c0ff）を取り込んだ後に流し直した結果（終了コードはどれも 0）。

- `cargo test -p fandhe-auth-core --locked --test config_boundary_points --test config_item_list_scan`: 4・9 件が成功。
- `cargo test --locked -p fandhe-auth-core`: 3825 件が成功、失敗 0・無視 0。
- `cargo test -p fandhe-auth-client --locked --lib csrf49`: 11 件が成功（T13 の行が指す 2 件を含む）。
- `make lint`・`make check`・`make secret-scan`（0 件）。
- 取り込んだ直後は、`main` で増えた `SendMark` が `STRUCTS` に無く、照合の試験 1 件が失敗した。表に足した後は上のとおり。
  走査の対象の型で増えたのは、この 1 件だった。

次の変異は取り込みの前のコードでの結果で、流し直していない。

- 変異 4 件（一時的に入れて戻した）はどれも終了コード 101: `time_rules.rs` の上限の比較を緩める、`logout_token.rs` の 2 倍の式を外す、
  本番のファイルに `Duration` の欄を持つ `pub struct` を足す、記録の表から M8 の行を消す。
- C9 の変異（`time_rules.rs` の C9 の行を `Ok(())` に置き換えて戻した）: `cargo test -p fandhe-auth-core --locked` は終了コード 0。
  この行を落とす試験が無いことの確認（2 章）。
