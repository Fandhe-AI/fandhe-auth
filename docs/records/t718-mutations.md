# TASK-718 5/10 契約を壊す変異の一覧（#5235）

契約ごとに、契約テストが不合格にすべき変異（わざと壊した実装）を並べる。#5236〜#5239 の入力にする。
根拠は `LIB-13`・`AUDB-4`。事実・案・ID だけを書く。判定は人が行い、AI は判定を書かない（`ACPT-7`）。この一覧に判定の欄は置かない。

- 数えた base は `1e1a4f63a`（2026-12-28）。この後に足された表と変異は入っていない。
- 開いている PR で足される表と変異は入っていない（2026-12-28 時点）: #8180・#8188（台帳）、#8181（保存の口）、#8196（最後の操作の更新）、#8197（認可コードの交換のスコープ）、#8199（外部ログインの開始）。招待の取り消しと発行者の失格（#8169）の分も入っていない。マージの後に #5236〜#5238 で足す。
- ここに載るのはコードの置き場と狙いで、検知の結果ではない（結果は後続の段が書く）。実装は〔モック〕〔仮想〕で、`LIB-13` を満たした記録ではない。
- 変異の実装は公開せず、本体の試験の中だけに置く（`D-2026-12-24-8` の (3)(c)）。引き渡し一式に渡すのは一覧と検知の結果だけ（`D-2026-12-25-1` の (3)(b)）。
- 「各契約に 1 件以上」を満たすかの判定は人が行う。

## 読み方

- 契約の数え方（Claude の読み）: `crates/db-tests/src/suite.rs` の `TABLES`・`EMPTY_TABLES` の契約名。Plugin は共通・OIDC・OAuth・SAML の 4 組に分ける（`LIB-13` の 2026-10-31 の追記に合わせる）。
- 状態: 「実装あり」（コードがある）・「計画」（コードが無い）・「当てられない」（理由を書く）。
- 受ける段: #5236（ストレージ）・#5237（Plugin）・#5238（依存ポート）。割り当ては Claude の案。
- 置き場の略: `M/` は `crates/db-tests/tests/mutation/`、`T/` は `crates/db-tests/tests/`、`A/` は `crates/adapter-pg/tests/`、`C/` は `crates/core/src/`。
- 列挙子が多い偽の実装は、代表の 1 行と列挙子の数（対照の名前だけを除き、合格する形の列挙子も含む。数え方は [`t718-mutations-fakes.md`](./t718-mutations-fakes.md) の「偽の実装の切り替え」）とファイルを書く。
- 同じケース id が 1 つの表に複数あるもの（`ADB-2`・`ADB-3` など）は、id だけを書く。

表は 3 ファイルに分ける。

| 内容 | 置き場 |
| --- | --- |
| 3 形の対応・ストレージの `M/` の変異 | このファイル |
| ストレージの偽の実装（`T/`）と `A/` の変異 | [`t718-mutations-fakes.md`](./t718-mutations-fakes.md) |
| Plugin・依存ポート・core の中だけの契約・欠け・検証 | [`t718-mutations-plugin-port.md`](./t718-mutations-plugin-port.md) |

## 受け入れ条件の 3 形

| 形 | 既にある変異 |
| --- | --- |
| 2 操作に分けた消費 | `M2-1`（webauthn_state）、`M11-1`（refresh の同時提示）、`audb79-split-consume-read-then-write`（enrollment）、`counter-race/split-consume`（credential）、進行中の状態の保存先の `SplitConsume`（`C/external_login/flow_store_contract_tests.rs`）。PostgreSQL 側は `M7-1`（`A/consume_once_multiprocess_pg.rs`）、`M11-1`（`A/refresh_concurrent_m11_1_pg.rs`）、`SplitConsume`（`A/flow_state_contract_pg.rs`）。消費でない操作の 2 操作化は `M1-1`・`m83-split-put`・`m74-split-link`・`audb72-split` |
| 時刻の巻き戻し | `Rewinding`・`PerThread`（`T/port_contract/`）、`RewindingClock`（`C/ports/contract_tests.rs`）、時刻が戻ると記録を忘れる `ForgetOnRewind`（`C/dpop/port_contract_tests.rs`）。`M8-1`・`audb79-store-clock` は保存側の時計を使う別の形で、この形には数えない |
| 秘密値を出す型への差し替え | 型の差し替えは core の `Swapped`（`C/external_login/secrecy_mutation_tests.rs`。`aaud_31_string_swap_is_detected` ほか）。近い形は Plugin の `Leak`、平文を保存する `M25-1`・`M4-2`、`api_key` の `PlaintextColumn` |

3 つ目の注（Claude の読み）: 公開の契約テストは trait の戻り値の型が core で固定されていて、実装の側で型を差し替えられない。このため型の差し替えは core の試験で見て、公開の契約テストの側は「出口に秘密値を出す」変異で見る。この割り当てで足りるかの判定は人が行う。

## ストレージの契約（`M/` の枠）

`M/split_read_write.rs`・`M/separate_autocommit.rs` の `example-` で始まる 2 件は枠の見本で、契約の件数に数えない。

| 契約（表） | 変異の ID | 壊し方 | 不合格になるべきケース id | 置き場 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- |
| audit | `M23-1` | 失敗の監査を業務の単位に相乗りさせる | `ADB-23/rollback` | `M/audit_failure_m23_1.rs` | 実装あり | #5236 |
| auth_code | `M3-1` | 交換から未消費の条件を外す | `ADB-3` | `M/auth_code_m3.rs` | 実装あり | #5236 |
| auth_code | `M3-2` | 再提示を拒むだけで発行物を失効させない | `ADB-3` | `M/auth_code_m3.rs` | 実装あり | #5236 |
| auth_code | `M3-3` | セッションの有効性を別の読みで確かめる | `ADB-3` | `M/auth_code_m3.rs` | 実装あり | #5236 |
| credential | `M1-1` | 登録を読んでから書く 2 操作にする | `ADB-1` | `M/credential_m1_1.rs` | 実装あり | #5236 |
| credential | `counter-race/split-update` | カウンタの更新を 2 操作に分ける | `AUDB-45/counter-race` | `M/credential_counter_race.rs` | 実装あり | #5236 |
| credential | `counter-race/update-touches-state` | カウンタの更新が state を消費済みにする | `AUDB-45/counter-race` | `M/credential_counter_race.rs` | 実装あり | #5236 |
| credential | `counter-race/split-consume` | state の消費を 2 操作に分ける | `AUDB-45/counter-race` | `M/credential_counter_race.rs` | 実装あり | #5236 |
| device_request | `M5-1` | 状態の遷移から前の状態の条件を外す | `ADB-5` | `M/device_request_m5_1.rs` | 実装あり | #5236 |
| enrollment | `idlk21-derive-from-count` | 登録状態を credential の件数から導く | `IDLK-25/zero-credentials-stays-enrolled` | `M/enrollment_idlk21.rs` | 実装あり | #5236 |
| enrollment | `idlk21-revert-on-last-revocation` | 最後の失効で登録状態を戻す | `IDLK-25/zero-credentials-stays-enrolled` | `M/enrollment_idlk21.rs` | 実装あり | #5236 |
| enrollment | `idlk21-skip-update` | 登録で状態を更新しない | `IDLK-21/register-marks-enrolled` | `M/enrollment_idlk21.rs` | 実装あり | #5236 |
| enrollment | `idlk21-update-on-rejection` | 拒否した登録でも状態を更新する | `IDLK-21/rejected-registration-keeps-state` | `M/enrollment_idlk21.rs` | 実装あり | #5236 |
| enrollment | `idlk21-unknown-as-not-enrolled` | 未知の本人を未登録と読む | `IDLK-21/unknown-principal` | `M/enrollment_idlk21.rs` | 実装あり | #5236 |
| enrollment | `audb79-split-consume-read-then-write` | 許可の消費を読んでから書く 2 操作にする | `AUDB-79/concurrent-consume-exactly-one` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-consume-separate-autocommit` | 消費の複数の文を別々に commit する | `AUDB-79/consume-injection` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-unconditional-enrollment` | 拒否された消費でも登録済みにする | `AUDB-79/duplicate-credential-rolls-back` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-reissue-separate-autocommit` | 再発行の複数の文を別々に commit する | `AUDB-79/reissue-injection` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-reissue-keeps-old` | 再発行で旧い許可を取り消さない | `AUDB-79/reissue-at-most-one-pending` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-store-clock` | 渡した時刻でなく保存側の時計で期限を見る | `AUDB-79/expiry-boundary` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-inclusive-expiry` | 期限ちょうどを有効にする | `AUDB-79/expiry-boundary` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-revoked-still-consumable` | 取り消した許可を消費できる | `ORST-23/revoke-all-then-consume-zero` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| enrollment | `audb79-find-ignores-binding` | 許可の読み取りが `sid` の結び付きを見ない | `AUDB-79/find-binding` | `M/enrollment_grant.rs` | 実装あり | #5236 |
| external | `m83-drop-map` | 保存のときに対応表を落とす | `AUDB-83/roundtrip` | `M/external_m83.rs` | 実装あり | #5236 |
| external | `m83-drop-plugin` | 保存のときに Plugin の ID を落とす | `AUDB-83/roundtrip` | `M/external_m83.rs` | 実装あり | #5236 |
| external | `m83-drop-method` | 保存のときに方式を落とす | `AUDB-83/roundtrip` | `M/external_m83.rs` | 実装あり | #5236 |
| external | `m83-list-drop-last` | 一覧が末尾の 1 件を返さない | `AUDB-83/list-all`・`AUDB-83/roundtrip` | `M/external_m83.rs` | 実装あり | #5236 |
| external | `m83-list-drop-saml` | 一覧が SAML の登録を返さない | `AUDB-83/list-all`・`AUDB-83/roundtrip` | `M/external_m83.rs` | 実装あり | #5236 |
| external | `m83-split-put` | put を読んでから書く 2 操作にする | `AUDB-83/concurrent-put` | `M/external_m83.rs` | 実装あり | #5236 |
| identity_link | `m74-split-link` | 連結を 2 操作にする | `AUDB-74/concurrent-other-principals` | `M/identity_link_m74.rs` | 実装あり | #5236 |
| identity_link | `m74-reassign` | 連結済みの鍵を別の本人へ付け替える | `AUDB-74/other-principal-no-reassign` | `M/identity_link_m74.rs` | 実装あり | #5236 |
| identity_link | `m74-drop-key-unique` | 鍵の一意の制約を外す | `AUDB-74/other-principal-no-reassign` | `M/identity_link_m74.rs` | 実装あり | #5236 |
| identity_link | `m74-drop-connection-unique` | 接続の一意の制約を外す | `AUDB-74/same-connection-second-key` | `M/identity_link_m74.rs` | 実装あり | #5236 |
| identity_link | `m74-relink-appends` | 連結し直しで行を足す | `AUDB-74/relink-idempotent` | `M/identity_link_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-split-unlink` | 解除を 2 操作にする | `AUDB-74/unlink-concurrent-two-identities`・`AUDB-74/unlink-concurrent-inactive-remains` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-skips-last-method` | 最後の認証手段の確認を省く | `AUDB-74/unlink-last-method-rejected` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-counts-inactive-connection` | 無効な接続を手段に数える | `AUDB-74/unlink-inactive-connection-not-counted` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-counts-revoked-passkey` | 失効した passkey を手段に数える | `AUDB-74/unlink-revoked-passkey-not-counted` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-counts-other-principals` | 他の本人の手段を数える | `AUDB-74/unlink-other-principal-methods-not-counted` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-counts-unconfirmed-connection` | 未確認の接続を手段に数える | `AUDB-74/unlink-unconfirmed-connection-not-counted` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-unlink-by-key-only` | 本人を見ず鍵だけで解除する | `AUDB-74/unlink-other-principal-not-linked` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-unlink-separate-commit` | 解除の複数の文を別々に commit する | `AUDB-74/unlink-injection-no-partial` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-links-inactive-principal` | 有効でない本人にも連結する | `AUDB-74/link-inactive-principal-rejected` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-recheck-counts-inactive` | 競合後の数え直しに無効な手段を含める | `AUDB-74/unlink-concurrent-inactive-remains` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `m74u-rejects-on-conflict` | 競合した解除を数え直さず拒む | `AUDB-74/unlink-concurrent-with-passkey` | `M/identity_link_unlink_m74.rs` | 実装あり | #5236 |
| identity_link | `idlk18-drop-principal-filter` | 一覧を本人で絞らない | `IDLK-18/summaries-only-own` | `M/identity_link_idlk18.rs` | 実装あり | #5236 |
| identity_link | `idlk18-leak-shared-connection` | 同じ接続の他の本人の行を混ぜる | `IDLK-18/summaries-only-own` | `M/identity_link_idlk18.rs` | 実装あり | #5236 |
| identity_link | `idlk18-empty-falls-back` | 0 件のとき他の本人の行を返す | `IDLK-18/unlinked-principal-empty` | `M/identity_link_idlk18.rs` | 実装あり | #5236 |
| identity_link | `idlk18-drops-entry` | 一覧が 1 件を落とす | `IDLK-18/summaries-match-key-list` | `M/identity_link_idlk18.rs` | 実装あり | #5236 |
| identity_link | `idlk18-subject-as-connection` | 接続 ID の欄に外部の subject を載せる | `IDLK-18/summaries-only-own` | `M/identity_link_idlk18.rs` | 実装あり | #5236 |
| invitation | `M6-1` | 消費の複数の文を別々に commit する | `ADB-6/injection`・`AUDB-53/injection-retry` | `M/invitation_m6_1.rs` | 実装あり | #5236 |
| issuance | `M15-1` | 要求 ID の一意の制約と再試行前の照会を外す | `ADB-15/issue`・`ADB-15/lookup` | `M/issuance_m15_1.rs` | 実装あり | #5236 |
| pairwise_id | `audb72-split` | 有無の確認と書き込みを分ける | `AUDB-72/concurrent-first` | `M/pairwise_id_audb72.rs` | 実装あり | #5236 |
| pairwise_id | `audb72-drop-unique` | 組の一意の制約を外す | `AUDB-72/concurrent-first` | `M/pairwise_id_audb72.rs` | 実装あり | #5236 |
| pairwise_id | `audb72-own-candidate` | 保存値でなく呼び出し元の候補を返す | `AUDB-72/concurrent-first`・`AUDB-72/keeps-first-value`・`AUDB-72/saved-before-use` | `M/pairwise_id_audb72.rs` | 実装あり | #5236 |
| pairwise_id | `audb72-overwrite` | 保存値を候補で上書きする | `AUDB-72/concurrent-first`・`AUDB-72/keeps-first-value`・`AUDB-72/saved-before-use` | `M/pairwise_id_audb72.rs` | 実装あり | #5236 |
| recovery_code | `M4-1` | 消費の未消費の条件を外す | `ADB-4` | `M/recovery_code_m4_1.rs` | 実装あり | #5236 |
| revocation | `M13-1` | 失効と通知を別々に commit する | `ADB-13/injection` | `M/revocation_notice_m13_1.rs` | 実装あり | #5236 |
| revocation | `M14-1` | 取り出しから行ロックと貸出を外す | `ADB-14` | `M/outbox_lease_m14.rs` | 実装あり | #5236 |
| revocation | `M14-2` | 貸出の期限が切れた行を取り直さない | `ADB-14/abandoned-lease` | `M/outbox_lease_m14.rs` | 実装あり | #5236 |
| session | `A-C1` | 接続の無効化で系譜を失効させない | `AUDB-78/lineage` | `M/session_a_c1.rs` | 実装あり | #5236 |
| session | `M12-1` | 期限の延長で行全体を書き戻す | `ADB-12` | `M/session_m12_1.rs` | 実装あり | #5236 |
| session | `rotate-save-after-revoke-commit` | 失効を commit してから新しい行を保存する | `AUDB-2/rotate-injection` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-revoke-after-save-commit` | 保存を commit してから旧い行を失効する | `AUDB-2/rotate-injection` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-notice-after-commit` | 通知を commit の後に書く | `AUDB-2/rotate-injection` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-read-then-revoke` | 読んでから失効する 2 操作にする | `SESS-10/rotate-concurrent` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-inclusive-expiry` | 期限ちょうどを有効にする | `SESS-10/rotate-without-live-match` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-keeps-lineage` | 旧い系譜を失効させない | `SESS-10/rotate-old-rejected-new-accepted` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-drops-issuance` | 新しい行の発行の記録を書かない | `SESS-10/rotate-old-rejected-new-accepted` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-issuance-before-commit` | 発行の記録を先に commit する | `SESS-10/rotate-duplicate-keeps-old`・`AUDB-2/rotate-injection` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-rejects-extra-record` | 必須より多い記録を持つ要求を拒む | `HOST-11/rotate-extra-record` | `M/session_rotate.rs` | 実装あり | #5236 |
| session | `rotate-fills-absent-auth-time` | 値なしの認証時刻を埋める | `SESS-10/rotate-absent-auth-time-stays-absent` | `M/session_rotate.rs` | 実装あり | #5236 |
| signing_key | `M17-1` | 退役を行の削除にする | `ADB-17/retired` | `M/signing_key_m17.rs` | 実装あり | #5236 |
| signing_key | `M17-2` | 有効な鍵の一意の索引を外す | `ADB-17/concurrent-switch` | `M/signing_key_m17.rs` | 実装あり | #5236 |
| token | `M9-1` | 回転の複数の文を別々に commit する | `ADB-9/injection` | `M/token_m9_m10.rs` | 実装あり | #5236 |
| token | `M10-1` | 再提示を拒むだけで系列を失効させない | `ADB-10/reuse` | `M/token_m9_m10.rs` | 実装あり | #5236 |
| type_roundtrip | `M21-2` | ミリ秒の時刻を秒に丸める | `ADB-21/millis` | `M/type_roundtrip_m21_2.rs` | 実装あり | #5236 |
| webauthn_state | `M2-1` | 消費を読んでから書く 2 操作にする | `ADB-2` | `M/webauthn_state_m2.rs` | 実装あり | #5236 |
| webauthn_state | `M2-2` | 期限ちょうどを有効にする | `ADB-2` | `M/webauthn_state_m2.rs` | 実装あり | #5236 |

### 入口の外の枠

| 枠 | 変異の ID | 壊し方 | 不合格になるべきケース id | 置き場 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- |
| consume_once | `M7-1` | プロセスの中のロックだけで守る | `ADB-7/state` | `M/consume_once_m7_1.rs` | 実装あり | #5236 |
| expiry_boundary | `M8-1` | 期限の比較に保存側の時計を使う | `ADB-8/state` | `M/expiry_m8_1.rs` | 実装あり | #5236 |
| token の同時提示 | `M11-1` | refresh の消費を 2 操作にする | `ADB-11/concurrent-2`・`ADB-11/concurrent-64` | `M/refresh_concurrent_m11_1.rs` | 実装あり | #5236 |

## 2026-12-29 の追記: 接続の登録の置き換え（#8201 の 3 本目。上の文は記録した時点のもので、書き換えない）

`M/external_m83.rs` の変異は 30 件になった（`AUDB-83`）。上の表の 6 件のほかに足した形は次のとおり。

| 変異 | 壊し方 | 狙いのケース |
| --- | --- | --- |
| `m83-drop-scopes`・`m83-drop-destination` | `allowed_scopes`・宛先を落とす | `roundtrip` ほか（検知の記録） |
| `m83-rejects-replacement`・`m83-stale-redirect`・`m83-stale-unset` | 置き換えを拒否する・古い値を残す | `replace` ほか |
| `m83-split-fields` | 欄ごとに別々に書く | `concurrent-replace` |
| `m83-skip-same-plugin`・`m83-skip-some-fields`・`m83-skip-seen`・`m83-skip-list-lengths`・`m83-skip-list-order`・`m83-fold-value-case`・`m83-trim-value-space` | 同じとみなして書かない | `replace-field` |
| `m83-truncate-values` | 値を切り詰める | `replace-field` |
| `m83-fold-case`・`m83-trim-space`・`m83-normalize`・`m83-prefix`・`m83-long-prefix`・`m83-like-id` | 別の ID を同じ接続にする | `similar-ids` |
| `m83-rewrite-set` | 全件を 1 つの塊で書き戻す | `concurrent-distinct` |
| `m83-lost-race-registered` | 競り負けを書かずに「登録済み」で返す | `concurrent-replace` |
| `m83-refused-but-written`・`m83-refused-touches-other` | 長い ID を拒否と返しながら行を書く・別の行を消す | `replace-field`・`similar-ids` |

## 2026-12-31 の追記: 4 つの口の入口（#8343。上の文は記録した時点のもので、書き換えない）

足す前の版（`13a9f023c`）には `AttemptGate`・`RefreshRequestPort`・`RefreshRevocationPort`・`JwksFetch` の入口が無く、壊した実装を落とす契約テストは無い（入口が無いことからの事実で、壊した実装を前の版で流してはいない）。

変異は `crates/db-tests/tests/port_duties/` にあり、各変異が落ちるケースの組をそのまま固定している。どのケースにも落とす変異が 1 つ以上ある。全て〔モック〕の範囲である。

本人があるときだけ壊した 2 つの変異は、直す前のこのブランチの版（`f160ac0b4`）で全ケースに合格することを流して確かめ、ケースを本人ありでも流すように直した。更新の口の転送・5xx・切断の変異は、その版でも「1 回だけ送る」で落ちていた。`JwksFetch` の同じ `jwks_uri` への送り直しは壊した形ではなく、合格することを別の試験で固定している。

並行のときだけ戻らない試行の制限の変異は、直す前のこのブランチの版（`37b16e088`）で全ケースに合格することを流して確かめ、並行のケースが戻らない呼び出しを不合格にするように直した。

本人があるときだけ扱わない種類を許可する変異は、直す前のこのブランチの版（`62aeec688`）で全ケースに合格することを流して確かめた。失敗の応答の後に値を URL に載せて送り直す変異は、その版では転送のケースだけが落とし、ほかの失敗の応答では合格することを確かめた。扱わない種類のケースを本人ありでも流し、失敗の応答のケースでも値が URL に無いことを見るように直した。

本人があるときだけ上限を 1 にする変異、本人がある呼び出しを全部拒否する変異、扱わない種類の拒否も数えて本人ありの復旧コードだけを許可する変異（申告は `ClientAuthentication` だけ）は、直す前のこのブランチの版（`71938767f`）で全ケースに合格することを流して確かめた。上限内のケースを本人ありでも流し、扱わない種類のケースは呼び出しごとに新しい数える側を作るように直した。

独立の監査の後に足した次の形は、直す前のこのブランチの版（`d5439464f`）で素通りすることを流して確かめた。失効の口で失敗の場面の要求が届かない環境、`JwksFetch` の TLS の失敗と宛先の拒否を成功にする変異、申告の上限が 100 で本文の URL をたどる形、一度許可した後の障害で許可する変異、上限 1 の数える側が全部拒否する形。更新の口にも同じ形（失敗の場面の要求が届かない環境）があり、PR のレビューの指摘で足した（直す前の版は `3a207493f`）。この直しだけを入れた版で、失敗の場面でだけ値を URL に載せる変異も全ケースに合格することを流して確かめ、失敗の場面でも URL を見るようにした。TLS の失敗・宛先の拒否・許可の後の障害の 3 つの変異は変異の表に入れ、ほかは別の試験にした（期待は「確かめられない」）。

| 口 | 変異（全て検出） |
|---|---|
| `JwksFetch`（16） | 固定の宛先、口を使わない、本文の URL をたどる、転送を追う、上限の無視、上限ちょうどの拒否、失敗の握りつぶし、時間切れ・接続の失敗・5xx の種類の取り違え、状態の無視、壊れた本文の成功、空の一覧の成功、接続の不一致の無視、TLS の失敗を成功、宛先の拒否を成功 |
| `AttemptGate`（20） | 常に拒否、常に許可、片方の種類だけ数える、本人なしを無制限、接続不可で許可、内部の誤りで許可、答えない、扱わない種類を許可、本人があるときだけ扱わない種類を許可、読んでから書く、許可の使い回し、後で数える、破棄で戻す、本人があるときだけ失敗で許可、本人があるときだけ読んでから書く、並行のときだけ戻らない、本人があるときだけ上限 1、本人があるときは全部拒否、拒否も数えて本人ありの復旧コードだけを許可、一度許可した後の失敗で許可 |
| `RefreshRequestPort`（24） | 提示した値を返す、応答の取り違え、失敗を成功、値を URL、失敗の場面でだけ値を URL、`invalid_grant` を利用不可、`invalid_client`・429 を拒否、5xx・切断・応答なしを未消費、戻らない、未送信を拒否、送り直す、応答なし・429・読めない応答・`invalid_client`・401・400・`invalid_grant` の後だけ送り直す、転送・5xx・切断の後だけ送り直す、転送を追う |
| `RefreshRevocationPort`（17） | 常に成功、400・401・429・5xx・転送・読めない応答・未接続・応答なしを成功、転送を追う、成功を失敗、値を URL、別の値、本人の全部を失効、戻らない、要求は出して成功を返すが失効させない、失敗の応答の後に値を URL に載せて送り直す |
