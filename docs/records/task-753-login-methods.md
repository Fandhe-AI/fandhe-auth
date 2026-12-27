# TASK-753 最後のログイン手段を解除できない規則の記録

`TASK-753`（親 Issue #5530）の記録の置き場。2/6 以降はこのファイルに追記する。対象のビヘイビアは `IDLK-8`（関係: `AUDB-74`）。
試験はメモリ実装の〔モック〕の確認で、`IDLK-8`・`AUDB-74` の充足や確定の根拠にしない（`ACPT-7`・`CG-2`）。名前は全て仮称〔提案〕。

## 1/6 解除の残る認証手段の数え方（#5531）

### 規則の所在

規則の本体は `TASK-794`・`TASK-716` で `main` に入っている（契約 `IdentityLinkStore::unlink_external_identity`、
`Rejection::LastLoginMethod`、解除の表、メモリ実装）。1/6 は契約テストと変異の穴を埋めた。`crates/core/src/` は変えていない。

### `IDLK-8` の期待と、ケース・変異の対応

ケース id は接頭辞 `AUDB-74/` を略す。変異は `crates/db-tests/tests/mutation/identity_link_unlink_m74.rs`。

| 期待 | ケース | 変異 |
| --- | --- | --- |
| 最後の 1 つの解除を拒否し、何も変えない | `unlink-last-method-rejected` | `m74u-skips-last-method` |
| passkey と有効な連結の合計で数える | `unlink-with-passkey`・`unlink-other-active-link` | なし |
| 失効した passkey を数えない（今回追加） | `unlink-revoked-passkey-not-counted` | `m74u-counts-revoked-passkey` |
| 別の本人の手段を数えない（今回追加） | `unlink-other-principal-methods-not-counted` | `m74u-counts-other-principals` |
| 無効化した接続を数えない | `unlink-inactive-connection-not-counted` | `m74u-counts-inactive-connection` |
| 有効と確認していない接続を数えない | `unlink-unconfirmed-connection-not-counted` | `m74u-counts-unconfirmed-connection`（今回追加） |

失効の表は `unlink_revoked_passkey_cases`。失効は試験専用の `IdentityLinkPasskeyRevocationSeed` で直接作る。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `make build`・`make test`・`make lint`・`make check`・`make secret-scan`・`make db-contract` | 終了コード 0（`make test` は 7157 passed・0 failed・339 ignored） |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

上の確認は、`origin/main` の `056faf66`（#8080〜#8082）を取り込んだ木で流した。

### 残り

- `IDLK-8` の passkey の削除の側と、`IDLK-20` (2)（解除と passkey の最後の削除の同時）: 削除の契約に拒否が無い（`TASK-614`）。
- 削除の側の数え方の確認（人の判断）: `AUDB-66` は passkey が 1 本以上残ることを求め、`IDLK-8` は合計で数える。`TASK-614` の着手時に確かめる。
- `TASK-614` で拒否が入ると、minimal-host の `idlk_8_unlink_does_not_count_revoked_passkey` は準備の直しが要る見込み。
- 拒否の外向きの形（`THRT-25`）は `TASK-752`。実 DB の原子性と接続の有効の読み方は組込み先。人のセキュリティレビューは `TASK-83`。

## 2/6 同時の解除で 0 件にならない（#5532）

### 同時の期待と、ケース・変異の対応

`IDLK-8`・`IDLK-20` (1)・`AUDB-74` (3)・(5)。規則の本体は変えず、`crates/core/src/` に変更は無い。

| 同時の期待 | ケース | 変異 |
| --- | --- | --- |
| 有効な連結 2 件の同時の解除で、成立は 1 件 | `unlink-concurrent-two-identities` | `m74u-split-unlink` |
| 同じ解除の重なりは 1 件だけ成立 | `unlink-concurrent-same` | なし |
| 連結と解除の同時が直列の順と一致 | `unlink-and-link-serial` | なし |
| 無効化した接続の連結だけが残らない（今回追加） | `unlink-concurrent-inactive-remains` | `m74u-recheck-counts-inactive`・`m74u-split-unlink` |
| 手段が残るなら、競合だけで拒否しない（今回追加） | `unlink-concurrent-with-passkey` | `m74u-rejects-on-conflict` |

- 新しい変異 2 種は、ケースを足す前の解除の表（13 件）では 13 件が全て合格した（すり抜けの実測）。足した後は、それぞれ狙いのケース 1 件だけが不合格になる。
- 契約の表の同時のケースの試行は 10 回で、行の 100 回との差は試験の値である（写しを作る実装では、件数を増やすと費用が大きい）。
- 実スレッドの試験は `identity_link_memory/unlink.rs` に足した（有効な連結 64 件の全件の同時の解除を 100 回。無効化した接続・passkey の形を各 1 件）。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test identity_link_memory` | 60 passed・0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation identity_link` | 32 passed・0 failed（解除の変異 11 種の未検知 0） |
| `cargo test -p fandhe-auth-minimal-host --lib --locked unlink` | 8 passed・0 failed |
| `make build`・`make test`・`make lint`・`make check`・`make db-contract`・`make secret-scan` | 終了コード 0 |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

`security-auditor` は流していない（実装者の自己確認）。

### 残り

- 解除と passkey の最後の削除の同時（`IDLK-20` (2)）: 扱っていない。削除の契約に最後の 1 つの拒否が無く、検証できる期待が立たない（受け先は `TASK-752`〔#5527〕。削除の契約の拒否は `TASK-614` が前提）。
- 1/6 の「残り」の `IDLK-20` (2) の行も、同時の試験の受け先は `TASK-752`（#5527）と読む（上の行は記録した時点のもので、書き換えない）。
- 拒否の台帳の記録と復元の後の再適用は `TASK-752`・`TASK-560`。実 DB・複数プロセスの原子性は組込み先。人のセキュリティレビューは `TASK-83`。

## 3/6 復旧の手段を限る規則（#5533）

### `IDLK-16` の操作・期待と受け持ち

既存の関門の行は、コードの所在の確認だけで、この回に `IDLK-16` の負の試験は足していない（4/6）。

| `IDLK-16` の操作・期待 | 受け持つ既存の関門 | 今回の追加 | 残り |
| --- | --- | --- | --- |
| 手段は 3 種で、外部 Identity を含めない | `recovery_screen::RecoveryPath`（画面の導線。`UISF-16`） | `recovery_means` の閉じた集合と判定、S4 | 本番の呼び出し元は無い |
| (1) 復旧に外部ログインで入る | `RecoveryFlowStore::start_recovery` の入力の `RecoveryStart` は `PresentedRecoveryCode` を持つ型、`InvitationStore::redeem_reinvitation` の入力は `PresentedReinvitation` を含む型 | 走査 S1（復旧の側と外部ログインの側の語の混在 0 件） | 負の試験は 4/6。HTTP の経路は組込み先 |
| (2) 外部 Identity だけで passkey の登録・復旧コードの発行を始める | `reauth_gate::require_fresh`（passkey の追加・再発行）、`ledger_append` の完了は復旧のスコープだけを通す | 走査 S2・S3（復旧のスコープの出現と、後からの付与 0 件） | 負の試験は 4/6 |
| (3) 外部 IdP 側の復旧を自社の復旧にする | 外部ログインの module の本番部に復旧の側の語が無い（S1） | `ExternalIdentity` は手段ではない（単体試験）、S1 | 負の試験は 4/6 |
| 登録済みで passkey が 0 件の本人は許可で登録できない（`IDLK-25`） | `first_enrollment::require_not_enrolled` | `FirstPasskeyGrant` は手段ではない | 結線は `TASK-782`（#5578） |
| 確認コードだけで復旧が成立しない（`LIFE-62`） | 本項では確かめていない | `DeliveredCode` は手段ではない | 復旧コードとの組み合わせは `LIFE-62` の受け持ち |

- 足したものは crate 内の `crates/core/src/recovery_means.rs` と `crates/core/tests/recovery_means_scan.rs`。公開 API・契約・契約テストの表は変えていない。
- 既存の入口に `SessionOrigin` を条件にした拒否は足していない。外部ログインのセッションでも、passkey の再認証の後の追加（`IDLK-17`）と未登録の本人の最初の登録（`IDLK-22`）は正当な道のためである。
- S1 の語は、復旧の側が識別子の完全一致（復旧コードの生成側の `generate_recovery_codes`・`NewRecoveryCode` を含む）、外部ログインの側が完全一致と接頭辞・部分一致（`first_passkey_grant`・`external_login`・`identity_link` など snake_case の呼び出しを含む）。S2 は S1 の逆向きの検査と同じく外部ログインと外部アサーションの module を見る。表に無い語は見えない。
- 走査の対象は core の `src` の本番部だけで、例外は再輸出の置き場 `db_contract.rs`（関数の定義が無いことを同じ試験で見る）。
- S3 は件数の固定（`assign_session_scope` は契約の宣言の 1 件だけ、`SessionScopeAssignment::new` は 0 件）。試験の項目の切り落としは rustfmt の字下げで見る。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib recovery_means` | 2 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test recovery_means_scan` | 7 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（4044 passed・0 failed・1 ignored） |
| `make build`・`make test`・`make lint`・`make check`・`make secret-scan`・`make core-calls`・`make core-deps`・`make db-contract` | 終了コード 0（`make test` は 7231 passed・0 failed・341 ignored） |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

`security-auditor` は流していない（実装者の自己確認）。

### 残り

- 復旧・追加・再発行の入口で外部ログインが拒否される負の試験は 4/6（#5534）。強度の扱いは 5/6（#5535）、契約テストと全体の確認は 6/6（#5536）。
- 契約の隙間: `assign_session_scope` は、外部ログインで確立したセッションに復旧のスコープを付けることを契約では禁じていない。core の本番の呼び出しは 0 件で、S3 が固定する。保存先での拒否を契約に足すと破壊的変更になるので足さず、6/6 の着手時に人へ伺う。
- 判定の本番の結線は無い。画面の走査は組込み先。人のセキュリティレビューは `TASK-83`。
- `IDLK-16` は検討中のまま。試験は〔モック〕と静的な走査の範囲で、確定の根拠にしない。

## 4/6 外部 Identity による復旧の負の試験（#5534）

試験は `crates/core/src/reauth_gate/stale_session_tests/external_recovery_tests.rs`（接頭辞 `idlk_16_` は表で略す）。
外部ログインのセッションは、本番の完了の入口に `Absent` を渡した起点の無いセッションで表した。関門は `SessionOrigin` を読まない。
本番のコード・公開 API・契約・契約テストの表は変えていない。

### `IDLK-16` の操作と試験

| 操作 | 負の試験（拒否） | 陽性対照 |
| --- | --- | --- |
| (1) 復旧に外部ログインで入る | `an_external_login_session_cannot_complete_a_recovery`（`Refused(Denied)`、台帳への追記 0 件） | `a_recovery_session_completes_the_same_recovery` |
| (2) 外部 Identity だけで passkey の登録・復旧コードの発行を始める | `external_login_alone_starts_no_registration_or_code_issue`（追加の開始と完了・再発行） | 同じ試験の、起点を持つ別のセッション（窓の内の時刻） |
| (3) 外部 IdP 側の復旧を自社の復旧にする | `a_new_external_login_does_not_take_over_a_recovery_session` | 同じ試験の、ログインを挟まない完了 |
| (3) 同上（型） | `ExternalAssertion`・`ExternalIdentityKey`・`SessionOrigin`・`FirstPasskeyGrantId`・`AcceptedLogin`・`AcceptedUser` から復旧の入力の型への `From`・`TryFrom` による変換が無い（`assert_no_recovery_input_from!`。固有の構築関数の追加は検出しない）、`recovery_start_and_redemption_signatures_are_fixed`（`RecoveryStart::new`・`ReinvitationRedemption::new` の署名だけ） | なし |

模擬（`Model`）は passkey と復旧コードの入れ替えを持たないので、(1)・(3) の「変わらない」の根拠は、拒否の結果・台帳の追記 0 件・セッションが変わらないことである。

### 既存の試験で受け持つ項目

- 登録済みの本人の最初の登録のモード: `first_enrollment/tests.rs` の `enrolled_is_rejected_even_with_zero_passkeys`
- 許可の消費の拒否: 契約テスト `AUDB-79/enrolled-rejects`
- スコープの上書き: 契約テスト `AUDB-49/scope-once-not-widened`

### 変異（一時的に入れて戻した）

| 変異 | 結果 |
| --- | --- |
| `complete_recovery_ledger_first` のスコープの確認を外す | (1) と (3) の負の試験が不合格 |
| `check_recent_auth` で、起点が無いとき照会の時刻を代わりに使う | (2) の負の試験が不合格 |
| `ExternalIdentityKey` から `PresentedReinvitation` への `From` を足す | 型の試験がコンパイルできない |

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib -- external_recovery accepted_login stale_session_tests` | 32 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test recovery_means_scan --test ledger_write_paths_scan --test important_operation_gate_scan` | 失敗 0 |
| `make build`・`make test`・`make lint`・`make check`・`make secret-scan` | 終了コード 0（`make test` は 7334 passed・0 failed・352 ignored） |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

`security-auditor` は流していない（実装者の自己確認）。

### 残り

- 復旧コードの検証と開始の入口の負の試験は、入口（#8067）が `main` に入った後（受け先の候補は 6/6 の #5536）。
- 外部ログインのセッションを完了の入口へ結ぶ本番の呼び出し元はまだ無い（#5478）。本番の外部ログインの完了が `ActiveAuthentication::Absent` を渡すことは、どの試験も固定していないので、呼び出し元が入った後に確かめる。
- 再招待の完了でセッションを受ける本番の入口は core に無く、再招待の側は型の試験だけである。
- `assign_session_scope` は、スコープが未保存のセッションに復旧のスコープを付けることを禁じていない。3/6 の記録のとおり 6/6 の着手時に人へ伺う。この回は塞いでおらず、試験もしていない。
- 型の試験は、外部の値の文字列をそのまま復旧コードとして提示することを止めない。拒否するのは保存先の照合である。HTTP の経路と画面は組込み先。
- 外部の認証強度の扱いは 5/6（#5535）、人のセキュリティレビューは `TASK-83`。
- `IDLK-16` は検討中のまま。試験は〔モック〕の範囲で、確定の根拠にしない。

## 5/6 外部の認証強度が再認証を満たさないことの試験（#5535）

本番のコード・公開 API・契約・契約テストの表は変えていない。試験を 2 ファイル足した。

- `crates/core/src/external_login/strength_isolation_tests.rs`: 型の試験と関門の試験
- `crates/core/tests/external_strength_scan.rs`: 静的な走査（E1〜E4）と陰性対照

### 走査が見るもの

| 印 | 内容 |
| --- | --- |
| E1 | 強度の語を持つのは判定の 2 ファイルだけ |
| E2 | 外部ログインと外部アサーションの module に、鮮度の起点を作る語と `ActiveAuthentication::Verified` が無い |
| E3 | 対象の 14 ファイル（関門・セッション・操作の入口と、`db_contract/session.rs`・`session_record.rs`・`session_auth.rs`）に外部の側の語が無い。`external_login`・`external_assertion` は部分一致でも見る。step-up の判定と代用の `auth_time` の入口の語も含む |
| E3 | 関門と起点の更新の語（`require_fresh`・`check_recent_auth`・`resolve_session`・`SessionHolder` など 9 語）を本番部に持つファイルは、全て対象の表にある。対象の各ファイルの本番部に目印の定義が残る |
| E4 | `ActiveAuthentication::Verified` の出現と、`auth_time` を入れる構築（`at_login`・`SessionReauthentication::new`・`SessionRenewal::new`・`SessionAuthentication::new`）の（ファイル, 件数）を固定する。`at_login_without_active_auth` は起点を入れないので数えない |

`PrincipalSessionSummary::new` も `auth_time` を受けるが、一覧の表示の値で関門は読まないので E4 で数えない。

### `IDLK-17` の節ごとの受け持ち

| `IDLK-17` の節 | 受け持ち |
| --- | --- |
| 強度は認証根拠による | `TASK-733` の判定と試験（`oidc_strength_tests`・`saml_strength_tests`・`strength_negative_tests`）。本番の呼び出しは無い |
| 自己申告で上がらない | 同上と、型の試験（検証前の値・文字列からの `From`・`TryFrom` が無い、構築の署名） |
| 不明・OAuth 型は再認証を満たさない | `idlk_17_no_external_strength_satisfies_the_reauthentication_gate` と走査 |
| 信頼した強い値でも満たさない | 同上（根拠は `IDLK-24`・`D-2026-10-30-3`） |
| 外部の step-up でも満たさない | `idlk_17_external_step_up_does_not_give_freshness`。結線は #7171 |
| 拒否の後、passkey の再認証で成立する | 追加・削除・再発行は `no_origin_tests.rs` の `sess_38_a_session_without_origin_never_succeeds`・`sess_45_the_session_works_once_reauthentication_gives_it_an_origin` |
| 連結・解除 | 残り（#5521） |
| 未登録の本人の「最初の登録が要る」 | 残り（`TASK-759`） |

関門の試験は、つながっていない強度の判定と関門を並べるもので、単独では結線の誤りを検出しない。結線の検出は走査が受け持つ。

### 変異（一時的に入れて戻した）

| 変異 | 結果 |
| --- | --- |
| `check_recent_auth` で、起点が無いとき照会の時刻を使う | 関門の試験 2 件が不合格 |
| `EvidenceKind` から `ActiveAuthentication` への `From` を足す | 型の試験がコンパイルできない（E0283） |
| `reauth_gate.rs` に `EvidenceKind` を受ける関数を足す | 走査の E3 が不合格 |

`ExternalStrength` を受ける関数を関門に足す変異は、型の可視性でコンパイルできない。この形の検出は走査の陰性対照で確かめた。

監査の後に足した検査は、次の変異を同時に一時的に入れて 3 件が不合格になることを確かめ、戻した。

| 変異 | 結果 |
| --- | --- |
| 対象の表に無いファイル（module に含めない `.rs`）に `require_fresh` を書く | E3 の表の網羅の試験が不合格 |
| 同じファイルに `SessionRecord::at_login` を書く | E4 の構築の試験が不合格 |
| `reauth_gate.rs` に名前へ `external_login` を含む関数を足す | E3 の語の試験が不合格 |

全ての外部の語と対象の全ファイルの組、9 語の関門の語、目印の削除、各構築の追加は、ソースの写しへの陰性対照で確かめる。

### 流した確認

監査の指摘を直した後に流した。

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib strength` | 27 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test external_strength_scan --test recovery_means_scan --test important_operation_gate_scan --test free_text_judgement_scan` | 失敗 0（12・8・4・8 passed） |
| `cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings`・`cargo fmt --check` | 終了コード 0 |
| `make check`・`make secret-scan` | 終了コード 0 |
| `make lint`・`make check` の中身・`make secret-scan`・`make secret-expose`（`main` を取り込んだ `e1e54dfda84cfcda685b33700ab16db38099db5e`） | 終了コード 0 |
| core・db-tests・minimal-host・client の試験（同じ head） | 終了コード 0（5856 passed・0 failed・6 ignored） |
| `make build`・`make test`（workspace 全体）・`make api-diff` | 未検証（指摘を直した後は流していない。CI で確かめる） |

### 監査

AI による一次監査で中 3 件・低 4 件が出た（安全の確定ではない。`CG-2`）。中の 3 件（step-up と代用の `auth_time` の語、対象の表の網羅、起点の構築の固定）と
低の 3 件（目印の確認、対照の拡張、`db_contract` の 2 ファイルの追加）を直した。残る低 1 件は、冒頭と「残り」に限界として書いてある。2 回目（head `bc3f315d4d1591aa1e8cbdbba191501e029b7cc9`）は高 0・中 0・低 2 で、目印の位置の説明とこの記録を直した。

### 残り

- 強度の判定を本番から呼ぶ結線は無い。受け先は #8018 で未決で、この段で受けたとは扱わない。
- 受け入れ条件は判定の関数と隔離の試験の範囲で示したもので、外部ログインの完了を通した確認ではない。
- 本番の外部ログインの完了が `ActiveAuthentication::Absent` を渡すことは、入口ができた後に確かめる（#7168・#5478）。
- 走査は発見的で、別名・`use` した列挙子・`Self::new`・マクロ・表に無い語は見えない。core の中の `at_login` の呼び出しは E4 で見るが、core の外（組込み先）が直接呼ぶことは見えない。
- 関門の語を呼ばずに新しいファイルに足した重要な操作の入口は、E3 の対象にならない（`session_authentication` を直接読む形を含む）。
- `IDLK-17` の信頼の設定を満たす場合の扱いには〔未決〕の文が残り、試験は `IDLK-24`・`D-2026-10-30-3` の厳しい側を固定した。
- 契約テストと全体の確認は 6/6（#5536）、人のセキュリティレビューは `TASK-83`。
- `IDLK-17` は検討中のまま。試験は〔モック〕と静的な走査の範囲で、確定の根拠にしない（`ACPT-7`・`CG-2`）。

## 6/6 規則の契約テストと全体の確認（#5536）

### 期待と、契約ケース・試験・走査の対応

| 行 | 期待 | 契約ケース | core の試験・走査 |
| --- | --- | --- | --- |
| `IDLK-8` | 最後のログイン手段を解除できない | `identity_link::unlink::unlink_cases`・`unlink_revoked_passkey_cases`（1/6・2/6。今回の追加なし） | 変異は `identity_link_unlink_m74.rs` |
| `IDLK-16` | 復旧のスコープでないセッションで完了できない | `AUDB-54/complete-non-recovery-session`・`AUDB-54/complete-other-principal-session` | `external_recovery_tests`、走査 S1〜S4 |
| `IDLK-16` | スコープが未保存のセッション（外部ログインの完了直後の形）で完了できない（今回追加） | `IDLK-16/complete-unscoped-session` | 同上 |
| `IDLK-16` | 復旧コードの入口に外部の値が通らない（今回追加） | なし | `idlk_16_external_identity_values_do_not_pass_the_code_entrance`、型の試験に 3 型を追加、走査の語に 5 語と `recovery_code_redeem.rs` |
| `IDLK-16` | 登録済みで passkey が 0 件の本人は許可で登録できない（`IDLK-25`） | `AUDB-79/enrolled-rejects`・`IDLK-25/zero-credentials-stays-enrolled` | 3/6・4/6 の節 |
| `IDLK-17` | 外部の強度は再認証を満たさない | `SESS-13/reauth-sets-absent-auth-time`・`SESS-2/insert-absent-auth-time-stays-absent`・`SESS-10/rotate-absent-auth-time-stays-absent`・`IDLK-17/not-enrolled-is-refused` | 5/6 の節（走査 E1〜E4） |

新しい表は `SUITE` に含めず、`suite::recovery_flow` で流す。準備の口は `RecoveryFlowUnscopedSessionSeed`（仮称）。
PostgreSQL 参照実装の準備は `seed_session` と `seed_session_principal` で置くので、行に `auth_time` が入る（完了の条件は見ない）。
入口はセッションも外部の型も受けないので、「外部ログインで入れない」は型の変換が無いこと・外部の文字列が通らないこと・語が混ざらないことで示す。
コードと同じ形の文字列を拒むのは保存先の照合で、既存の試験が受け持つ。

### 変異（一時的に入れて戻した）

| 変異 | 結果 |
| --- | --- |
| 偽の実装が未保存のスコープを復旧とみなす（`MissingScopeAsRecovery`。試験に常設） | 既存の 2 ケースはすり抜け、新しいケースだけが不合格 |
| メモリ実装の完了がスコープ無しを通す | `IDLK-16/complete-unscoped-session` が不合格 |
| PostgreSQL 参照実装の完了がスコープ無しを通す | 同じケースが不合格 |
| `ExternalIdentityKey` から `RecoveryRequestId` への `From` を足す | 型の試験がコンパイルできない（E0283） |
| `recovery_code_redeem.rs` に外部の型を受ける関数を足す | 走査 S1 の 3 件が不合格 |

### 流した確認

基点は `6935a9c39` で、この段の変更を載せた作業ツリーで流した。

| コマンド | 結果 |
| --- | --- |
| `make build`・`make test`・`make lint`・`make check`・`make db-contract`・`make secret-scan`・`make secret-expose` | 終了コード 0（`make test` は 7431 passed・0 failed・357 ignored） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test recovery_flow_contract_pg -- --ignored`（Docker） | 1 passed・0 failed |
| `make it-db` の全体 | 未検証（上の 1 対象だけを流した） |
| `make api-diff` | 未検証（`cargo-public-api` が無い。CI で確かめる） |

### 監査

この段では `security-auditor` の監査を流していない（実装の担当が起動できなかった）。実装の担当の自己確認（OWASP Top 10）は監査の代わりにしない。

### 残り

- `assign_session_scope` は、スコープが未保存のセッション（外部ログイン直後を含む）に復旧のスコープを付けることを禁じていない。
  3/6・4/6 が「6/6 の着手時に伺う」とした項で、未決（決める人は利用者）。契約・本番コードは変えていない。本番の呼び出し 0 件は走査 S3 が固定する。
- `IDLK-8` の passkey の削除の側は `TASK-614`、解除の台帳の記録は `TASK-752`・`TASK-560`、連結・解除の再認証は #5521。
- 停止中の本人の復旧の拒否と確認コードの流れは #2331・#6340。外部の強度の結線は #8018・#7171。
- 合格は〔モック〕と参照実装の範囲で、3 行の充足・確定の根拠にしない（`ACPT-7`・`CG-2`）。人のセキュリティレビューは `TASK-83`。

## 残り: 復旧のスコープを後から付けられなくする（#8115）

禁止することは利用者の決定（spec の `D-2026-12-27-3` の (3)(f)）。型で塞ぐ形と、`standard`・`SessionRecoveryScopeSeed` という名前は Claude の案で、人の確認待ち。上の 3/6〜6/6 の「残り」の記述は記録した時点のもの。

### 期待と、型・ケース・試験・走査の対応

| 期待 | 受け持ち |
| --- | --- |
| 復旧のスコープを持つ `SessionScopeAssignment` を作れない（`IDLK-16`・`LIFE-29`） | 型（欄にスコープが無い）、`session_auth.rs` の `compile_fail` の例 2 件、`scope_assignment_cannot_carry_the_recovery_scope_idlk16` |
| 本番の core はスコープを後から付けない | 走査 S3。数える語を `SessionScopeAssignment::` に広げた |
| 通常の行と復旧の行を、後の保存が上書きしない | `AUDB-49/scope-once-not-widened`・`AUDB-49/reauth-concurrent` |
| 試験の準備の口が何もしないとき、拒否のケースが合格にならない | 口の後に `session_authentication` で読み返す。変異 `SeedDoesNothing` |

### 2 ケースの前後

| ケース | 前 | 後 |
| --- | --- | --- |
| `AUDB-49/scope-once-not-widened` | 未保存の行に復旧を保存し、通常・復旧の再保存を拒否 | 復旧の行は準備の口で置き、通常の保存を拒否して値が残る。通常の行は 2 回目の保存を拒否 |
| `AUDB-49/reauth-concurrent` | 未保存の行へ 2 つの値を同時に保存し、勝った値が残る | 未保存の行へ同時に保存して成功 1 件。復旧の行へ同時に保存して全て拒否し値が残る |

失った確かめ: 異なる値の同時の保存で、勝った値が残ること（異なる値の保存を型で作れないので表せない）。

### 変異（一時的に入れて戻した）

| 変異 | 不合格になった試験 |
| --- | --- |
| `scope()` が復旧を返す | `scope_assignment_cannot_carry_the_recovery_scope_idlk16`・`scope_is_unset_until_assigned_then_saved_life29` |
| core の本番部に `standard` の呼び出しを足す | 走査の `idlk_16_no_production_code_assigns_a_session_scope`・`scanner_detects_injected_violations` |
| メモリ実装が既存のスコープを上書きする | `AUDB-49/scope-once-not-widened`・`AUDB-49/reauth-concurrent`、`life_29_scope_is_assigned_once_and_only_to_a_live_session` |
| 偽の実装が拒否を返しながら上書きする・準備の口が何もしない | 上の 2 ケース（`session_reauth_fake.rs` に常設） |

復旧を作る別の構築関数を型に足すだけの変更は、本体が呼ばない限り試験では見つからない（人のレビューで見る）。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `make build`・`make test`・`make lint` | 終了コード 0（`make test` は 7460 passed・0 failed・363 ignored） |
| `make check` の各走査（時間の上限で分けて実行）・`make db-contract`・`make sql-embed`・`make secret-scan`・`make secret-expose` | 終了コード 0 |
| 手元の PostgreSQL の `--ignored` の試験（`adapter-pg` の、準備と構築を変えた 18 対象。版を上げる前） | 失敗 0 |
| `cargo semver-checks`（版を上げる前。base `77d09fa1f`。`core`・`db-tests`・`secret`・`client`・`plugin-oidc`） | `core` の `SessionScopeAssignment::new` の削除 1 件だけ |
| 版を上げた後、`main` の `382ea3425` に載せ替えて流し直し（`cargo semver-checks -p fandhe-auth-core`・`cargo test --workspace --locked`・`make lint`） | 差分は同じ 1 件だけ。試験は 7465 passed・0 failed・364 ignored、lint は終了コード 0 |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2。署名の変化は未確認） |

版は `0.0.10` から `0.0.11` に上げた（`task-717-version-bump.md`）。db-tests の境界の追加は差分検査が数えないので、`CHANGELOG.md` に手で書いた。

### 走査の表の追加

`free_text_judgement_scan.rs`（`HAPR-9`）の型の分類表 `EXTERNAL` に `SessionRecoveryScopeSeed`（文字列を運ばない trait）を 1 行足した。共通の準備の関数の名前が判定の語（`recover`）を含み、総称の境界が解けないと検査不能になるため。ほかの行と規則は変えていない。

### 残る限界

- 準備の口は db-tests の trait と試験の中の実装だけで、本番の crate には足していない。
- 保存先が自分の DB でスコープを直接書き換えることは、型では防げない。
- `security-auditor` は流していない（実装者の自己確認）。人のセキュリティレビューは `TASK-83`。
- `IDLK-16`・`LIFE-29`・`LIFE-62` のステータスは変えていない（`ACPT-7`）。合格は〔モック〕と手元の PostgreSQL の試験の範囲で、確定の根拠にしない。

## 人の判定

| 項目 | 判定 |
| --- | --- |
| `IDLK-8` の充足・確定 | |
| `IDLK-16` の充足・確定 | |
| `IDLK-17` の充足・確定 | |
