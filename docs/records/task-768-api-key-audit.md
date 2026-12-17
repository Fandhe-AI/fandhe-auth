# TASK-768 1/6: API Key の発行・照合・失効の監査の項目

対象は `AMTH-22`。名前・理由コードの値は仮称で、人の確認待ち（`ACPT-7`）。〔モック〕の合格で `AMTH-22` を満たしたとは書かない。

## 項目の対応

| 操作 | 成功の記録 | 失敗の記録 |
| --- | --- | --- |
| 発行 | 契約の中の記録（`HOST-11`。`ChangeKind::Issuance`） | `AuthEvent::ApiKeyRejected`（操作 `issue`） |
| 照合 | `AuthEvent::ApiKeyAccepted`（参照。操作 `verify`・キー ID・時刻） | `AuthEvent::ApiKeyRejected`（操作 `verify`・理由コード・時刻。キー ID なし） |
| 失効 | 契約の中の記録（`ChangeKind::Revocation`） | `AuthEvent::ApiKeyRejected`（操作 `revoke`・要求されたキー ID） |

欄は `ApiKeyEventDetail`（操作・理由コード・キーの内部 ID・時刻）。値・ハッシュ・接頭辞・提示された文字列は載せない（`HOST-13`・`SECR-23`）。
外向きの拒否は 1 種類のまま（`THRT-25`）。送出の失敗は外向きの結果を変えず、呼び出し元へ返す（`HOST-12`）。

## 理由コード（仮称）

`malformed`・`checksum_mismatch`・`not_accepted`・`store_failure`・`rng_failure`・`duplicate`・`not_applicable`。
失効の未知・他の本人・失効済みは `not_applicable` の 1 つ（`SESS-29`）。

## 残り（決めるのは人）

- 本人の内部 ID を `AuthEvent` の欄に置く形（`AMTH-22` と `AAUD-42`・`make audit-ids` の R1b の食い違い）。
- 照合の成功を sink の参照に置くか、最後の使用の記録（`AMTH-20`）を `Recorded` にするか。
- キーの内部 ID を組込み先へ渡す範囲（今は不透明なバイト列を公開の読み取りで返す）。
- TOTP・コードの欄（`TODO(TASK-768)`）は `TASK-762`〜`764`（`hold:boundary`）の実装を待つ。
- 発行・失効の失敗を束ねる流れは 4/6・5/6 で作る。置き場は `LIB-15` の判定まで core のまま。

# TASK-768 2/6: 監査の走査

`AMTH-22` の「各操作を成功と失敗で流し、監査・イベントを秘密の値の各形で走査して 0 件」を試験で確かめる（`audit_secrecy_tests`。〔モック〕）。

- 面: 照合の `AuthEvent`（`Debug`・`{:#?}`・`ApiKeyEventDetail` の `Debug`・全欄のバイト列〔試験専用の `field_bytes`。全欄を分解し、欄を足すと落ちる〕）、外向きの拒否の `Debug`・`Display`、発行・失効の失敗の事象、契約の中の記録（`ChangeRecord`）、`SinkError`。
- 流し方: 受理・未知・期限切れ・失効済み・チェックサム不一致・形の崩れ・ストア失敗・送出の失敗。キー ID の有無の両方。
- 針: 平文の 7 形（`plaintext_scan`）、ハッシュの 4 形（生・16 進・base64・base64url）、乱数部の生バイト、ハッシュの先頭 16 バイト。形の崩れた提示値は提示した文字列そのものを針にし、外さない。8 バイト未満の針は失敗にする。
- 陽性対照: 面が空でなく欄のバイト列が走査に入ること、針を 1 件ずつ混ぜると種別が検知されること（13 件）、別のキーの針は検知しないこと（`AUDB-6`）。
- 数の一致: 照合の呼び出し・sink の受け取り・成功した発行と失効の記録の件数。

限界: 大文字の 16 進・10 進・圧縮・16 バイトに満たない値の一部・メモリは走査しない。組込み先の sink の保存先・ログは対象外。
残り（決めるのは人）: TOTP・コードの走査は `TASK-762`〜`764` 待ち。`AUDB-26`（巻き戻しの後の失敗の監査）はこの段で主張しない。合格は `AMTH-22` を確定にしない（`ACPT-7`・`CG-2`）。

# TASK-768 3/6: 認証結果の型の分離

`AMTH-23` のうち型の分離だけを扱う（〔モック〕。`AMTH-23` を満たしたことにも確定にもしない。`ACPT-7`・`CG-2`）。

- 型の対応: 照合の受理の結果は `ApiKeyPrincipal`（仮称。`crates/core/src/api_key/principal.rs`、crate の中だけ）。人の本人の結果（`AuthenticatedSession`）とは独立した型で、共通の列挙子にしない。
- 作り方: 受理した `ApiKeyRecord` から `from_accepted` だけ。呼び出しは `verify_api_key_recorded` の受理の分岐の 1 か所。`verify_api_key`（低い層）は `ApiKeyRecord` を返すまま。
- 読み取り: `key_id`・`scope`・`is_owned_by`。持ち主の `PrincipalId` を返す `owner` は置かない。`&PrincipalId` を受ける人の操作へ渡せてしまうため。
- `Debug` は固定の文字列（`AAUD-42`・`SECR-23`）。監査の欄と回数は変えない（`AMTH-22`）。
- 縛った変換（`assert_not_impl!`。`principal_tests`）: `ApiKeyPrincipal` から `AuthenticatedSession`・`PrincipalId`・`SessionId`・`ActorId` への `Into`、`AsRef<PrincipalId>`、`Borrow`、`Deref`。逆向きの `AuthenticatedSession`・`PrincipalId`・`ApiKeyRecord` からの `Into`。`Clone`・`Default`・`PartialEq`・`Display`。
- 陽性対照: `assert_not_impl!(ApiKeyPrincipal: fmt::Debug)` を一時的に足すとコンパイルが落ちることを確かめ、消した。

限界: `assert_not_impl!` は列挙した trait だけを縛る。新しい読み取りを足す変更はレビューで見る。公開 API は変えない。
残り（決めるのは人）: 名前・置き場（仮称 `Principal::ApiKey` とのずれ。`LIB-15`）。持ち主の識別子の組込み先への渡し方（`Q-2026-10-30-17`）。scope の検査（`TASK-767`）。発行・失効の条件（4/6・5/6）。契約テスト（6/6）。

# TASK-768 4/6: 発行・失効の門

`AMTH-24` のうち「発行・失効には有効な本人のセッションと最近の認証が要る」を扱う（〔モック〕。`AMTH-24` を満たしたことにも確定にもしない。`ACPT-7`・`CG-2`）。組込み先の認可（`HOST-14`・`HOST-15`）は 5/6。

- 判定の順序: セッションの有効性とスコープ（`resolve_session`）→〔5/6 で認可を挟む〕→ 最近の認証の窓（`check_recent_auth`）→ 副作用（乱数・保存）。門が通るまで `Rng`・`ApiKeyStore` を呼ばない。
- 本人性の証拠: 提示されたセッションと `SessionStore` の 2 つの読み取りだけ。呼び出し側が作った `AuthenticatedSession`・`ApiKeyPrincipal` は受けない（`AMTH-23`）。持ち主はセッションの本人から取り、引数では受けない。結果はキャッシュしない（`SESS-9`）。
- スコープ: `Standard` だけ通す。未保存と復旧セッションは拒否（`LIFE-29`）。列挙子を全部書き、wildcard を使わない。
- 窓: `auth_time` からの経過で測り、経過 = 窓は拒否（`SESS-13`・`SESS-39`）。未設定・0・桁あふれ・未来の `auth_time` も拒否。窓の上限（緩める側）は判定しない。
- 外向き: 全ての拒否（門・乱数・不正な期限・保存）で `ApiKeyOperationRejected` の 1 種類。作る道は `OpFailure::fold` だけで、`PartialEq`・`Hash`・変換・`source` を持たない（`THRT-25`）。記録の失敗で外向きの結果を変えない（`HOST-12`）。
- 理由コード（監査にだけ。`ALL` は 11 件）: 新規は `session_invalid`・`reauth_required`・`window_invalid`・`invalid_expiry`。ストアの誤りは `store_failure`。他の本人のキーの失効は `not_applicable`（`SESS-29`）。
- 試験: `session_gate_tests`（門の境界）・`flow_tests`（13 の拒否の形で副作用 0・事象 1 件、陽性対照、他の本人、乱数・保存・期限の失敗、sink の失敗）・`audit_secrecy_tests`（門の事象を走査の面に追加）。
- 変異の検知（`AUDB-6`）: 窓の判定を `>` にする、スコープの拒否を外す、の 2 つを一時的に入れ、試験が落ちることを確かめて戻した。

限界: 門の判定と保存の間にセッションが失効する隙間（TOCTOU）がある。保存の契約はセッションに結び付かない。応答時間の差は測っていない。公開 API は変えない。
残り（決めるのは人）:
- 受け入れ条件の「外向きは 1 種類」と、`SESS-45`・`TASK-236` の「再認証を促す専用のエラー」が食い違う。この段は 1 種類に揃え、`reauth_required` は監査にだけ残した。
- 窓 W の値・出所・上限と、共通の関門への置き換え（`TASK-236`・`TASK-237`。着手の前に伺う）。
- 名前・置き場・公開するか（`LIB-15`）。
- 自分のキーの失効にも最近の認証を要するのは `AMTH-24` の前提どおりだが、漏えい時に速く失効させる妨げになり得る。要求値は緩めず、人の確認事項として残す。
- 組込み先の認可と、本人による自分のキーの失効の例外は 5/6。契約テストと全体の確認は 6/6。

# TASK-768 5/6: 組込み先の認可

発行と他の本人のキーの失効に組込み先の認可（`HostAuthorizer`。`HOST-14`・`HOST-15`）を挟む。名前・形は全て〔提案〕で人の確認待ち（`ACPT-7`・`LIB-15`）。

- 順序: 発行・他の本人のキーの失効は セッション → 認可 → 窓 → 副作用。actor をセッションの本人から作るため認可の前にセッションが要る。自分のキーの失効は セッション → 窓 → 保存で、認可を呼ばない（`AMTH-24` の例外）。
- 型での塞ぎ方: 乱数・保存の段は `&HostAuthorized<'_>` を引数に要る関数（`issue_after_authorization`・`revoke_after_authorization`）だけが持ち、印の操作が期待と違えば拒否する。自分のキーの失効は持ち主を常にセッションの本人にし、他の本人のキーは保存の持ち主の束縛が拒否する（`SESS-29`）。自分か他人かを引き当てで判定しない（TOCTOU を増やさない）。
- 操作: `AdminAction::RevokeApiKey` を足した（`non_exhaustive` の列挙への追加）。人の承認を要する操作には数えない（`HOST-16`）。
- 写像（〔提案〕）: actor・resource は本人の `PrincipalId` のバイト列を base64url（パディングなし。既存の符号化）にした文字列。発行の resource は持ち主（キーの ID は門の後で作るため使えない）、他の本人のキーの失効の resource は対象の持ち主。写像の失敗は拒否。
- 拒否の分類: `GateRefusal::HostDenied` を足し、理由コードは `host_denied`・`host_unavailable`・`host_timeout`・`host_failed`（`ApiKeyReason::ALL` は 15 件。4/6 の節の 11 件は記録した時点の数）。外向きは 1 種類のまま（`THRT-25`・`HOST-15`）。応答なしの間は副作用も記録も 0 件で、期限は組込み先が持つ。
- 試験: `flow_tests` の `amth24_*`・`host15_*`・`sess29_*`（認可の 4 種の失敗で副作用 0・事象 1 件、応答なしで `Pending`・副作用 0、順序、陽性対照と引数、自分のキーの失効は認可の結果によらず通る、他の本人のキーの失効の成否と持ち主違い、写像の単射）。操作の列挙を持つ `host_authorizer` の試験・統合試験は 5 操作に更新した。
- 変異の検知（`AUDB-6`）: 認可の `Deny` を許可として扱う、他の本人のキーの失効で認可の拒否を無視する、の 2 つを一時的に入れ、試験が落ちることを確かめて戻した。

限界: 認可の後に権限が外れる隙間と、門の判定と保存の間の TOCTOU は残る。応答時間の差は測っていない。〔モック〕の合格で `AMTH-24`・`HOST-14` を満たしたことにしない。
残り（決めるのは人）:
- `RevokeApiKey` の追加、写像（base64url）、resource を持ち主にする選択（キーの ID にする案もある）、名前・置き場・公開するか（`LIB-15`）。
- 他の本人のキーを失効した操作者を保存の記録に残すか（今は持ち主とキーの ID だけ）。
- 4/6 から持ち越し: 外向き 1 種類と `SESS-45`・`TASK-236` の食い違い、窓 W の値・出所・上限、自分のキーの失効にも最近の認証を要すること。
- 契約テストと全体の確認は 6/6。

# TASK-768 6/6: 契約テストと全体の確認

〔モック〕。`AMTH-22`〜`AMTH-24` を満たしたことにも確定にもしない（`ACPT-7`・`CG-2`）。名前は全て仮称（`LIB-15`）。

## 段ごとの対応

| 段 | Issue | PR | 主な試験の module |
| --- | --- | --- | --- |
| 1/6 監査の項目 | #5674 | #6983 | `audit_tests` |
| 2/6 監査の走査 | #5675 | #6984 | `audit_secrecy_tests` |
| 3/6 認証結果の型 | #5676 | #6986 | `principal_tests` |
| 4/6 発行・失効の門 | #5677 | #6988 | `session_gate_tests`・`flow_tests` |
| 5/6 組込み先の認可 | #5678 | #6990 | `flow_tests` |
| 6/6 契約テスト | #5679 | この PR | `flow_contract_tests` |

## 契約テスト

置き場は `crates/core/src/api_key/flow_contract_tests.rs`（`#[cfg(test)]` だけ。本番コード・可視性・依存は変えない）。入口（発行・自分のキーの失効・他の本人のキーの失効）を試験専用の `FlowUnderTest` で抽象化し、参照の実装は本物の関数を呼ぶ。照合は `verify_api_key_recorded` を直接呼ぶ。流した ID の列が表（`CASES`）と一致しなければ失敗にする（`AUDB-6`）。

| ケース | 見る観点 |
| --- | --- |
| `AMTH-24/issue-refused-no-side-effects` | セッションなし・窓の外・窓の端・認可の拒否と誤り 4 種で、乱数・ハッシュ・保存・本人の一覧が 0、事象ちょうど 1 件、外向きは 1 種類 |
| `AMTH-24/admin-revoke-refused-key-still-works` | 同じ拒否で他の本人のキーの失効が効かず、照合がまだ受理される |
| `AMTH-24/own-revoke-does-not-ask-host` | 自分のキーの失効は認可の結果によらず認可を 0 回呼んで成立。拒否時はキーが生きる。他の本人のキーは自分の失効では消せない（`SESS-29`） |
| `AMTH-24/admin-revoke-allowed` | 認可が許可なら失効が成立し、認可への要求が操作・持ち主と一致する |
| `AMTH-24/issue-allowed` | 窓の内で発行が成立し、照合で受理され、認可への要求が一致する |
| `AMTH-23/verify-yields-api-key-principal` | 受理の結果が `ApiKeyPrincipal`で、持ち主・キーの ID が一致する |
| `AMTH-23/verify-touches-no-session` | 照合の前後でセッションの口の呼び出しが変わらない |
| `AMTH-22/records-match-operations` | 通しの流れで、照合・失敗の数と sink の事象の数、成功した失効の数と保存の記録の数が一致する |
| `AMTH-22/failure-reasons-present` | 失敗の事象は全て既知の理由コード（形 `[a-z][a-z0-9_]*`）を持ち、受理の事象は持たない |
| `AMTH-22/no-secret-in-outputs` | 通しで発行した全キーの平文の 7 形とハッシュの 4 形が、sink の事象・外向きの拒否に 0 件。保存先には平文が 0 件。針を混ぜると検知される |

変異（試験の中だけ。`DPOL-31`）と期待の違反: 認可の結果の無視・窓の拡大 → 拒否が成功する。失敗の二重記録・未記録 → 事象の数の不一致。自分のキーの失効で認可を問う → 認可の呼び出し。`Flaw::RevokeAnyOwner` → 他の本人のキーの失効。`Flaw::RecordOnReject` → 記録の数の不一致。`Flaw::RevokeIgnored` はこの層では検知できない（照合が `is_revoked` を独立に確かめる多層のため。保存の契約が検知する）ので対象から外し、期待は緩めていない。

流し方: `cargo test -p fandhe-auth-core --lib --locked api_key`（`make test` に入る）。

## 結果（2026-12-17）

基準は `origin/main` の `84571371`、spec の pin は `287e549`、`cargo 1.100.0`・`rustc 1.100.0`。出力の全文は載せない。

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked api_key` | 0 | 115 passed・0 failed（`flow_contract_tests` は 8 件） |
| `make build` | 0 | 警告 0 |
| `make test` | 0 | 合計 3210 passed・0 failed・177 ignored（全 test result の和） |
| `make lint` | 0 | fmt・clippy・crate-deps・no-vendored・lib-deps が通る |
| `make check` | 0 | 各走査 0 件 |
| `make api-diff` | 2 | `cargo-semver-checks` が無く未検証（合格と書かない）。本番コードと公開 API は変えていない |

## 受け入れ条件との対応

契約テストがある → 「契約テスト」の節。`cargo test` が通る → 結果の表の 1・3 行目。結果の出力を記録している → 結果の表。

## 限界・残り（決めるのは人）

- 限界: プロセス内のモックだけ。PostgreSQL・別プロセス・応答時間の差・TOCTOU は未測定。`AUDB-26` は主張しない。走査は大文字の 16 進・10 進・圧縮・値の一部・メモリ・組込み先の保存先を見ない。
- 持ち越し（1/6〜5/6）: 本人の内部 ID を `AuthEvent` に置く形（`AAUD-42`）、照合の成功の置き場（`AMTH-20`）、キーの内部 ID を渡す範囲、外向き 1 種類と `SESS-45`・`TASK-236` の食い違い、窓 W の値・出所・上限（`TASK-236`・`TASK-237`）、自分のキーの失効にも最近の認証を要する点、`RevokeApiKey` の追加・写像・resource の選択、失効した操作者を記録に残すか、名前・置き場・公開（`LIB-15`）、持ち主の渡し方（`Q-2026-10-30-17`）、scope の検査（`TASK-767`・`AMTH-19`）。
- 追跡先: `crates/core/src/auth_event_sink.rs` の `TODO(TASK-768)` は 3 か所で、`TASK-762`〜`764`（`hold:boundary`）を待つ。TASK-768 の子が全て閉じた後の付け替えか起票は人が判断する。この PR ではコメントを直さない。
- セキュリティ監査: この段の記録の時点では `security-auditor` は未実施。AI の合格を安全の確定として扱わない（`CG-2`。人のレビューは `TASK-83`）。
- 合格は〔モック〕で、`AMTH-22`〜`AMTH-24` は検討中のまま。

## 判定（人が記入。AI は埋めない）

契約テストの扱い: 未記入。結果の扱い: 未記入。残り（`TODO` の追跡先を含む）の扱い: 未記入。親 #5673 の成果物が spec とそろっているか: 未記入。
