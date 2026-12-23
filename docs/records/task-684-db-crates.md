# TASK-684 認証 DB の層の crate の分け方の記録

`TASK-684`（親 Issue #1055）の記録の置き場。根拠は `DPOL-37`・`DPOL-38`（認証 DB の層の分け方）と `LIB-14`（crate の段階）。
1/8（Issue #1056）の節を埋め、後続の段は各 Issue で節を足す。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。`LIB-15` の判定の記録にも、置き場の移し替えの確認（`D-2026-12-03-20` の (4)(c)(i)）の記録にも当たらない。
spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/8 crate の分け方と名前の案の照合（#1056）

### 1. 目的と範囲

- 今の workspace の crate の分け方と名前が、`DPOL-38`（2026-11-04 改訂後）・`LIB-14` の本体側の範囲とどう対応するかを記録する。
- 範囲は 2026-12-22 の利用者の決定（`D-2026-12-22-5` の (3)(c)、#1055 のコメント）で本体の分だけに絞った形に従う。
- Issue の元の受け入れ条件（`backend` の中の `fandhe-auth-db` という形。`DPOL-36`）は、`DPOL-36` が `DPOL-37`・`DPOL-38` へ置き換え済みで、
  読み替えにより評価の対象にしない。
- 範囲外: 1 つの PR に収まる例（#1057）、契約 trait の crate の依存（#1058）、契約テストの依存と `Ops` を公開する条件の確かめ
  （#1059。後者は `D-2026-12-22-8` の (3)(b)）。

### 2. 基準

- 実行時の base: `origin/main` の `6f978104`。
- spec の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`（`docs/spec`）。`D-2026-12-22-5`・`D-2026-12-22-8` はこの pin に無く、
  読んだのは spec の main（`e28b49f`）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方

`grep` 系の終了コード 1 は該当 0 件を指す。

| 順 | 対象 | コマンド | 終了コード |
|---|---|---|---|
| 1 | メンバー | `cargo metadata --no-deps --format-version 1 --locked`、ルート `Cargo.toml` の `members`、`ls crates` | 0 |
| 2 | 置かない名前 | 名前ごとの `grep -c '"crates/<名前>"' Cargo.toml`、`ls crates \| grep -cx '<名前>'`、`grep -c '^name = "fandhe-auth-<名前>"' Cargo.lock` | 件数 0（`grep -c` は 1） |
| 3 | trait の所在 | `git grep -nE '^\s*(pub(\([a-z]+\))? )?(unsafe )?trait '` を `crates/core/src/db_contract*`・core のその外・`crates/db-tests/src`・`crates/adapter-pg/src` に分けて実行 | 0（`adapter-pg/src` は 1） |
| 4 | `Ops` の manifest のキー・値 | `git grep -niE '(^\|[^a-z])ops([^a-z]\|$)' -- Cargo.toml 'crates/*/Cargo.toml'` | 1 |
| 5 | `Ops` の宣言名 | `git grep -nP '\b(trait\|struct\|enum\|type\|mod)\s+[A-Za-z0-9_]*(Ops\|_ops)' -- 'crates/*/src/*'` | 0（該当 1 件） |
| 5b | `Ops` の宣言名（完全一致と小文字の module） | `git grep -nP '\b(trait\|struct\|enum\|type\|mod)\s+Ops\b\|\bmod\s+ops\b' -- 'crates/*/src/*'` | 1 |
| 6 | git の依存 | `git grep -nE 'git *= *"' -- '*.toml'` | 0（`deny.toml` の `unknown-git` の行だけ） |
| 7 | 依存の取得元 | `grep '^source' Cargo.lock \| sort \| uniq -c`、`.gitmodules` の読み取り | 0 |
| 8 | 組織の repo の名前 | `gh repo list <組織> --limit 1000 --json name` を `fandhe-auth-db` で始まる件数に絞る | 0 |
| 9 | 依存の向き | `make crate-deps` | 0（14 members・許可表 14 行・publish 14 件） |
| 10 | DB 契約の走査 | `make db-contract` | 0（G1・G2・G3 は 0、走査の誤り 0） |
| 11 | 書き込みの操作の走査 | `cargo test --locked -p fandhe-auth-core --test db_contract_write_ops` | 0（10 passed） |

### 4. 名前の案との対応

workspace のメンバーは 14 件（`adapter-pg`・`backend`・`client`・`console-stub`・`core`・`db-tests`・`e2e-harness`・`it-harness`・
`load-harness`・`minimal-host`・`plugin-oidc`・`rp-stub`・`secret`・`trial-deps`）。3 通りの測り方で同じ集合だった。

| `DPOL-38` の名前 | 今の所在 | members・`crates/` 直下・`Cargo.lock` の件数 | 担当 |
|---|---|---|---|
| `fandhe-auth-db-contract` | 独立の crate は無い。契約 trait は `fandhe-auth-core` の `db_contract` module | 0・0・0 | 本体。独立させるかはここで決めない（`LIB-15` の判定が要る） |
| `fandhe-auth-db-tests` | `crates/db-tests`（独立の crate） | 1・1・1 | 本体 |
| `fandhe-auth-db-pg` | 無い | 0・0・0 | 組込み先（`LIB-14`） |
| `fandhe-auth-db-fandhe` | 無い | 0・0・0 | 組込み先（`LIB-14`） |
| `fandhe-auth-db-migrate` | 無い | 0・0・0 | 組込み先（`LIB-14`） |

`server` も 0・0・0。

`Ops`（`DPOL-38` の運用・検査用の口）の名前による照合は次のとおり。

- ルートと各 crate の `Cargo.toml`（package 名・feature・依存のキーを含む）の、区切られた語としての `ops`: 0 件。
- `crates/*/src` の宣言名: `Ops` を含むものは 1 件（`crates/core/src/host_authorizer/reinvite_entry.rs` の `pub(crate) struct OpsAttestInput`）。
  運用コマンドの再招待の attest の入力の型（`HAPR-8`）で、`DPOL-38` の `Ops`（全表の読み取りなど）とは別物と読める（Claude の読み）。
  同ファイルの試験の中の `Entry::Ops` も入口の種類の列挙子で、同じく別物。
- 独立した `Ops` の crate・feature は 0 件。

既存の検査 R3（`crates/core/tests/db_contract_write_ops.rs`）が見る範囲は、core の `src/db_contract.rs` と `src/db_contract/*.rs` の
操作名・宣言名と、core・db-tests の `Cargo.toml` のキー・節ヘッダ名。上の `OpsAttestInput` はこの範囲の外にある。

### 5. 契約 trait と契約テストの所在

契約テストは独立の crate `fandhe-auth-db-tests` にあり、通常の依存に `fandhe-auth-core` を持つ。`db-tests` に依存する workspace の crate は
`adapter-pg`（試験の依存）だけ。

#### core の `db_contract`（`pub trait` 21 件）

module の doc の区分では、領域の trait 20 と `AuditCopyReconciler`（受け口。この区分は人の確認待ち）。

| ファイル | trait |
|---|---|
| `audit.rs` | `AuditStore` |
| `audit_copy.rs` | `AuditCopyReconciler` |
| `auth_code.rs` | `AuthCodeStore` |
| `credential.rs` | `CredentialStore` |
| `device_request.rs` | `DeviceRequestStore` |
| `enrollment.rs` | `EnrollmentStore` |
| `external.rs` | `ExternalStore` |
| `identity_link.rs` | `IdentityLinkStore` |
| `invitation.rs` | `InvitationStore` |
| `issuance.rs` | `IssuanceStore` |
| `pairwise_id.rs` | `PairwiseIdStore` |
| `pending_authz.rs` | `PendingAuthzStore` |
| `principal.rs` | `PrincipalStore` |
| `rate_limit.rs` | `RateLimitStore` |
| `recovery_code.rs` | `RecoveryCodeStore` |
| `recovery_flow.rs` | `RecoveryFlowStore` |
| `revocation.rs` | `RevocationStore` |
| `session.rs` | `SessionStore` |
| `signing_key.rs` | `SigningKeyStore` |
| `token.rs` | `TokenStore` |
| `webauthn_state.rs` | `WebauthnStateStore` |

#### core の `db_contract` の外の trait（試験の中の宣言を除く 35 件）

試験の中の宣言（パスに `test` を含むファイルと `AmbiguousIfImpl`）23 件は除いた。契約 trait に当たるかの分類は人に委ねる。

- `pub` 9 件: `AuthEventSink`・`Sealed`・`RefusedOutcome`・`ConnectionLookup`・`HostAuthorizer`・`OutboundHttp`・`Rng`・`SecretProvider`・`Markup`
- `pub(crate)` 26 件: `SidMacPort`・`SubMacPort`・`ApiKeyStore`・`DbTimeSource`・`NonceKeyProvider`・`PublicUrlResolver`・`ReplayStore`・`Es256VerifyPort`・`Sha256Port`・`Es256SignPort`・`BrowserBindingPort`・`ConnectionStatusLookup`・`StateKeyPort`・`FlowStateStore`・`NonceDigestPort`・`CodeVerifierCipherPort`・`CodeExchangePort`・`AdminOperationEffect`・`InviteLookup`・`RegistrationStateLookup`・`Rs256VerifyPort`・`LowEntropyMacPort`・`Clock`・`Rs256SignPort`・`AuthStatusObserver`・`StatusSource`

このうち名前が `Store` で終わるのは `ApiKeyStore`（`api_key/store.rs`）・`ReplayStore`（`dpop/replay.rs`）・
`FlowStateStore`（`external_login/flow_store.rs`）の 3 件で、いずれも `pub(crate)`。

#### `crates/db-tests/src` の trait（60 件。`pub` 57・その他 3）

契約テストを流す側が実装する試験の口などがある。契約 trait に当たるかの分類は人に委ねる。

| ファイル（`src/` から） | trait |
|---|---|
| `contract/audit.rs` | `AuditReadBack`・`AuditTamperProbe`・`AuditBusinessUnit`・`AuditBusinessReadBack` |
| `contract/auth_code.rs` | `AuthCodeIssuedReadBack`・`AuthCodePausedExchange` |
| `contract/auth_code/injection.rs` | `AuthCodeInterruptedExchange`・`AuthCodeRecordReadBack` |
| `contract/credential/lifecycle.rs` | `CredentialLifecycleSeed`・`CredentialLifecycleWriteWatch` |
| `contract/enrollment.rs` | `EnrollmentSeed` |
| `contract/enrollment/grant.rs` | `FirstPasskeyGrantReadBack`・`FirstPasskeyGrantConditionSeed`・`FirstPasskeyGrantRestoreRevocation`・`GrantStore` |
| `contract/enrollment/grant/injection.rs` | `FirstPasskeyGrantInterrupted` |
| `contract/identity_link/boundary.rs` | `IdentityLinkInterrupted`・`IdentityLinkReadBack` |
| `contract/identity_link/unlink.rs` | `IdentityLinkConditionSeed` |
| `contract/invitation.rs` | `InvitationSeed`・`InvitationContactSeed`・`InvitationInterruptedRedeem`・`InvitationReadBack`・`ReinvitationSeed` |
| `contract/issuance.rs` | `IssuanceStopSeed` |
| `contract/principal.rs` | `PrincipalSeed`・`PrincipalContactProbe` |
| `contract/recovery_code.rs` | `RecoveryCodeSeed`・`RecoveryCodeDelayedConsume` |
| `contract/recovery_flow.rs` | `RecoveryFlowSeed`・`RecoveryFlowInterruptedComplete`・`RecoveryFlowReadBack` |
| `contract/recovery_flow/start.rs` | `RecoveryFlowInterruptedStart` |
| `contract/revocation.rs` | `OutboxNoticeSeed` |
| `contract/revocation/credential_delete.rs` | `CredentialDeleteReadBack`・`Stores`（非公開） |
| `contract/revocation/notice.rs` | `RevocationNoticeSeed`・`RevocationInterruptedRevoke`・`RevocationNoticeReadBack` |
| `contract/revocation/principal_injection.rs` | `PrincipalInterruptedRevoke`・`Stores`（pub(super)） |
| `contract/revocation/principal_notice.rs` | `PrincipalNoticeSeed`・`PrincipalNoticeReadBack`・`Stores`（非公開） |
| `contract/revocation/principal_scope.rs` | `PrincipalScopeSeed`・`PrincipalScopeReadBack` |
| `contract/session.rs` | `SessionSeed`・`SessionLineageSeed` |
| `contract/session/authenticate.rs` | `SessionPresentedSeed` |
| `contract/session/race.rs` | `SessionExpirySeed`・`SessionPausedTouch` |
| `contract/session/times.rs` | `SessionValueHashSource` |
| `contract/token.rs` | `RefreshInterruptedRotate`・`RefreshSeed`・`RefreshReuseReadBack` |
| `contract/token/agent_reuse.rs` | `AgentLineageSeed`・`AgentReuseReadBack` |
| `contract/token/agent_reuse/injection.rs` | `AgentReuseInterrupted` |
| `contract/token/session_validity.rs` | `SessionOwnedRefreshSeed` |
| `contract/type_roundtrip.rs` | `TypeRoundTrip` |

`crates/adapter-pg/src` の trait の宣言は 0 件。

### 6. `adapter-pg` の区分

- `.claude/rules/coding-rust.md` の「workspace と crate」の表の区分は「試験専用」。`fandhe-auth-adapter-pg`（`crates/adapter-pg`）は
  PostgreSQL の参照実装で、本番の DB 実装・migration ではない。名前は仮称。
- `publish = false` を `Cargo.toml` に直接書いている。
- 本番の crate からの依存は無い（依存の指定は自身の試験の依存だけ。`make crate-deps` は終了コード 0）。
- 置き場の根拠は #714 のコメントの記録（ルート `Cargo.toml` の注記による。承認は確かめていない）。許可表の行は人の確認待ち。
- 区分は `DPOL-38` の `fandhe-auth-db-pg` とは別で、その代わりとは書かない。

### 7. 独立 repo の数

DB の層の独立 repo は 0 個（下の証拠の範囲で）。

- DB の層に当たる workspace の crate（`db-tests`・試験専用の `adapter-pg`）は、この repo の `crates/` にあり、依存の指定は `path`。
- git の依存の指定は 0 件（3 の手順 6 の該当は `deny.toml` の設定値だけ）。`Cargo.lock` の `source` は crates.io の registry だけ（194 件）。
- `.gitmodules` は `docs/spec`（仕様）だけ。
- 補助: 組織の repo のうち名前が `fandhe-auth-db` で始まるものは 0 件。

### 8. 判定の欄（人が記入）

| 照合 | 判定 | 記入者・日付 |
|---|---|---|
| 契約テストが独立の crate にあり、契約 trait が core の中にある | | |
| 組込み先の担当の crate と `Ops` がメンバーに 0 件（`adapter-pg` の区分を含む） | | |
| 独立 repo が 0 個 | | |

### 9. 限界

- `Ops` の照合は名前によるもので、別の名前で同じ働きをするものは見つけられない。マクロが生成する宣言も見ない。
- 試験の側には、保存の中身を読み出す補助（`crates/adapter-pg/tests/common/storage_dump*.rs`）と、名前に `ops` を含む試験ファイル
  （`crates/adapter-pg/tests/profile_ops_pg.rs`。追加した操作の試験）がある。`Ops` を公開する条件の確かめは #1059 で行う。
- trait の照合は行の先頭の宣言だけを見る。マクロが生成する trait は数えない。
- 組織の repo の一覧は、実行した権限で見える範囲に限る。
- 組込み先の実装は見ていない。

### 10. 残り

- `docs/interim/README.md` は契約 trait の置き場を未定とする記述を持ち、今の所在（core の `db_contract`）を書いていない。この段では直していない。
- `fandhe-auth-db-contract` を独立の crate にするかの `LIB-15` の判定（人）は未記録。
- spec の `TASK-684` の内容と推定工数の直しは未決（`D-2026-12-22-8` の (5)(a)）。

## 2/8 1 つの PR に収まる例の確かめ（#1057）

### 1. 目的と範囲

- Issue の読み替えの節（2026-12-22 の利用者の決定）に従い、契約 trait・契約テスト・試験専用の参照実装の変更が 1 つの PR に収まる例を、
  マージ済みの PR で示し、手順を記録する。組込み先の実装と呼び出し側は対象外。
- 「手順」は、例を確かめた手順（3）と、契約を変えるときの手順（5）の両方とした（Claude の読み）。

### 2. 基準

- 実行時の base: `origin/main` の `3e3f99f6`。`gh` 2.107.0。
- spec の pin: `e28b49f5`（`docs/spec`）。この節では spec の本文を読み直さず、1/8 と Issue の ID で引いた。

### 3. 確かめた手順

`<n>` は PR 番号、`<sha>` は squash のコミット。`gh` には `-R <この repo>` を付ける。

| 順 | 対象 | コマンド | 終了コード |
|---|---|---|---|
| 1 | マージの状態 | `gh pr view <n> --json state,baseRefName,mergedAt,mergeCommit,changedFiles` | 0 |
| 2 | main に含まれること | `git merge-base --is-ancestor <sha> origin/main` | 0 |
| 3 | ファイルの一覧 | `git show --name-only --format= <sha>` と `gh api repos/<この repo>/pulls/<n>/files --paginate --jq '.[].filename'` を並べ替えて `diff` | 0（差なし） |
| 4 | 前後の出現行数 | `git grep -c <名前> <sha>^ -- <パス>` と `<sha>`（ファイルごとの行数を合計） | 前は 1（該当なし）、後は 0 |
| 5 | CI | `gh pr view <n> --json statusCheckRollup` | 0 |
| 6 | 参照実装の有無 | `git grep -nE '^impl.* [A-Za-z]+Store for \|^impl.*AuditCopyReconciler for' origin/main -- crates/adapter-pg/src` | 0 |

### 4. 例

2 件とも base は `main` で `MERGED`。`ci-complete` と `make build + make test` は `SUCCESS`。

| 層（ファイル数） | #6906（`TASK-609` 3/8、`c54f40c8`） | #6874（`TASK-615` 3/6、`abb79447`） |
|---|---|---|
| 契約 trait（`crates/core/src/`） | 3 | 2 |
| core の試験 | 5 | 2 |
| 契約テスト（`crates/db-tests/src/`） | 2 | 1 |
| 偽の実装などの試験（`crates/db-tests/tests/`） | 2 | 3 |
| 参照実装（`crates/adapter-pg/src/`） | 2 | 1 |
| 参照実装の試験（`crates/adapter-pg/tests/`） | 2 | 3 |
| 記録（`docs/records/`） | 1 | 1 |
| 合計 | 17 | 13 |

- #6906 は新しい trait `PendingAuthzStore`（操作 4 つ）を足した例。`contract::pending_authz::cases()` を
  `crates/adapter-pg/tests/pending_authz_contract_pg.rs` が `PgPendingAuthzStore` に流す。
- #6874 は、既にある `IssuanceStore` に既定の実装の無いメソッド `issued_clients_of_principal` を足した破壊的変更の例。
  `contract::issuance::cases()` を `crates/adapter-pg/tests/issuance_contract_pg.rs` が流す。

| 出現行数（親のコミット → そのコミット） | `PendingAuthzStore`（#6906） | `issued_clients_of_principal`（#6874） |
|---|---|---|
| `crates/core/src/db_contract*` | 0 → 9 | 0 → 3 |
| `crates/db-tests/src` | 0 → 7 | 0 → 3 |
| `crates/adapter-pg/src` | 0 → 9 | 0 → 1 |
| `crates/adapter-pg/tests` | 0 → 2 | 0 → 5 |

### 5. 契約を変えるときの手順

例の 2 件と今の crate の構成から読める順の記録で、新しい規則や決定ではない（Claude の整理）。

1. `crates/core/src/db_contract/` の trait を変え、core の試験を合わせる。
2. `crates/db-tests/src/contract/` に契約のケースを足し、`crates/db-tests/tests/` の偽の実装と変異の試験を合わせる。
3. `crates/adapter-pg/src/` の参照実装を合わせ、`crates/adapter-pg/tests/` の `*_contract_pg.rs` で契約のケースを流す。
    参照実装が無い領域では、この段が無いことを PR に書く。
4. `make lint`・`make build`・`make test`・`make db-contract`・`API_BASELINE_REV=<基準の rev> make api-diff`（公開 API の差分検査）を流す。
    Docker のある環境では `make it-db` も流し、流していなければ未検証と書く。
    版が基準と同じ crate の破壊的変更は `api-diff` が終了コード 1 になる（`D-2026-12-17-2`・`D-2026-12-17-3`）。版を上げる変更は人のリリース PR に限る
    （`D-2026-12-17-4` の (3)(b)）。`D-2026-12-21-1` の例外は PR #7295 に限るので、破壊的変更を含むときは版の扱いを人に伺う。
5. 1〜3 を同じ PR に入れる。件名の破壊的変更の印は `.claude/rules/conventional-commits.md` の「破壊的変更」に従う。

3 つの crate は同じ workspace のメンバーで、依存の指定は `path`。参照実装のある trait に既定の実装の無いメソッドを足し、
実装側を直さなければ、workspace のビルドは通らないと読める（Claude の読み。この段では試していない）。

### 6. 判定の欄（人が記入）

| 照合 | 判定 | 記入者・日付 |
|---|---|---|
| 1 つの PR に収まる例がある | | |
| 手順の記録がある | | |

### 7. 限界と残り

- 例の 2 件の `*_contract_pg.rs` は、そのコミットで試験 1 件が `#[ignore]` 付き。流すのは `make it-db`（Docker 必須・CI 外）で、
  CI の `it-db-ci` は枠の試験だけを流す。CI の成功は、参照実装が契約のケースに合格した証拠にならない。
  #6874 の本文は `make it-db` を未検証とし、#6906 の本文には言及が無い。この段でも流していない（未検証）。
- 示したのは例で、全ての契約の変更が 1 つの PR に収まるという主張ではない。`crates/adapter-pg/src` を変えていないマージ済みの PR がある。
  - #7461・#7192 は core だけ、#6809 は core と `crates/db-tests/tests/` の 1 ファイル（ほかに規約の文書）。
  - #7163 は core と `db-tests`。対象の `IdentityLinkStore` には参照実装が無い。
- core の `db_contract` の `pub trait` 21 件のうち、手順 6 で実装が見つかったのは 17 件。無いのは `AuditCopyReconciler`・`ExternalStore`・
  `IdentityLinkStore`・`RateLimitStore`。行の先頭の `impl` だけを見る照合で、ほかの書き方やマクロは数えない。
- 参照実装は試験専用で、組込み先の実装の代わりにならない。組込み先の側は見ていない。
- 契約の変更を 1 つの PR に入れることを規約にするか、機械の検査を置くかは、この段では決めていない。
- `DPOL-37`・`DPOL-38` のステータスは変えない（`ACPT-7`・`CG-2`）。

## 3/8 契約 trait の crate の依存の確かめ（#1058）

### 1. 目的と範囲

- 契約 trait を置く crate が SQL・ロック・誤りコードを持たないことを、検査の結果で示す（`DPOL-37`。分け方は `DPOL-38`）。
- 対象は、Issue の読み替えの節（2026-12-22 の利用者の決定）に従い、契約 trait を今置いている `fandhe-auth-core`。
- 範囲外: 契約テストの依存と `Ops` を公開する条件（#1059）。

### 2. 基準

- 実行時の base: `origin/main` の `d564dfb9`。その後、コミットを `028f6926` の上に載せ直し、順 8〜10 を流した。
- spec の pin: `e28b49f5`（`docs/spec`）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方と結果

| 順 | コマンド | 終了コード | 出力の要点 |
|---|---|---|---|
| 1 | `scripts/check-db-contract.sh`（変更前） | 0 | W1・G1〜G3 が 0、約 9 秒 |
| 2 | `scripts/check-db-contract.sh`（群 C を足した後） | 0 | W1・W2・G1〜G3 が 0、走査の誤り 0。W2 の対象 428 ファイル。参考は X1=5・X2=13・X3=147。約 19 秒 |
| 3 | `make lib-deps` | 0 | 本体の crate の依存に禁止の crate が無い |
| 4 | `make core-deps` | 0 | core の依存の検査 |
| 5 | `cargo tree --locked -p fandhe-auth-core -e normal,build --target all --depth 1 --prefix none` | 0 | 直接の依存は `fandhe-auth-secret`・`psl`・`subtle` |
| 6 | `make check`・`make lint`・`make build` | 0 | 警告の行は `build` で 0 件 |
| 7 | `make test` | 0 | 成功 5313・失敗 0・無視 247。`store_error` の単体試験を含む |
| 8 | 載せ直した後の `scripts/check-db-contract.sh`・`make check`・`make lint`・`make build` | 0 | W1・W2・G1〜G3 が 0、`build` の警告の行は 0 件 |
| 9 | 載せ直した後の `make test` | 0 | 成功 5319・失敗 0・無視 247 |
| 10 | 載せ直した後の `make test-hooks` | 0 | 成功 4123・失敗 0 |

### 4. 見る点と検査の対応

| 見る点 | 検査 | この段の変更 |
|---|---|---|
| DB ドライバー・非同期ランタイムへの依存（推移を含む） | `make lib-deps`・`make core-deps`（`make lint` からも流れる） | なし（結果を引く） |
| trait の形（汎用 CRUD、SQL を指す引数名・型） | `make db-contract` の G1〜G3 | なし（結果を引く） |
| `StoreError`・`Rejection` の表示に DB の語が出ない | `crates/core/src/db_contract/store_error.rs` の単体試験（`make test`） | なし（結果を引く） |
| core のソースに SQL・ロック・SQLSTATE の直書きが無い | `make db-contract` の W2 | 足した |

W1 の範囲（`AUDB-81`）は広げず、規則の ID を W2 に分けた。W2 の語の一覧は W1 と同じものを使う。
引用符で囲んだ 5 文字のコードは `db_contract` の下だけを合否に入れる。外の 147 件は参考（X3）で、1 件ずつの分類は記録していない。

### 5. 陰性対照

`crates/core/src/db_contract/audit.rs` の末尾に `"SKIP LOCKED"` を含む定数を一時的に足すと、W2 が 1 件（`SKIP_LOCKED`）で
終了コード 1 になった。戻した後、`git status` に `audit.rs` の差が無いことを確かめた。
違反・合格・検査不能の見本は、script の自己試験が毎回流す。

### 6. 判定の欄（人が記入）

| 照合 | 判定 | 記入者・日付 |
|---|---|---|
| 契約 trait の crate が SQL・ロック・誤りコードを持たない | | |
| 依存の検査で確かめている | | |

### 7. 限界と残り

- W2 は発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。行をまたぐ語、`concat!`・マクロ・連結、小文字の SQL、
  引用符の無いコード、一覧に無いロックの語、`db_contract` の外のコードの直書きは見えない。
- W2 の範囲と語の一覧は Claude の案で、人の確認は未実施。
- 残り: #1059。`DPOL-37`・`DPOL-38` のステータスは変えない（`ACPT-7`・`CG-2`）。
