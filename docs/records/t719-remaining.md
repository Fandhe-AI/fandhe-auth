# TASK-719 (3/6) 運用の移管後も本体の repo に残るものの一覧（#5244）

入口は TASK-719 の 1/6・2/6 の記録。根拠は `LIB-18`（`TASK-719`。親は #5241）。

## 1. 目的・範囲・基準

- 認証の運用が組込み先へ移った後も本体の repo に残るもの（CI・契約テスト・観測の契約）を一覧にする。
- 分け方と対応づけは、断りが無い限り Claude の読みで、決定ではない。`LIB-18` は検討中のままで、判定は人が行う（`ACPT-7`・`CG-2`）。
- 一覧は「今この repo にあるもの」を示す。期待の「削除されない」や `LIB-18` を満たしたことは示さない。
- 基準: この repo の `b85ab433`、spec の pin `09d2bfa`、2026-12-24（UTC）。
- 運用の実装を探す走査（4/6 #5245）、人に渡す材料（5/6 #5246）、人の記録（6/6 #5247）はこの文書の範囲外。

## 2. `LIB-18` との対応

| `LIB-18` の部分 | 残るもの | 今の状態 | 足りないもの | 追う TASK |
| --- | --- | --- | --- | --- |
| (1) 依存の監査 | 3 章の `deps-audit`・`scheduled.yml`・`lint` の中の依存の検査 | この段で手元でも流した（7 章） | 定期の監査の結果はマージを止めない | `TASK-680`・`TASK-681` |
| (2) 互換性検査（`LIB-8`） | 3 章の `api-diff` と手元の検査 | CI は cargo-semver-checks だけ | 署名の変化の補完は CI に無い。未結線の検査がある | `TASK-717` |
| (3) 契約テスト（`LIB-11`・`LIB-12`） | 4 章 | 一部は CI で流れる | `LIB-12` の 3 種類がそろって外から流せる形ではない。`crates/core` の中だけのストレージ契約・ポート契約は外から流せない（4 章） | `TASK-718`・`TASK-743` |
| 本体の repo だけで流せる | 上の 3 つ | 7 章の範囲で流れた | 7 章の未検証 | - |
| 運用を外へ移しても削除されない | 上の 3 つ | 今は repo にある | 将来の削除が無いことは一覧では示せない | - |

本番のバイナリの依存監査は組込み先が実行し、本体の禁止の依存を下限として含める（`LIB-18`）。

## 3. 一覧 (A) CI

`ci-complete` の `needs` に入るかを示す。どの check がマージを止めるかは ruleset の登録で決まる。
登録との照合は `docs/records/` の TASK-6 の必須チェックの記録（記録した時点の値）を見る。この段では ruleset を読み直していない。

### `.github/workflows/ci.yml`（`needs` は 10 件）

| ジョブ | 入口 | `LIB-18` の区分 | 本体の行の ID | 追う TASK |
| --- | --- | --- | --- | --- |
| `build-test` | `make build`・`make test`・`make scan-report` | (3)（4 章の `make test` で流れる分） | `LIB-11`・`LIB-13` | `TASK-6`・`TASK-718` |
| `lint` | `make lint`・`make rsa-absent` | (1) の一部（禁止の依存） | `LIB-2`・`DPOL-13`・`DPOL-18` | `TASK-6`・`TASK-714` |
| `deps-audit` | `make audit-fetch`・`make audit-run` | (1) | `DPOL-33`・`DPOL-34` | `TASK-679`・`TASK-680` |
| `api-diff` | `make api-diff`（`API_DIFF_SEMVER_ONLY=1`） | (2) | `LIB-8` | `TASK-717` |
| `check` | `make check` | 名指しの外（走査の一部は本体の行を持つ） | `LIB-21` ほか | `TASK-6`・`TASK-715` |
| `it-db-ci` | `make it-db-ci` | 名指しの外（枠の試験 `db_job_frame` だけ。契約テストは流さない） | - | `TASK-6` |
| `test-hooks`・`test-hooks-macos`・`test-hooks-bash32` | `make test-hooks` ほか | 名指しの外（macOS の 2 件は PR で skip） | - | `TASK-6` |
| `secret-scan` | `scripts/secret-scan-ci.sh` | 名指しの外 | - | `TASK-6` |

`deps-audit` の表示名は「tool install only」を含むが、step は上の 2 つの make を流している。

### `ci-complete` の外

| workflow | 内容 | `LIB-18` の区分 |
| --- | --- | --- |
| `scheduled.yml` | 依存の監査の定期実行と通知。`needs` に入らない | (1)（`DPOL-35`。本体に残る部分と外へ移る部分がある。6 章） |
| `pr-title.yml`・`ai-review.yml`・`main-red-notify.yml`・`update-external.yml` | PR 件名・AI レビュー・main の失敗の通知・外部取得物の更新 | 名指しの外 |

### 手元だけの検査（CI・`make check` に未結線）

| 入口 | 区分 | 行の ID | 追う TASK |
| --- | --- | --- | --- |
| `make deprecation` | (2) | `LIB-9` | `TASK-717` |
| `make non-exhaustive` | (2) | `LIB-22` | `TASK-717` |
| `make lib-api` | (2) | `LIB-1`・`LIB-3` | `TASK-717` |
| `make method-add` | (2)・(3) にまたがる | TASK-717 の追補の記録の M0〜M4 | `TASK-717`・`TASK-718` |

この 4 つの今の合否はこの段で流していない（直近の記録は TASK-717 のまとめ）。

### 組込み先の repo・環境に頼らないこと（読み取り）

- `ci.yml` に `secrets.` の参照と submodule の取得は無い。`REPOSITORY` の値はこの repo 自身（`github.repository`）。
- `secrets.` の参照は `update-external.yml` だけ。`main-red-notify.yml`・`pr-title.yml`・`scheduled.yml` は `github.token` を使う。
- `ai-review.yml`・`main-red-notify.yml`・`update-external.yml` は同じ組織の共有の action・workflow を使う。`ci.yml` の外の話。
- `Cargo.lock` に git の取得元と `fandhe-backend`・`fandhe-db`・`fandhe-frontend` の名前は無い。

## 4. 一覧 (B) 契約テスト

workspace の `publish` は `false`。組込み先が契約テストを取得する形は未定で（TASK-718 の提供形の記録。
答えの記録は `t718-items.md`）、下の「外から」は「crate の公開の口があるか」までを指し、取得できるとは言わない。

| 種類 | 置き場 | CI で流れるか | 組込み先が外から流せるか | 行の ID | 追う TASK |
| --- | --- | --- | --- | --- | --- |
| ストレージ契約 | `crates/db-tests`（`contract`・`runner::run_cases`） | `make test`（偽の実装・変異・メモリ実装） | 公開のケース表はある。表ごとに要る準備の trait がある | `LIB-11`・`LIB-13` | `TASK-718` |
| `core` の中だけのストレージ契約（`ApiKeyStore`） | `crates/core/src/api_key/store_contract_tests.rs`（`cfg(test)`） | `make test` | 流せない（trait は `pub(crate)`） | `LIB-11`・`LIB-12` | `TASK-718` |
| `core` の中だけのストレージ契約（進行中の状態の保存先 `FlowStateStore`） | `crates/core/src/external_login/flow_store_contract_tests.rs`（`cfg(test)`）。参照実装向けに同じケース ID の表を持つ試験が `crates/adapter-pg/tests/flow_state_contract_pg.rs`（core の trait にはつないでいない） | core 側は `make test`。参照実装側は `#[ignore]` で `make it-db`（手元） | 流せない（trait は `pub(crate)`） | `LIB-11`・`LIB-12` | `TASK-718` |
| 第三者に見立てた crate からの利用 | `db-tests` に依るのは `crates/minimal-host`・`crates/adapter-pg`。`LIB-11` の操作の別の試験用 crate は見つけていない | - | 欠け | `LIB-11` | `TASK-718` |
| PostgreSQL の参照実装 | `crates/adapter-pg/tests` | Docker が要る `#[ignore]` の試験は `make it-db`（手元）。CI の `it-db-ci` では流れない。`#[ignore]` でない試験は `make test` で流れる | 参照実装の試験で、組込み先向けの口ではない | `LIB-11` | - |
| 依存ポートの契約 | `crates/core/src` の `ports`・`secret_provider`・`outbound_http`・`auth_event_sink`・`host_authorizer` の `*contract_tests` と、`dpop/port_contract_tests.rs`（DPoP の口。trait は `pub(crate)`）（いずれも `cfg(test)`） | `make test` | 流せない | `LIB-12`・`HOST-23`〜`HOST-25` | `TASK-718` |
| 外部ログイン Plugin の契約の組 | 組と実行器は無い（模擬 Plugin は `crates/minimal-host/src/mock_plugin.rs`。版の表の試験は別にある） | 無い | 無い | `LIB-12`・`PLG-36`・`PLG-44`・`LIB-10` | `TASK-718`・`TASK-743` |
| 同居と分離の比較 | `crates/minimal-host/tests/placement.rs`（2/6） | `make test` | 本体の repo の試験。流したのは一部の表だけ | `LIB-17` | `TASK-719` |

`crates/core` の `*contract_tests` には、上の表と 5 章の `status_observer` のほかに、`api_key/flow_contract_tests`・
`approval_confirmation`・`session_list_display` のものがある。本体の中の流れ・判定の試験と読み、表の行に分けていない。外からは流せない。

## 5. 一覧 (C) 観測の契約

「観測の契約」の範囲を列挙した行は見つけていない。中心と関連の分け方は Claude の読み。

| 区分 | 項目 | 置き場と公開の状態 | 行の ID | 追う TASK |
| --- | --- | --- | --- | --- |
| 中心 | `observe`・`probe` と観測の型（名前は仮称） | `crates/core/src/status_observer.rs`。module は非公開。`auth_event_sink` を経て公開されるのは `InstanceId`・`HaltEventDetail` だけ | `RVPG-62` | `TASK-786`（#5685） |
| 中心 | 発行の停止の観測とイベント | 同上と `auth_event_sink` の停止の開始・終了の種別 | `AVLB-39` | `TASK-786` |
| 中心の契約テスト | `status_observer/contract_tests.rs`（`cfg(test)`） | `make test`。外からは流せない | `RVPG-62`・`AVLB-39` | `TASK-786`・`TASK-718` |
| 関連 | 停止の間の観測が返ること | 専用の置き場は確かめていない | `AVLB-24` | `TASK-552` |
| 関連 | イベントの口と、出してよい情報 | `pub mod auth_event_sink` | `HOST-10`〜`HOST-13` | `TASK-724` |

本体は観測できる事実を返すところまで。HTTP の表現・途絶の検知・警報・集計は組込み先の担当。
含めないものの要求は行ごとに違い、いずれも本体に残る。

- 観測値（`RVPG-62`）: 配備の情報と秘密。
- 発行の停止の記録（`AVLB-39`）: 秘密と本人の識別情報。
- イベントの項目（`HOST-13`）: 秘密値・外部の IdP のトークンや claims など。本人の内部 ID などは含めてよい項目に挙がる。
  2026-10-31 の追記で足した種別は、本人の識別情報も含めない。

## 6. 追う場所の分け方

### 本体の行の ID で追う項目

| 項目 | 行の ID | 追う TASK |
| --- | --- | --- |
| (A) 依存の監査と禁止の依存 | `LIB-18`・`LIB-2`・`DPOL-33`〜`DPOL-35` | `TASK-679`〜`TASK-681`・`TASK-714` |
| (A) 公開 API の互換性 | `LIB-18`・`LIB-1`・`LIB-3`・`LIB-8`〜`LIB-10`・`LIB-22` | `TASK-717` |
| (B) 契約テスト | `LIB-18`・`LIB-11`〜`LIB-13`・`HOST-23`〜`HOST-25`・`PLG-36`・`PLG-44` | `TASK-718`・`TASK-743` |
| (C) 観測の契約 | `RVPG-62`・`AVLB-39`・`AVLB-24`・`HOST-10`〜`HOST-13` | `TASK-786`・`TASK-724`・`TASK-552`（`AVLB-24`） |
| 配備の形に依らないこと | `LIB-17` | `TASK-719` |

行の中で分かれる行には、行ごとに本体に残る部分と外へ移る部分がある。行の実行がすべて外へ移るとは読まない。

- `DPOL-34`: 本体に残るのは、依存の追加・更新で 5 つの検査がすべて成功しないとマージしないこと。
  外へ移るのは、組込み先の CI で同じゲートを実行する分。
- `DPOL-35`: 本体に残るのは、定期の実行・依存の変更のたびの実行・新しい advisory を人へ知らせる要求。
  外へ移るのは、周期の値と手順（repo の規約へ。組込み先ではない）と警報の経路（組込み先）。
- `RVPG-62`・`AVLB-24` などは、各行の置き場の予定の書き分けに従う。

置き場の予定は移管済みではなく、受け先の確認が記録されるまで今の行の要求が有効（`D-2026-12-03-20` の (4)(c)(i)）。

### 組込み先の側で確かめる項目（区分だけ）

| 区分 | 行 |
| --- | --- |
| 可用性・監視・Runbook・本番の DB・配備の実行 | `LIB-18` の前提 |
| 本番のバイナリの依存監査（本体の禁止の依存を下限に含める） | `LIB-18` |
| 分離の形で要る保証（Cookie の範囲・障害の範囲・DB の分離・失効の経路） | `LIB-17` |
| 自分のストレージ実装などに契約テストを流すこと | `LIB-11`・`LIB-12` |

本体から移った行は個別に並べない。`04-behavior/` の各ファイル末尾の「移管・置き換えた ID」の表を引く
（`availability.md`・`revocation-propagation.md`・`dependency-policy.md` に表があることを確かめた。他は確かめていない）。

## 7. 単独で流せることの実行の記録

組込み先の repo・環境を置いていない隔離 worktree（`b85ab433`）で、この段で新しく流したもの。Linux。

| 区分 | コマンド | 結果 |
| --- | --- | --- |
| (1) | `make audit-fetch` | 終了コード 0。advisory DB の commit `bc59f0e1a3b483937cc168f612e1fee83e0216ec`、取得 2026-12-24（UTC） |
| (1) | `make audit-run` | 終了コード 0。2 つの lockfile で cargo-deny 4 検査と cargo-audit が exit 0・errors 0・脆弱性 0。cargo-deny の bans・licenses に警告がある |
| (2) | `cargo semver-checks -p <crate> --baseline-rev b85ab433 --release-type minor`（0.52.0。core・secret・db-tests・client） | 4 crate とも終了コード 0。各 208 検査が合格。自分自身との比較なので、示すのは単独で動くことだけ |
| (3) | `cargo test -p fandhe-auth-db-tests --locked` | 終了コード 0。合格 710・失敗 0・無視 0 |
| (3) | `cargo test -p fandhe-auth-minimal-host --locked` | 終了コード 0。合格 124・失敗 0・無視 1 |
| (3) | `cargo test -p fandhe-auth-core --locked contract_tests` | 終了コード 0。名前が一致した合格 93・失敗 0 |
| ジョブの件数 | `make ci-needs` | 終了コード 0。10 ジョブ |

未検証:

- `make api-diff` そのもの。`cargo-public-api` が手元に無く、script の終了コード 2（検査不能）。
  `API_DIFF_SEMVER_ONLY=1` は CI でだけ受け付けるため、手元では使っていない。上の (2) は中の道具を直接流したもので、
  script の自己試験と設定の緩めの検査は通っていない。CI の `api-diff` の結果は PR で確かめる。
- `make it-db`・`make it-db-ci`（DB の試験）はこの段で流していない。
- 依存の crate と advisory DB の取得には通信を使う。通信が無い環境で流せるかは確かめていない。

## 8. 4/6 への申し送り

3 つの一覧に入れておらず、運用に関わるように見えるものを、分類せず事実だけで挙げる。

- `docs/approver-procedures/` の文書（`operator.md`・`operator-alerts-runbook.md` ほか）
- `.github/workflows/scheduled.yml` の通知と `main-red-notify.yml`（この repo 自身の CI の知らせ）
- `dev/`（`front-proxy`・`ledger-store`・`postgres`）
- `crates/adapter-pg`、`crates/backend` の `interim`、`crates/rp-stub`・`crates/console-stub`

走査の範囲に入れるかは 4/6 で扱い、一覧での扱いは 6/6 で人が決める。

## 9. 限界

- 一覧は base の時点の読み取りで、網羅を保証しない。名前の多くは仮称・暫定。
- CI の緑は `LIB-18` の確定ではない。
- 記録した時点で open の PR に、`ci.yml` を変えるもの（#7564・#7749・#7756）がある。#7756 は `it-db-ci` で流す範囲にも触れる。
  マージされたら 3 章・4 章を読み直す。

## 10. 未決（決める人は利用者）

- 観測の契約の範囲（5 章の「関連」を含めるか）。
- 未結線の検査の扱い（結線と required の登録）。
- 8 章のものを一覧でどう扱うか。

## 11. 人の判定

未記入。
