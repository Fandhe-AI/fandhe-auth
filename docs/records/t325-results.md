# TASK-325 更新の束ねの試験の結果の整理（8/8・#1465）

同じ番号の更新の入口の記録（`…-entry.md`。1/8〜7/8 の節）の続き。ファイルの予算のため本文をここに置く。
前段の結果の整理で、新しい判定・決定ではない。整理と読みは Claude の読み。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。
対象は `OCL-56`（関連は `AUDB-19`・`AUDB-20`）。`OCL-56`・`AUDB-20` は検討中、`AUDB-19` は確定（PostgreSQL の範囲）で、この記録はどれも変えない。spec の本文は写さず ID で引く。

## この段で流し直した結果

2026-12-27。base は `77d09fa1f`、spec の pin は `dfac15e9`。コードと試験は変えていない。手元（論理 CPU 10。ほかの作業の負荷あり）で流した。

| コマンド | 終了コード | 結果（passed / failed / ignored） |
|---|---|---|
| `cargo test -p fandhe-auth-client --locked`（lib） | 0 | 308 / 0 / 0 |
| 同じ実行の `refresh_compare` | 0 | 131 / 0 / 0 |
| 同じ実行の doc test | 0 | 0 / 0 / 0 |
| `cargo test -p fandhe-auth-client --locked --test refresh_compare -- --nocapture` | 0 | 131 / 0 / 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test refresh_concurrent_frame` | 0 | 24 / 0 / 0（`AUDB-19` の契約の枠。模擬） |
| `make test` | 0 | 7455 / 0 / 363（workspace 全体の合計） |
| `make lint`・`make build`・`make check` | 0 | |

- `refresh_compare` を続けて 20 回流し、失敗は 0 回。表示の実行時間は 5.2〜12.2 秒（負荷で揺れる）。
- `refresh_compare` の 131 件の内訳（`--list`）: `entry::` 86、`contract::` 9、`instances::` 11、`exclusion::` 16、`main.rs` 直下 9。
  `entry::` は更新の入口の層、ほかは経路の層（`TASK-597`）。
- `ignored` の 363 件は、この段では流していない。

## 契約規模の件数（各 100 試行、模擬〔モック〕）

再ログインの試行は `--nocapture` の行で読んだ数。到達と新しいアクセストークンを得た要求は、表示されず、試験の `assert` が固定している数（その試験が通った）。

| 構成 | 幅（並列） | 再ログインの試行 | 試行あたりの Provider への到達 | 試行あたりの新しいアクセストークンを得た要求 |
|---|---|---|---|---|
| 束ねない | 2 / 8 | 100 / 100 | 2 / 8 | 1 / 1（残りは拒否） |
| 束ねる（1 インスタンス） | 2 / 8 | 0 / 0 | 1 / 1 | 2 / 8 |

2 インスタンス（束ねる。`two-instances` の行は要求数ごと）。直接と読み直しの内訳は、表示の値は要求数の半分を出しているだけで、実測の確認は `Trial::crossed` の `assert`。

| 要求 | 再ログインの試行 | Provider への到達 | 直接得た要求 | 読み直しで得た要求 |
|---|---|---|---|---|
| 2（幅 2・合計） | 0 | 1 | 1 | 1 |
| 4（幅 2・インスタンスごと） | 0 | 1 | 2 | 2 |
| 8（幅 8・合計） | 0 | 1 | 4 | 4 |
| 16（幅 8・インスタンスごと） | 0 | 1 | 8 | 8 |

## `OCL-56` の期待との対応

| 期待の区分 | 固定している試験 | 示せたこと | 示せていないこと | 判定（人が記入） |
|---|---|---|---|---|
| (a) 束ねない構成で全試行が再ログイン | `contract_scale_unbundled_relogs_in_every_trial`・`unbundled_requests_require_a_new_login_in_every_trial`・`unbundled_sessions_count_one_refused_relogin_per_trial` | 幅 2・8 の各 100 試行で再ログイン 100（模擬） | 実際の Provider・DB | |
| (b) 束ねる構成で再ログイン 0・到達 1・全要求が新しい値 | `contract_scale_bundled_has_no_relogin`・`bundled_requests_all_renew_without_a_new_login`・`bundled_sessions_never_relogin` | 幅 2・8 の各 100 試行で 0・1・全件（模擬） | 失敗が混じる場合。更新の完了後に古い世代で来る要求 | |
| (b) を 2 インスタンスで | `two_instances_shared_record_has_no_relogin_at_contract_scale`・`two_instances_renew_every_request_without_a_new_login` | 同じ共有の記録で 0・1・全件（模擬） | 別プロセス・実際の共有の記録 | |
| 後続が先頭の結果を共有する | `parallel_threads_share_one_provider_request`・`followers_joining_at_each_stage_share_the_leaders_result` | 到達 1 件の結果を後続が受ける | どちらも `verdict` を通さず、契約規模の合否の根拠にしない（前段の 2/8） | |
| 複数インスタンスの共有の記録での排他 | `entry/instances.rs`・`entry/store_contract.rs`（`t325-store-contract.md`） | 模擬の記録で試験が通った | 組込み先の実装（`t325-store-provision.md` は案） | |
| 再ログインになる旨を示す | `entry/relogin.rs` | 件数と種類（`ReloginNeed`）まで | 文言・画面・文言の評価は組込み先で、本体では未実施（`D-2026-12-19-2` の (3)(c)(iii)・`D-2026-12-22-10` の (3)(c)） | |

## 陰性対照

判定が落ちることなどを確かめている対照の試験（今回も通った）。コードに変異を入れる確認は今回入れ直していない。結果は前段の各節を見る。
下の一覧は主な対照の抜粋で、ほかの対照は `main.rs`・`exclusion.rs`・`entry.rs`・`entry/instances.rs`・`entry/store_contract.rs`・`entry/store_contract/controls.rs` にもある（いずれも `refresh_compare`）。

- `contract.rs`: `control_bundled_path_fails_unbundled_verdict`・`control_unbundled_path_fails_bundled_verdict`・`control_leader_only_fails_on_not_all_renewed`・
  `control_not_storing_fails_bundled_verdict`・`control_serial_path_fails_on_provider_arrivals`・`verdict_refuses_below_contract_scale`・`verdict_refuses_trial_count_mismatch`
- `instances.rs`: `control_per_instance_only_fails_bundled_verdict`・`control_per_instance_only_overlaps_once_per_instance`・`control_shared_record_fails_unbundled_verdict`・
  `control_single_instance_fails_the_cross_instance_check`・`control_without_exclusion_fails_bundled_verdict`・`control_without_generation_bump_fails_on_provider_arrivals`・
  `verdict_refuses_two_instance_result_below_contract_scale`
- `entry/unbundled.rs`: `control_the_bundled_entry_fails_the_unbundled_verdict`・`control_a_provider_that_keeps_the_lineage_does_not_match_the_contract`
- `entry/bundled.rs`: `control_the_unbundled_entry_fails_the_bundled_verdict`・`control_no_relogin_without_bundling_still_fails_on_arrivals`
- `entry/two_instances.rs`: `control_two_unshared_instances_fail_the_bundled_verdict`・`control_two_unshared_instances_fail_on_arrivals_without_revocation`・
  `control_elsewhere_without_a_stored_access_token_is_not_renewed`・`control_one_instance_does_not_count_as_crossed`
- `entry/relogin.rs`: `control_rejections_without_reuse_revocation_do_not_count`

## 残りと限界

詳細は前段の各節。

- 全て模擬〔モック〕。実際の Provider・DB・別プロセスでは確かめていない。
- (a) の前提の `AUDB-19` の PostgreSQL の結果は `TASK-595` の記録（2026-12-16、2・64 並列）にあり、今回は流していない。契約テストに 8 並列は無い。
- Claude の読みで、`OCL-56` の行に書かれていない点: `RenewedElsewhere` を読み直しで成功と数えること、2 インスタンスの並列数を合計・インスタンスごとの両方で流したこと、
  更新の完了後に古い世代で来た要求を (b) に含めていないこと。
- 失敗の後の再ログインを (b) の「0/100」に数えるかは判定されていない（`OCL-56` の 2026-12-26 の追記。`D-2026-12-26-2`）。
- 捨てた新しい refresh の発行元での失効（#8051）とログアウトの口（#8052）はまだ無く、この結果は 2 つが入る前のもの。
  それまで、捨てたトークンやログアウトの後のトークンが期限まで使えることがある（`D-2026-12-26-3` の示した代償）。
- 送信前の印の代償（消費していなくても再ログインになる場合がある）は 1/8 の節のとおり。
- 保存の口の契約ケースは模擬にしか流していない。組込み先へ渡す形は案で、組込み先の実装は未確認。
- 503 を何で「消費の前」と確かめるか、`ReloginNeed` の名前と対応は、人の確認待ち。
- この段は文書だけの変更。専用の監査エージェント（`security-auditor`）による監査は実行していない（サブエージェントを起動する手段が無かった）。
  行ったのは実装者の OWASP Top 10 の観点の自己点検（秘密値の混入と、満たしたと読める書き方の有無）だけで、人のセキュリティレビュー（`TASK-83`）の代わりにならない。

判定者:
判定日:
結果:

## 追記（2026-12-28。#8151）

`entry/store_contract*` は `crates/db-tests/src/contract/session_token_store/` へ移した。上の件数と対応は移す前の記録で、書き換えない。移した後の試験は `cargo test -p fandhe-auth-db-tests --locked`（模擬〔モック〕）。
