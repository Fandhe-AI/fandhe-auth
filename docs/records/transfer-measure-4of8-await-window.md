# TASK-29 4/8 測定の生の記録（await_before_response・復元の窓）

Claude の読み・案で、判定ではない。メモリの参照実装・復元はモデルの模擬で、`AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。方式・上限の値・推奨は書かない。規則 1 の確認の記録に当たらない。
条件と実行の一覧は `docs/records/task-29-transfer-measure.md` の 4/8 の節。下は出力ファイルの本文を全行そのまま写したもの（要約・間引き・外れ値の除外なし。`judgment:` は空のまま）。

```
format: fandhe-auth-it-transfer-restore-window/1
condition: transfer_trial_source memory class=test_condition refs=harness_config
condition: transfer_trial_clock system class=test_condition refs=harness_config
condition: transfer_trial_issuances 200 class=test_condition refs=harness_config
condition: transfer_trial_transfer_every 60 class=test_condition refs=harness_config
condition: transfer_trial_restore_point 200 class=test_condition refs=harness_config
condition: transfer_trial_batch_limit 4 class=test_condition refs=harness_config
condition: transfer_trial_mode await_before_response class=test_condition refs=harness_config
condition: transfer_trial_wait_limit_ns 30000000 class=test_condition refs=harness_config
condition: transfer_trial_poll_interval_ns 10000000 class=test_condition refs=harness_config
condition: transfer_trial_max_lag_ns none class=test_condition refs=harness_config
condition: transfer_trial_await_batch_limit 4 class=test_condition refs=harness_config
condition: transfer_trial_await_max_batches_per_attempt 4 class=test_condition refs=harness_config
condition: restore_points 0,50,100,150,200 class=test_condition refs=harness_config
condition: repetitions 5 class=test_condition refs=harness_config
condition: concurrency 1 class=test_condition refs=harness_config
condition: sink memory_reference class=test_condition refs=harness_config
condition: restore model class=test_condition refs=harness_config
condition: cut after_all_issuances class=test_condition refs=harness_config
condition_machine: cpu_count 10 class=test_condition refs=harness_config
condition_machine: memory_mib unknown class=test_condition refs=harness_config
condition_machine: arch x86_64 class=test_condition refs=harness_config
condition_machine: os_family unix class=test_condition refs=harness_config
condition_machine: virtualization unknown class=test_condition refs=harness_config
condition_machine: build_profile unknown class=test_condition refs=harness_config
run_record: 1 none
run_record: 2 none
run_record: 3 none
run_record: 4 none
run_record: 5 none
cut: 1 committed 200 class=measured refs=measured
cut: 1 transferred 200 class=measured refs=measured
cut: 1 pending 0 class=measured refs=measured
cut_metric: 1 pending_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
cut_metric: 1 pending_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 1 restore_point=0 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=200 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 1 restore_point=0 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 1 restore_point=0 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 1 restore_point=50 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=150 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 1 restore_point=50 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 1 restore_point=50 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 1 restore_point=100 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=100 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 1 restore_point=100 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 1 restore_point=100 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 1 restore_point=150 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=50 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 1 restore_point=150 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 1 restore_point=150 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 1 restore_point=200 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=0 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 1 restore_point=200 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 1 restore_point=200 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
count: 1 window_clock_reversed 0 class=measured refs=measured
cut: 2 committed 200 class=measured refs=measured
cut: 2 transferred 200 class=measured refs=measured
cut: 2 pending 0 class=measured refs=measured
cut_metric: 2 pending_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
cut_metric: 2 pending_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 2 restore_point=0 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=200 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 2 restore_point=0 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 2 restore_point=0 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 2 restore_point=50 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=150 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 2 restore_point=50 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 2 restore_point=50 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 2 restore_point=100 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=100 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 2 restore_point=100 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 2 restore_point=100 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 2 restore_point=150 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=50 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 2 restore_point=150 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 2 restore_point=150 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 2 restore_point=200 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=0 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 2 restore_point=200 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 2 restore_point=200 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
count: 2 window_clock_reversed 0 class=measured refs=measured
cut: 3 committed 200 class=measured refs=measured
cut: 3 transferred 200 class=measured refs=measured
cut: 3 pending 0 class=measured refs=measured
cut_metric: 3 pending_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
cut_metric: 3 pending_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 3 restore_point=0 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=200 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 3 restore_point=0 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 3 restore_point=0 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 3 restore_point=50 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=150 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 3 restore_point=50 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 3 restore_point=50 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 3 restore_point=100 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=100 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 3 restore_point=100 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 3 restore_point=100 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 3 restore_point=150 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=50 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 3 restore_point=150 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 3 restore_point=150 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 3 restore_point=200 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=0 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 3 restore_point=200 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 3 restore_point=200 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
count: 3 window_clock_reversed 0 class=measured refs=measured
cut: 4 committed 200 class=measured refs=measured
cut: 4 transferred 200 class=measured refs=measured
cut: 4 pending 0 class=measured refs=measured
cut_metric: 4 pending_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
cut_metric: 4 pending_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 4 restore_point=0 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=200 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 4 restore_point=0 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 4 restore_point=0 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 4 restore_point=50 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=150 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 4 restore_point=50 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 4 restore_point=50 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 4 restore_point=100 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=100 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 4 restore_point=100 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 4 restore_point=100 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 4 restore_point=150 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=50 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 4 restore_point=150 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 4 restore_point=150 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 4 restore_point=200 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=0 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 4 restore_point=200 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 4 restore_point=200 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
count: 4 window_clock_reversed 0 class=measured refs=measured
cut: 5 committed 200 class=measured refs=measured
cut: 5 transferred 200 class=measured refs=measured
cut: 5 pending 0 class=measured refs=measured
cut_metric: 5 pending_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
cut_metric: 5 pending_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 5 restore_point=0 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=200 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 5 restore_point=0 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 5 restore_point=0 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 5 restore_point=50 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=150 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 5 restore_point=50 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 5 restore_point=50 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 5 restore_point=100 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=100 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 5 restore_point=100 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 5 restore_point=100 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 5 restore_point=150 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=50 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 5 restore_point=150 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 5 restore_point=150 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window: 5 restore_point=200 transfer_restore_loss_committed=200 transfer_restore_loss_transferred=200 transfer_restore_loss_pending=0 transfer_restore_loss_restored=0 transfer_restore_loss_lost=0 transfer_restore_loss_lost_acknowledged=0 transfer_restore_loss_lost_unacknowledged=0 transfer_restore_loss_sink_only=0 transfer_restore_loss_unmatched_acknowledgements=0 class=measured refs=measured
window_metric: 5 restore_point=200 lost_age_lower n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
window_metric: 5 restore_point=200 lost_age_upper n=0 min_ns=none p50_ns=none p95_ns=none p99_ns=none max_ns=none class=measured refs=measured
count: 5 window_clock_reversed 0 class=measured refs=measured
worst_run: restore_point=0 by=lost run=1 class=measured refs=measured
worst_run: restore_point=50 by=lost run=1 class=measured refs=measured
worst_run: restore_point=100 by=lost run=1 class=measured refs=measured
worst_run: restore_point=150 by=lost run=1 class=measured refs=measured
worst_run: restore_point=200 by=lost run=1 class=measured refs=measured
note: memory reference sink, not a real append-only store; restore is a model, not a real restore; the cut is one point after all issuances; values are for the given conditions, not a requirement value and not a mode decision (ACPT-7); a0 to a1 spans the whole issuance call
judgment:
```
