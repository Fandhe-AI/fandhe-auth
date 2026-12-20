# TASK-29 4/8 測定の生の記録（await_before_response・転送の遅れ）

Claude の読み・案で、判定ではない。メモリの参照実装・復元はモデルの模擬で、`AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。方式・上限の値・推奨は書かない。規則 1 の確認の記録に当たらない。
条件と実行の一覧は `docs/records/task-29-transfer-measure.md` の 4/8 の節。下は出力ファイルの本文を全行そのまま写したもの（要約・間引き・外れ値の除外なし。`judgment:` は空のまま）。

```
format: fandhe-auth-it-transfer-measure/1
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
condition: repetitions 5 class=test_condition refs=harness_config
condition: concurrency 1 class=test_condition refs=harness_config
condition: sink memory_reference class=test_condition refs=harness_config
condition: restore model class=test_condition refs=harness_config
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
trial: 1 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 1 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 1 at_cut_transfer_lag_transferred 200 class=measured refs=measured
trial: 1 at_cut_transfer_lag_pending 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_min_ns 917 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p50_ns 1710 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p95_ns 2497 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p99_ns 3810 class=measured refs=measured
trial: 1 at_cut_transfer_lag_max_ns 22086 class=measured refs=measured
trial: 1 at_cut_transfer_lag_over_limit none class=measured refs=measured
trial: 1 at_cut_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_min_ns 917 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p50_ns 1710 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p95_ns 2497 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p99_ns 3810 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_max_ns 22086 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_over_limit none class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 1 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 1 transfer_restore_loss_transferred 200 class=measured refs=measured
trial: 1 transfer_restore_loss_pending 0 class=measured refs=measured
trial: 1 transfer_restore_loss_restored 0 class=measured refs=measured
trial: 1 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 1 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 1 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 1 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 1 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 1 timed_out 0 class=measured refs=measured
count: 1 transfer_error 0 class=measured refs=measured
count: 1 mode_mismatch 0 class=measured refs=measured
count: 1 timing_clock_reversed 0 class=measured refs=measured
metric: 1 lag_lower_at_cut n=200 min_ns=942 p50_ns=1734 p95_ns=2521 p99_ns=3844 max_ns=22109 class=measured refs=measured
metric: 1 lag_upper_at_cut n=200 min_ns=1083 p50_ns=1856 p95_ns=2685 p99_ns=4182 max_ns=22220 class=measured refs=measured
metric: 1 lag_lower_after_catch_up n=200 min_ns=942 p50_ns=1734 p95_ns=2521 p99_ns=3844 max_ns=22109 class=measured refs=measured
metric: 1 lag_upper_after_catch_up n=200 min_ns=1083 p50_ns=1856 p95_ns=2685 p99_ns=4182 max_ns=22220 class=measured refs=measured
metric: 1 response_lower n=200 min_ns=1504 p50_ns=2996 p95_ns=4488 p99_ns=6108 max_ns=24102 class=measured refs=measured
metric: 1 response_upper n=200 min_ns=1645 p50_ns=3197 p95_ns=4641 p99_ns=6245 max_ns=24213 class=measured refs=measured
metric: 1 respond_call n=200 min_ns=1255 p50_ns=2801 p95_ns=4289 p99_ns=5868 max_ns=23908 class=measured refs=measured
trial: 2 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 2 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 2 at_cut_transfer_lag_transferred 200 class=measured refs=measured
trial: 2 at_cut_transfer_lag_pending 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_min_ns 748 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p50_ns 1677 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p95_ns 2350 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p99_ns 2508 class=measured refs=measured
trial: 2 at_cut_transfer_lag_max_ns 5624 class=measured refs=measured
trial: 2 at_cut_transfer_lag_over_limit none class=measured refs=measured
trial: 2 at_cut_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_min_ns 748 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p50_ns 1677 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p95_ns 2350 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p99_ns 2508 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_max_ns 5624 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_over_limit none class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 2 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 2 transfer_restore_loss_transferred 200 class=measured refs=measured
trial: 2 transfer_restore_loss_pending 0 class=measured refs=measured
trial: 2 transfer_restore_loss_restored 0 class=measured refs=measured
trial: 2 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 2 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 2 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 2 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 2 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 2 timed_out 0 class=measured refs=measured
count: 2 transfer_error 0 class=measured refs=measured
count: 2 mode_mismatch 0 class=measured refs=measured
count: 2 timing_clock_reversed 0 class=measured refs=measured
metric: 2 lag_lower_at_cut n=200 min_ns=769 p50_ns=1701 p95_ns=2375 p99_ns=2532 max_ns=5646 class=measured refs=measured
metric: 2 lag_upper_at_cut n=200 min_ns=885 p50_ns=1845 p95_ns=2499 p99_ns=2652 max_ns=5769 class=measured refs=measured
metric: 2 lag_lower_after_catch_up n=200 min_ns=769 p50_ns=1701 p95_ns=2375 p99_ns=2532 max_ns=5646 class=measured refs=measured
metric: 2 lag_upper_after_catch_up n=200 min_ns=885 p50_ns=1845 p95_ns=2499 p99_ns=2652 max_ns=5769 class=measured refs=measured
metric: 2 response_lower n=200 min_ns=1193 p50_ns=2955 p95_ns=4272 p99_ns=4796 max_ns=6782 class=measured refs=measured
metric: 2 response_upper n=200 min_ns=1309 p50_ns=3100 p95_ns=4398 p99_ns=4918 max_ns=6905 class=measured refs=measured
metric: 2 respond_call n=200 min_ns=1009 p50_ns=2759 p95_ns=4071 p99_ns=4603 max_ns=6593 class=measured refs=measured
trial: 3 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 3 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 3 at_cut_transfer_lag_transferred 200 class=measured refs=measured
trial: 3 at_cut_transfer_lag_pending 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_min_ns 772 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p50_ns 1686 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p95_ns 2411 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p99_ns 2563 class=measured refs=measured
trial: 3 at_cut_transfer_lag_max_ns 2716 class=measured refs=measured
trial: 3 at_cut_transfer_lag_over_limit none class=measured refs=measured
trial: 3 at_cut_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_min_ns 772 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p50_ns 1686 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p95_ns 2411 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p99_ns 2563 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_max_ns 2716 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_over_limit none class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 3 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 3 transfer_restore_loss_transferred 200 class=measured refs=measured
trial: 3 transfer_restore_loss_pending 0 class=measured refs=measured
trial: 3 transfer_restore_loss_restored 0 class=measured refs=measured
trial: 3 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 3 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 3 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 3 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 3 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 3 timed_out 0 class=measured refs=measured
count: 3 transfer_error 0 class=measured refs=measured
count: 3 mode_mismatch 0 class=measured refs=measured
count: 3 timing_clock_reversed 0 class=measured refs=measured
metric: 3 lag_lower_at_cut n=200 min_ns=797 p50_ns=1710 p95_ns=2435 p99_ns=2589 max_ns=2740 class=measured refs=measured
metric: 3 lag_upper_at_cut n=200 min_ns=911 p50_ns=1828 p95_ns=2568 p99_ns=2702 max_ns=2863 class=measured refs=measured
metric: 3 lag_lower_after_catch_up n=200 min_ns=797 p50_ns=1710 p95_ns=2435 p99_ns=2589 max_ns=2740 class=measured refs=measured
metric: 3 lag_upper_after_catch_up n=200 min_ns=911 p50_ns=1828 p95_ns=2568 p99_ns=2702 max_ns=2863 class=measured refs=measured
metric: 3 response_lower n=200 min_ns=1269 p50_ns=2979 p95_ns=4388 p99_ns=4649 max_ns=5128 class=measured refs=measured
metric: 3 response_upper n=200 min_ns=1397 p50_ns=3095 p95_ns=4508 p99_ns=4762 max_ns=5251 class=measured refs=measured
metric: 3 respond_call n=200 min_ns=1066 p50_ns=2755 p95_ns=4179 p99_ns=4423 max_ns=4934 class=measured refs=measured
trial: 4 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 4 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 4 at_cut_transfer_lag_transferred 200 class=measured refs=measured
trial: 4 at_cut_transfer_lag_pending 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_min_ns 782 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p50_ns 1696 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p95_ns 2392 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p99_ns 2856 class=measured refs=measured
trial: 4 at_cut_transfer_lag_max_ns 6399 class=measured refs=measured
trial: 4 at_cut_transfer_lag_over_limit none class=measured refs=measured
trial: 4 at_cut_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_min_ns 782 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p50_ns 1696 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p95_ns 2392 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p99_ns 2856 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_max_ns 6399 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_over_limit none class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 4 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 4 transfer_restore_loss_transferred 200 class=measured refs=measured
trial: 4 transfer_restore_loss_pending 0 class=measured refs=measured
trial: 4 transfer_restore_loss_restored 0 class=measured refs=measured
trial: 4 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 4 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 4 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 4 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 4 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 4 timed_out 0 class=measured refs=measured
count: 4 transfer_error 0 class=measured refs=measured
count: 4 mode_mismatch 0 class=measured refs=measured
count: 4 timing_clock_reversed 0 class=measured refs=measured
metric: 4 lag_lower_at_cut n=200 min_ns=805 p50_ns=1720 p95_ns=2417 p99_ns=2880 max_ns=6423 class=measured refs=measured
metric: 4 lag_upper_at_cut n=200 min_ns=940 p50_ns=1851 p95_ns=2567 p99_ns=2996 max_ns=6535 class=measured refs=measured
metric: 4 lag_lower_after_catch_up n=200 min_ns=805 p50_ns=1720 p95_ns=2417 p99_ns=2880 max_ns=6423 class=measured refs=measured
metric: 4 lag_upper_after_catch_up n=200 min_ns=940 p50_ns=1851 p95_ns=2567 p99_ns=2996 max_ns=6535 class=measured refs=measured
metric: 4 response_lower n=200 min_ns=1229 p50_ns=2963 p95_ns=4323 p99_ns=5226 max_ns=8326 class=measured refs=measured
metric: 4 response_upper n=200 min_ns=1363 p50_ns=3094 p95_ns=4453 p99_ns=5342 max_ns=8438 class=measured refs=measured
metric: 4 respond_call n=200 min_ns=1032 p50_ns=2768 p95_ns=4128 p99_ns=4904 max_ns=5370 class=measured refs=measured
trial: 5 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 5 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 5 at_cut_transfer_lag_transferred 200 class=measured refs=measured
trial: 5 at_cut_transfer_lag_pending 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_min_ns 786 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p50_ns 1685 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p95_ns 2460 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p99_ns 2548 class=measured refs=measured
trial: 5 at_cut_transfer_lag_max_ns 2704 class=measured refs=measured
trial: 5 at_cut_transfer_lag_over_limit none class=measured refs=measured
trial: 5 at_cut_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_min_ns 786 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p50_ns 1685 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p95_ns 2460 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p99_ns 2548 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_max_ns 2704 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_over_limit none class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_pending_over_limit none class=measured refs=measured
trial: 5 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 5 transfer_restore_loss_transferred 200 class=measured refs=measured
trial: 5 transfer_restore_loss_pending 0 class=measured refs=measured
trial: 5 transfer_restore_loss_restored 0 class=measured refs=measured
trial: 5 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 5 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 5 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 5 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 5 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 5 timed_out 0 class=measured refs=measured
count: 5 transfer_error 0 class=measured refs=measured
count: 5 mode_mismatch 0 class=measured refs=measured
count: 5 timing_clock_reversed 0 class=measured refs=measured
metric: 5 lag_lower_at_cut n=200 min_ns=810 p50_ns=1709 p95_ns=2483 p99_ns=2571 max_ns=2732 class=measured refs=measured
metric: 5 lag_upper_at_cut n=200 min_ns=943 p50_ns=1825 p95_ns=2623 p99_ns=2830 max_ns=3128 class=measured refs=measured
metric: 5 lag_lower_after_catch_up n=200 min_ns=810 p50_ns=1709 p95_ns=2483 p99_ns=2571 max_ns=2732 class=measured refs=measured
metric: 5 lag_upper_after_catch_up n=200 min_ns=943 p50_ns=1825 p95_ns=2623 p99_ns=2830 max_ns=3128 class=measured refs=measured
metric: 5 response_lower n=200 min_ns=1248 p50_ns=2954 p95_ns=4462 p99_ns=5022 max_ns=45087 class=measured refs=measured
metric: 5 response_upper n=200 min_ns=1381 p50_ns=3067 p95_ns=4585 p99_ns=5137 max_ns=45202 class=measured refs=measured
metric: 5 respond_call n=200 min_ns=1045 p50_ns=2762 p95_ns=4240 p99_ns=4826 max_ns=44872 class=measured refs=measured
worst_run: lag_lower_at_cut by=p99_ns run=1 class=measured refs=measured
worst_run: lag_upper_at_cut by=p99_ns run=1 class=measured refs=measured
worst_run: lag_lower_after_catch_up by=p99_ns run=1 class=measured refs=measured
worst_run: lag_upper_after_catch_up by=p99_ns run=1 class=measured refs=measured
worst_run: response_lower by=p99_ns run=1 class=measured refs=measured
worst_run: response_upper by=p99_ns run=1 class=measured refs=measured
worst_run: respond_call by=p99_ns run=1 class=measured refs=measured
note: memory reference sink, not a real append-only store; restore is a model, not a real restore; values are for the given conditions, not a requirement value and not a mode decision (ACPT-7); lag after catch-up includes harness time (restore model build and scan); a0 to a1 spans the whole issuance call
judgment:
```
