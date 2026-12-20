# TASK-29 4/8 測定の生の記録（bounded_lag・転送の遅れ）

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
condition: transfer_trial_mode bounded_lag class=test_condition refs=harness_config
condition: transfer_trial_wait_limit_ns none class=test_condition refs=harness_config
condition: transfer_trial_poll_interval_ns none class=test_condition refs=harness_config
condition: transfer_trial_max_lag_ns 30000000 class=test_condition refs=harness_config
condition: transfer_trial_await_batch_limit none class=test_condition refs=harness_config
condition: transfer_trial_await_max_batches_per_attempt none class=test_condition refs=harness_config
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
trial: 1 at_cut_transfer_lag_transferred 180 class=measured refs=measured
trial: 1 at_cut_transfer_lag_pending 20 class=measured refs=measured
trial: 1 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_min_ns 82946 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p50_ns 102741 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p95_ns 121728 class=measured refs=measured
trial: 1 at_cut_transfer_lag_p99_ns 131259 class=measured refs=measured
trial: 1 at_cut_transfer_lag_max_ns 133039 class=measured refs=measured
trial: 1 at_cut_transfer_lag_over_limit 0 class=measured refs=measured
trial: 1 at_cut_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_min_ns 82946 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p50_ns 105517 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p95_ns 453036 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_p99_ns 457771 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_max_ns 459293 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_over_limit 0 class=measured refs=measured
trial: 1 after_catch_up_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 1 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 1 transfer_restore_loss_transferred 180 class=measured refs=measured
trial: 1 transfer_restore_loss_pending 20 class=measured refs=measured
trial: 1 transfer_restore_loss_restored 20 class=measured refs=measured
trial: 1 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 1 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 1 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 1 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 1 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 1 timed_out 0 class=measured refs=measured
count: 1 transfer_error 0 class=measured refs=measured
count: 1 mode_mismatch 0 class=measured refs=measured
count: 1 timing_clock_reversed 0 class=measured refs=measured
metric: 1 lag_lower_at_cut n=180 min_ns=82979 p50_ns=102783 p95_ns=121771 p99_ns=131293 max_ns=133072 class=measured refs=measured
metric: 1 lag_upper_at_cut n=180 min_ns=83324 p50_ns=103118 p95_ns=122132 p99_ns=131633 max_ns=133392 class=measured refs=measured
metric: 1 lag_lower_after_catch_up n=200 min_ns=82979 p50_ns=105550 p95_ns=453069 p99_ns=457803 max_ns=459327 class=measured refs=measured
metric: 1 lag_upper_after_catch_up n=200 min_ns=83324 p50_ns=106115 p95_ns=453381 p99_ns=458139 max_ns=459657 class=measured refs=measured
metric: 1 response_lower n=200 min_ns=500 p50_ns=738 p95_ns=1090 p99_ns=1543 max_ns=1881 class=measured refs=measured
metric: 1 response_upper n=200 min_ns=806 p50_ns=1089 p95_ns=1460 p99_ns=2039 max_ns=6416 class=measured refs=measured
metric: 1 respond_call n=200 min_ns=46 p50_ns=61 p95_ns=72 p99_ns=80 max_ns=196 class=measured refs=measured
trial: 2 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 2 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 2 at_cut_transfer_lag_transferred 180 class=measured refs=measured
trial: 2 at_cut_transfer_lag_pending 20 class=measured refs=measured
trial: 2 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_min_ns 82147 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p50_ns 104990 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p95_ns 116528 class=measured refs=measured
trial: 2 at_cut_transfer_lag_p99_ns 120448 class=measured refs=measured
trial: 2 at_cut_transfer_lag_max_ns 121362 class=measured refs=measured
trial: 2 at_cut_transfer_lag_over_limit 0 class=measured refs=measured
trial: 2 at_cut_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_min_ns 82147 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p50_ns 106022 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p95_ns 374078 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_p99_ns 376770 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_max_ns 378245 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_over_limit 0 class=measured refs=measured
trial: 2 after_catch_up_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 2 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 2 transfer_restore_loss_transferred 180 class=measured refs=measured
trial: 2 transfer_restore_loss_pending 20 class=measured refs=measured
trial: 2 transfer_restore_loss_restored 20 class=measured refs=measured
trial: 2 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 2 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 2 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 2 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 2 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 2 timed_out 0 class=measured refs=measured
count: 2 transfer_error 0 class=measured refs=measured
count: 2 mode_mismatch 0 class=measured refs=measured
count: 2 timing_clock_reversed 0 class=measured refs=measured
metric: 2 lag_lower_at_cut n=180 min_ns=82181 p50_ns=105022 p95_ns=116561 p99_ns=120480 max_ns=121395 class=measured refs=measured
metric: 2 lag_upper_at_cut n=180 min_ns=82526 p50_ns=105428 p95_ns=116862 p99_ns=120816 max_ns=121731 class=measured refs=measured
metric: 2 lag_lower_after_catch_up n=200 min_ns=82181 p50_ns=106055 p95_ns=374111 p99_ns=376803 max_ns=378278 class=measured refs=measured
metric: 2 lag_upper_after_catch_up n=200 min_ns=82526 p50_ns=106357 p95_ns=374556 p99_ns=377170 max_ns=378684 class=measured refs=measured
metric: 2 response_lower n=200 min_ns=478 p50_ns=760 p95_ns=1141 p99_ns=1223 max_ns=1367 class=measured refs=measured
metric: 2 response_upper n=200 min_ns=726 p50_ns=1104 p95_ns=1493 p99_ns=1662 max_ns=1942 class=measured refs=measured
metric: 2 respond_call n=200 min_ns=47 p50_ns=61 p95_ns=73 p99_ns=84 max_ns=136 class=measured refs=measured
trial: 3 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 3 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 3 at_cut_transfer_lag_transferred 180 class=measured refs=measured
trial: 3 at_cut_transfer_lag_pending 20 class=measured refs=measured
trial: 3 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_min_ns 43049 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p50_ns 52992 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p95_ns 67635 class=measured refs=measured
trial: 3 at_cut_transfer_lag_p99_ns 71002 class=measured refs=measured
trial: 3 at_cut_transfer_lag_max_ns 71802 class=measured refs=measured
trial: 3 at_cut_transfer_lag_over_limit 0 class=measured refs=measured
trial: 3 at_cut_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_min_ns 43049 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p50_ns 54587 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p95_ns 273197 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_p99_ns 276986 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_max_ns 278441 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_over_limit 0 class=measured refs=measured
trial: 3 after_catch_up_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 3 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 3 transfer_restore_loss_transferred 180 class=measured refs=measured
trial: 3 transfer_restore_loss_pending 20 class=measured refs=measured
trial: 3 transfer_restore_loss_restored 20 class=measured refs=measured
trial: 3 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 3 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 3 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 3 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 3 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 3 timed_out 0 class=measured refs=measured
count: 3 transfer_error 0 class=measured refs=measured
count: 3 mode_mismatch 0 class=measured refs=measured
count: 3 timing_clock_reversed 0 class=measured refs=measured
metric: 3 lag_lower_at_cut n=180 min_ns=43073 p50_ns=53016 p95_ns=67658 p99_ns=71024 max_ns=71824 class=measured refs=measured
metric: 3 lag_upper_at_cut n=180 min_ns=43202 p50_ns=53198 p95_ns=67786 p99_ns=71143 max_ns=71978 class=measured refs=measured
metric: 3 lag_lower_after_catch_up n=200 min_ns=43073 p50_ns=54611 p95_ns=273219 p99_ns=277007 max_ns=278462 class=measured refs=measured
metric: 3 lag_upper_after_catch_up n=200 min_ns=43202 p50_ns=54743 p95_ns=273343 p99_ns=277132 max_ns=278583 class=measured refs=measured
metric: 3 response_lower n=200 min_ns=243 p50_ns=382 p95_ns=583 p99_ns=638 max_ns=669 class=measured refs=measured
metric: 3 response_upper n=200 min_ns=363 p50_ns=522 p95_ns=728 p99_ns=790 max_ns=1590 class=measured refs=measured
metric: 3 respond_call n=200 min_ns=32 p50_ns=36 p95_ns=46 p99_ns=49 max_ns=150 class=measured refs=measured
trial: 4 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 4 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 4 at_cut_transfer_lag_transferred 180 class=measured refs=measured
trial: 4 at_cut_transfer_lag_pending 20 class=measured refs=measured
trial: 4 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_min_ns 42331 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p50_ns 52573 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p95_ns 66725 class=measured refs=measured
trial: 4 at_cut_transfer_lag_p99_ns 69901 class=measured refs=measured
trial: 4 at_cut_transfer_lag_max_ns 70669 class=measured refs=measured
trial: 4 at_cut_transfer_lag_over_limit 0 class=measured refs=measured
trial: 4 at_cut_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_min_ns 42331 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p50_ns 54046 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p95_ns 266092 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_p99_ns 269575 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_max_ns 271051 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_over_limit 0 class=measured refs=measured
trial: 4 after_catch_up_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 4 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 4 transfer_restore_loss_transferred 180 class=measured refs=measured
trial: 4 transfer_restore_loss_pending 20 class=measured refs=measured
trial: 4 transfer_restore_loss_restored 20 class=measured refs=measured
trial: 4 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 4 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 4 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 4 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 4 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 4 timed_out 0 class=measured refs=measured
count: 4 transfer_error 0 class=measured refs=measured
count: 4 mode_mismatch 0 class=measured refs=measured
count: 4 timing_clock_reversed 0 class=measured refs=measured
metric: 4 lag_lower_at_cut n=180 min_ns=42355 p50_ns=52594 p95_ns=66747 p99_ns=69923 max_ns=70691 class=measured refs=measured
metric: 4 lag_upper_at_cut n=180 min_ns=42549 p50_ns=52716 p95_ns=66868 p99_ns=70043 max_ns=70815 class=measured refs=measured
metric: 4 lag_lower_after_catch_up n=200 min_ns=42355 p50_ns=54068 p95_ns=266116 p99_ns=269599 max_ns=271075 class=measured refs=measured
metric: 4 lag_upper_after_catch_up n=200 min_ns=42549 p50_ns=54205 p95_ns=266249 p99_ns=269733 max_ns=271212 class=measured refs=measured
metric: 4 response_lower n=200 min_ns=265 p50_ns=377 p95_ns=573 p99_ns=631 max_ns=641 class=measured refs=measured
metric: 4 response_upper n=200 min_ns=404 p50_ns=517 p95_ns=721 p99_ns=782 max_ns=809 class=measured refs=measured
metric: 4 respond_call n=200 min_ns=33 p50_ns=35 p95_ns=47 p99_ns=55 max_ns=62 class=measured refs=measured
trial: 5 transfer_trial_acknowledged 200 class=measured refs=measured
trial: 5 transfer_trial_not_acknowledged 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_committed 200 class=measured refs=measured
trial: 5 at_cut_transfer_lag_transferred 180 class=measured refs=measured
trial: 5 at_cut_transfer_lag_pending 20 class=measured refs=measured
trial: 5 at_cut_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_min_ns 42125 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p50_ns 53638 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p95_ns 68327 class=measured refs=measured
trial: 5 at_cut_transfer_lag_p99_ns 71673 class=measured refs=measured
trial: 5 at_cut_transfer_lag_max_ns 72461 class=measured refs=measured
trial: 5 at_cut_transfer_lag_over_limit 0 class=measured refs=measured
trial: 5 at_cut_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_committed 200 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_transferred 200 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_pending 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_unmatched_arrivals 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_clock_reversed 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_min_ns 42125 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p50_ns 54749 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p95_ns 281608 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_p99_ns 285314 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_max_ns 286805 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_over_limit 0 class=measured refs=measured
trial: 5 after_catch_up_transfer_lag_pending_over_limit 0 class=measured refs=measured
trial: 5 transfer_restore_loss_committed 200 class=measured refs=measured
trial: 5 transfer_restore_loss_transferred 180 class=measured refs=measured
trial: 5 transfer_restore_loss_pending 20 class=measured refs=measured
trial: 5 transfer_restore_loss_restored 20 class=measured refs=measured
trial: 5 transfer_restore_loss_lost 0 class=measured refs=measured
trial: 5 transfer_restore_loss_lost_acknowledged 0 class=measured refs=measured
trial: 5 transfer_restore_loss_lost_unacknowledged 0 class=measured refs=measured
trial: 5 transfer_restore_loss_sink_only 0 class=measured refs=measured
trial: 5 transfer_restore_loss_unmatched_acknowledgements 0 class=measured refs=measured
count: 5 timed_out 0 class=measured refs=measured
count: 5 transfer_error 0 class=measured refs=measured
count: 5 mode_mismatch 0 class=measured refs=measured
count: 5 timing_clock_reversed 0 class=measured refs=measured
metric: 5 lag_lower_at_cut n=180 min_ns=42148 p50_ns=53660 p95_ns=68348 p99_ns=71696 max_ns=72485 class=measured refs=measured
metric: 5 lag_upper_at_cut n=180 min_ns=42271 p50_ns=53800 p95_ns=68468 p99_ns=71819 max_ns=72622 class=measured refs=measured
metric: 5 lag_lower_after_catch_up n=200 min_ns=42148 p50_ns=54773 p95_ns=281628 p99_ns=285335 max_ns=286827 class=measured refs=measured
metric: 5 lag_upper_after_catch_up n=200 min_ns=42271 p50_ns=55098 p95_ns=281757 p99_ns=285465 max_ns=286947 class=measured refs=measured
metric: 5 response_lower n=200 min_ns=265 p50_ns=384 p95_ns=591 p99_ns=631 max_ns=645 class=measured refs=measured
metric: 5 response_upper n=200 min_ns=397 p50_ns=525 p95_ns=736 p99_ns=779 max_ns=797 class=measured refs=measured
metric: 5 respond_call n=200 min_ns=33 p50_ns=35 p95_ns=40 p99_ns=48 max_ns=66 class=measured refs=measured
worst_run: lag_lower_at_cut by=p99_ns run=1 class=measured refs=measured
worst_run: lag_upper_at_cut by=p99_ns run=1 class=measured refs=measured
worst_run: lag_lower_after_catch_up by=p99_ns run=1 class=measured refs=measured
worst_run: lag_upper_after_catch_up by=p99_ns run=1 class=measured refs=measured
worst_run: response_lower by=p99_ns run=1 class=measured refs=measured
worst_run: response_upper by=p99_ns run=1 class=measured refs=measured
worst_run: respond_call by=p99_ns run=2 class=measured refs=measured
note: memory reference sink, not a real append-only store; restore is a model, not a real restore; values are for the given conditions, not a requirement value and not a mode decision (ACPT-7); lag after catch-up includes harness time (restore model build and scan); a0 to a1 spans the whole issuance call
judgment:
```
