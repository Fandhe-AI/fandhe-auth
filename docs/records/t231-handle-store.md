# TASK-231: 個別失効の識別子の保存（区分 B）の続きの記録（#7952）

本体は [`task-231-list-handle.md`](task-231-list-handle.md)。`SESS-29`・`SESS-37` の充足・確定には数えない（ACPT-7）。

## 追記（2026-12-27）: PR #8110 の AI レビューの指摘と直し（head `ed7099fbf`）

| 指摘 | 直し |
| --- | --- |
| 開発用の PostgreSQL の構成は既定のログ設定のままで、違反の `DETAIL` に識別子が載る | `dev/postgres/compose.yaml` の起動の引数に `log_error_verbosity=terse`・`log_parameter_max_length=0` を足し、`README.md` に書いた。`log_parameter_max_length_on_error` は既定の 0 のまま。harness は変えていない（起動の道は compose だけ） |
| 参照実装の doc の「平文の ID の列は持たない」が `session_handle` と食い違って読める | セッション値と `SessionId` はハッシュだけ、識別子は秘密値でなくそのまま持つ、と書き分けた（同種の doc も） |
| 失敗の理由の検査が、途中で切れた識別子を見逃す | 偽の保存先が受け取った値と自分で作った値を覚え、連続 6 文字以上の一致で不合格にする。対照は `a_handle_fragment_in_a_reason_is_detected` |

前の追記の「試験の中の `ALTER DATABASE`」と「compose の既定は変えていない」は、記録した時点の文。今の `constraint_violations_do_not_log_the_handle` は構成を変えずに、3 つの設定値と、制約の違反・文のログ（接続単位の `log_statement=all`）の後のログに値が無いことを見る。
わざと壊して落ちることを見た（戻した）: `terse` を外す、`log_parameter_max_length=0` を外す（どちらも設定値の確認で落ちる）。設定値の確認を外した状態でも、`terse` を外すと違反の値がログに出て落ち、両方を外すと文のログの値で落ちる。

出典: https://www.postgresql.org/docs/17/runtime-config-logging.html 。
限界: SQL の文に直接書いた値、接続単位で設定を戻した場合、拡張の記録は止まらない。本番の DB の設定は組込み先の担当。

この直しの後に流した結果（base `ed7099fbf` に作業ツリーの変更を足した状態）:

- 4 crate（core・db-tests・minimal-host・adapter-pg）の `cargo test --locked`: 終了コード 0（合格 5694・失敗 0・ignored 302）。
- Docker（`--ignored --test-threads=2`）の `session_contract_pg`・`session_own_revoke_pg`・`session_pg`・`session_roundtrip_pg`・`session_two_instances_pg`・`secret_scan_surfaces_pg`・`storage_dump_pg`・`db_dump_surface_pg`・`session_dump_scan_pg`: 終了コード 0（合格 35・失敗 0）。
- 同じ 4 crate の `cargo clippy --all-targets -- -D warnings`・`cargo fmt --check`・`make check`・`make secret-scan`（0 件）・`make secret-expose`: 終了コード 0。
- 流していないもの: ほかの Docker の試験、`make pg-check`、`make lint`・`make test`・`make api-diff`・`cargo semver-checks`。

`main`（`0fe78218f`。無操作の期限の列と引数）を取り込み、AI による 4 回目の監査（高 0・中 0・低 2。安全の確定ではない。`CG-2`）の低 1 件（偽の保存先が作った値も照合する）を直した。取り込みの後の検査の結果は PR #8110 の本文に書く。
