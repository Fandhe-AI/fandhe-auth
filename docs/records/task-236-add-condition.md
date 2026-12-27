# TASK-236 追記: passkey の追加の書き込みにセッションの条件を足す（2026-12-26。#7965 の 2/5。#7990）

鮮度の判定の記録（同じ `TASK-236`）の 9 章の残り（鮮度の判定と書き込みの間にセッションが失効する隙間）と、同じ章の「`finish_passkey_add` は `register_credential` を呼ぶだけ」の記述への追記。

- この変更で、passkey の追加の隙間を塞いだ。`finish_passkey_add` は `register_additional_credential` を呼び、操作中のセッションが今も有効であること（`ActingSessionCondition`）を書き込みと同じ 1 操作の条件にする（`SESS-38`・`AUDB-2`・`D-2026-12-26-1` の (3)(l)）。
- 同じ操作は、本人が登録済み（`Enrolled`）であることも条件にする。未登録・記録なしは、セッションの条件の不成立と同じ 1 種類の拒否で、credential も登録状態も変えない。この操作から登録状態を進める処理は外した。`register_credential` と許可の消費は変えていない。
- 登録済みの条件は `IDLK-17`（`IDLK-21` の (a)(b)）に合わせて厳しくする向きで、`D-2026-12-26-1` の (3)(l) の決定には無い。保存先でもこの条件を掛けることは、利用者が 2026-12-27 03:48 UTC の一括の答え「推奨で」で決めた（#7990 の決定事項。個々の問いへの答えではなく、範囲は示した案の文まで。行を確定にしない）。版を上げる前後の差分検査の結果（base と head の sha つき）は、この変更の PR の本文にある。
- メモリ実装と PostgreSQL の参照実装（試験専用）にそろえた。契約テストの追加の表は 5 件になり、値を入れ替えた旧いセッション ID の拒否と未登録の本人の拒否を含む。

残り（決める人は利用者）:

- 塞いだのは passkey の追加だけ。復旧コードの発行は #7991 で直り `main` に入った。passkey の削除は #7992 で直す。連絡先の変更と招待の発行は #7989 で扱った。
- `start_passkey_add` は登録状態を見ず、未登録の本人にも state を発行する（finish で拒否する）。「最初の登録が要る」の区別は作っていない（`TASK-759`）。
- 本番の呼び出しは無い。通知と記録（`TASK-254`・`TASK-484`）は、鮮度の判定の記録（同じ `TASK-236`）の 9 章のまま。

検証（2026-12-26）:

- `cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-adapter-pg -p fandhe-auth-load-harness --no-fail-fast`: 終了コード 0（成功 5501、失敗 0、無視 283）。
- `cargo test --locked -p fandhe-auth-adapter-pg --test <名前> -- --ignored --test-threads=1`: `credential_additional_pg`（2 件）・`enrollment_contract_pg`（1 件）・`credential_lifecycle_pg`（4 件）とも終了コード 0。
- `make lint`・`make secret-expose`・`make secret-impl`・`make crate-deps`・`make crypto-scan`・`make db-contract`・`make audit-ids`・`make check`: いずれも終了コード 0。
- 手元の変異（コミットしていない）: メモリ実装の登録済みの条件を外すと追加の表の 1 件が落ちた。PostgreSQL の保存の文から `e.enrolled` を外すと追加の表の 1 件と `enrollment_no_revert_scan`（R5）が落ちた。偽の実装では条件を省く陰性対照を試験に持つ。
- `security-auditor` の監査は 3 回流した（AI による一次監査。安全の確定ではない。`CG-2`）。3 回目は高 0・中 0・低 2 で、低は直した。
- 上の件数は `main` の取り込みの前のもの。取り込みと版上げの後に流し直し、`fandhe-auth-client` を足した 6 crate の `cargo test` は終了コード 0（成功 5919、失敗 0、無視 285）、上の PostgreSQL の 3 本も終了コード 0 だった。
- 以前からの中 2 件は、この変更で悪化しておらず、直す issue が開いているので持ち越した: 追加で通知と監査の記録が残らない（#2498・#2451）、passkey の削除の同じ隙間（#7992）。3 回目の監査の時点で持ち越していた復旧コードの発行の同じ隙間は、#7991 で直った。
- #7991（版 0.0.5）が `main` に入った後の取り込みで、操作中のセッションの条件の判定を、復旧コードの発行と同じ関数（メモリ実装の `require_acting`、PostgreSQL の参照実装の `require_acting_session`）にそろえ、この変更が持っていた同じ判定の写しを消した。PostgreSQL の行のロックは `FOR UPDATE` から `FOR SHARE` になる（失効と値の入れ替えの更新を待つ点は同じ）。
- その取り込みの版で流し直した（2026-12-26）。6 crate の `cargo test` は終了コード 0（成功 5959、失敗 0、無視 287）。PostgreSQL の `credential_additional_pg`（2 件）・`enrollment_contract_pg`（1 件）・`credential_lifecycle_pg`（4 件）・`recovery_code_session_race_pg`（2 件）も終了コード 0。その後に版を 0.0.5 から 0.0.6 へ上げた。4 回目の監査（取り込みの版）は高 0・中 0・低 2 で、低（版とこの記録）は直した。
- 2026-12-27 に版を 0.0.6 から 0.0.7 へ上げ直した。#8069 が先に 0.0.6 で `main` に入ったため。差分検査（`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`。0.52.0）の結果:

  | base（`main`。0.0.6） | head | 結果 |
  | --- | --- | --- |
  | `d5380ea0687623835a5c204b034a7902f5212aad` | `1167f51860c5fe54d4cafee8fcdc23e560f6465d`（版を上げる前。0.0.6） | core は `trait_method_added` の 1 件だけ。secret・db-tests・client・plugin-oidc は 0 件 |
  | `d5380ea0687623835a5c204b034a7902f5212aad` | `2920ad2c6127d2a6a023090039062778e2219721`（0.0.7） | 同じ |
  | `2087b6951234010e837f1fad6b4f72c6fb21fd05` | `c684422382b16ef4e0ddebad643d2bde67eb0b77`（`main` を取り込み直した版。0.0.7） | 同じ |

  1 件は `CredentialStore::register_additional_credential`（必須の操作の追加）で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた変更と対応する。この後に変えたのはこの記録だけ。
  版を上げると CI の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。この低下を受け入れるかは人が判断する（`docs/records/task-717-version-bump.md`）。
- 契約テストの追加の表の限界: 逐次に流す表なので、確認と書き込みを 1 つの操作にしていない実装は落とせない。PostgreSQL の参照実装は `credential_additional_pg` の並行の試験で確かめた。この限界は #8065 で追う。
- 2026-12-27 追記（#8065）: 上の限界は、確認の後に失効・値の入れ替えを挟むケースを足して狭めた（`task-236-write-condition.md` の 2 章）。上の行は記録した時点のもの。
