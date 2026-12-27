# TASK-815 6/8 許可の使い回し 0 件の試験の記録（#6481）

`TASK-815`（親 Issue #6475）の記録の続き。1/8〜3/8 は `task-815-attempt-gate.md`、4/8・5/8 は `attempt-gate-scan-task-815.md`。
対象は `HOST-26`（Must・検討中）の「使い回し 0 件」。試験はステータスを変えず、満たしたとは読まない（`ACPT-7`・`CG-2`）。
名前・場面の分け方は Claude の案で、決定ではない。変更は試験と記録だけで、本番の関数・公開 API・依存は変えていない。

## 対象

- 本番: `redeem_invite_start`・`check_invite_value`（`crates/core/src/invitation/tests/single_use_tests.rs`）。
  `check_invite_value` は照会が無いので、成否・口の呼び出し・pending だけを見る。
- 公開 API: 最初の 1 回だけ許可する口で、別々の正しい値 100 件のうち成立 1 件・呼び出し 100 回
  （毎回許可する口では 100 件成立。`crates/core/tests/invitation_start.rs`）。
- 復旧コードの検証（`verify_recovery_code`）は、この段の base（`origin/main` の `6d5bbf4c1`）に無い（未マージの #8067）。
  **本人 ID がある本番の関数は未確認**で、追跡先は #6475。

## 検査（`crates/core/src/attempt_gate/single_use_contract.rs`）

口と照会が 1 本の列に順に書き、期待の列と比べる。違反は場面と種別だけで、値と本人 ID を出さない（`SECR-23`）。

| 場面 | 期待 |
| --- | --- |
| S1 許可（値を変えて 3 回） | 口 → 照会が各 1 回で成立 |
| S2 拒否 | 口 1 回、照会 0、不成立 |
| S3 応答なし | pending のまま。捨てた後の次の試行は改めて問い、拒否なら不成立 |
| S4 使い回し（同じ値・別の値） | 許可の次の拒否は不成立。口は計 2 回 |
| S5 交互 | A の応答待ちの間に B だけ許可。B だけが成立 |
| S6 別の種類だけを許可する口 | 不成立 |

種類と本人 ID の一致は全場面で見る。値なし・不正な形には S2・S3・S6 を当て、値を見る前に 1 回問うことを見る。

変異（試験の中だけ。件数の下限は 10 で、減らさない）は、本人 ID を渡す独立の参照の検証から作り、違反の集合の完全一致を見る。
口を呼ばない、照会の後に呼ぶ、拒否を無視する、2 回呼ぶ、最初の許可を持ち回る、応答を待たない、種類の取り違え、
本人 ID を落とす、別の本人 ID を渡す、常に拒否する。参照と変異は検査の検出力の確かめで、本番の復旧コードの確かめではない。

## 本番のソースの変異（コミットしていない）

`check_value_reason` を 1 つずつ書き換えて `invitation::tests` と `invitation_start` を流し、毎回戻した。
下はこの段で足した試験のうち落ちたもの（ほかに既存の試験も落ちた）。

| 変異 | 落ちた試験 |
| --- | --- |
| `admit` を値の検査の後へ移す | `host_26_bad_input_still_asks_first` |
| `Deny => {}` にする | `host_26_redeem_does_not_reuse_permission`・`host_26_check_value_does_not_reuse_permission`・`one_admission_checks_only_one_value` |
| `admit` を 2 回呼ぶ | 上の 2 つの `does_not_reuse_permission`・`host_26_bad_input_still_asks_first`・`one_admission_checks_only_one_value` |
| 種類を `RecoveryCode` にする | 上の 2 つの `does_not_reuse_permission`・`host_26_bad_input_still_asks_first` |
| 本人に `Some(..)` を渡す | 上の 2 つの `does_not_reuse_permission`・`host_26_bad_input_still_asks_first` |

## 検証の結果

2026-12-27、`origin/main` の `6d5bbf4c1` にこの段の変更を載せた作業ツリーで実行した。

- `make check`・`make lint`・`make build`・`make secret-scan`: 終了コード 0（`secret-scan` は 0 件）。
- `make test`: 終了コード 0（7215 passed・0 failed・341 ignored）。
- `security-auditor` の監査は未実施（実装の担当の自己確認だけ）。

## 限界と残り

- 〔モック〕の単体試験で、確かめるのは本体の関数の振る舞いだけ。組込み先の実装が数えること、許可を使い回さないことは示さない。
- `check_invite_value` が「検査を済ませてから口を呼び、拒否なら同じ誤りを返す」形は、外からの観測では見分けられない。
- `InviteValueChecked` は値にも要求にも結び付かない。1 回の許可で得た印を別の値の `decide_invite_start` に使える残りは、そのまま（#7982）。
- 対象に入るか未決の関数は結線していない（#6475）。走査の拡張は #6482、CI の確かめは #6483。
- 2026-12-27（#6483。上の文は記録した時点のもの）: #8067 で復旧コードの検証が入った。1 回だけ呼ぶこと・種類と本人の一致は `verification_asks_the_gate_once`、拒否と応答なしは `a_refused_attempt_touches_nothing` が見る。使い回し・交互の場面（S4・S5）を復旧コードに当てることは 8/8 では行っていない（追跡先は #6475）。

追記（#7982。上の文は記録した時点のもの）: 本番の入口は `verify_invitation` の 1 本になり、上の「印を別の値に使える残り」は、結果が値を持つ形でなくした（`task-815-attempt-gate.md` の追記）。
