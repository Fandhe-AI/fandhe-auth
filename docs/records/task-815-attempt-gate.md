# TASK-815 前段の試行の制限を問う口の記録

`TASK-815`（親 Issue #6475）の記録の置き場。対象のビヘイビアは `HOST-26`（Must・検討中）。後の段はこの文書に追記する。
判定・「確定」への変更は人が行う（`ACPT-7`）。`HOST-26` のステータスは変えず、満たしたとは読まない（CG-2）。
口があることを前段の制限があることと読まず、前段の制限が無い構成を本体の要求を満たす構成と読まない（`D-2026-12-03-20` の (4)(c)(i)）。

## 1/8 口の trait（#6476）

### 形

`fandhe_auth_core::attempt_gate`（`crates/core/src/attempt_gate.rs`）。

- `AttemptGate`: `Send + Sync`。必須の `async` のメソッド `admit(kind, principal)` 1 つで、既定の実装は無い（`HOST-23`）。
- `AttemptKind`: `Invitation`・`RecoveryCode`（`non_exhaustive`）。
- `AttemptDecision`: `Allow`・`Deny` の 2 値。`Default`・`From<bool>`・`FromStr` は無い。
- 試験専用の代替実装は `attempt_gate/fake.rs`（`#[cfg(test)]` だけ。`DPOL-28`）。

### 利用者の決定

- port を呼ぶ形、名前 `AttemptGate`、引数は試行の種類と分かっているときの本人 ID だけ、返すのは許可か拒否だけ、port の失敗は拒否、`HostDeps` と Plugin には渡さない（`D-2026-12-22-9` の (3)(d)）。
- 期待は型と試験の両方で確かめる（`D-2026-12-22-10` の (3)(g)）。前段を通ったことを示す公開の型・値は 0 個を保つ（`D-2026-12-22-11` の (3)(c)）。
- 引数は総称型（`G: AttemptGate + ?Sized`）で受ける。検証の関数が検証の直前に 1 回呼び、許可を外へ返さない。`HOST-21` の一覧には足さない。本体の試験は仕組みまで（2026-12-24。#6475 のコメント。spec への記録はまだ）。

### Claude の案（仮称・人の確認待ち）

- メソッド名 `admit`、型名 `AttemptKind`・`AttemptDecision`、列挙子の集合、module 名。
- 戻り値を `Result` にしない。失敗の扱いは「許可か拒否だけ」に合わせ、実装側が `Deny` に畳む義務にした。
- 列挙子は本体に検証の口があるものだけ（招待の値・復旧コード）。ほかは検証の関数を足す段で末尾に足す。
- 許可を返す公開の関数、通ったことを示す型、答えを畳む補助の関数は置かない。

### 後続への引き継ぎ

- #6477・#6478: 検証の関数が `AttemptGate` を引数に取り、自分の中で `match` する。`free_text_judgement_scan.rs` の port の表は、引数に現れた段で足す。
- #6479: 走査は、口の答えを返す・持つ公開の型と関数を違反にする。`AttemptGate::admit` の戻り値の `AttemptDecision` は口の答えの型として公開が避けられないので、port の trait の戻り値だけを除く扱いが要る（Claude の案）。`AttemptDecision::Allow` は誰でも作れる公開の値で、`D-2026-12-22-11` の「0 個」に数えるかは利用者の判定待ち。
- #6481: 呼び出し回数と受け取った引数は `FakeAttemptGate` の `calls`・`requests` で読める。
- 代替実装を足すときの注意: 型の別名を `Request` にすると、`make audit-ids` が別ファイルの同名の型と取り違えて R1a が出る。このため別名は `AdmitCall` にした。

### 限界

- 1/8 の試験は口の形の試験で、本番の検証の関数が呼ぶことの確かめではない（関数への結線が無い）。
- 呼ぶ順序と回数は型で縛れない。実装が常に `Allow` を返すこと、数えないことも型では塞げない。
- 回数・上限・待ち時間が効くことは、組込み先の試験が済むまで確かめられない。

### 検証の結果（1/8。`origin/main` の `e98a8916` を取り込んだ作業ツリーで実行）

- `make lint`・`make build`・`make check`: 終了コード 0。
- `cargo test -p fandhe-auth-core --locked`: 終了コード 0（3511 passed・0 failed）。
- `make test`: 終了コード 0（6127 passed・0 failed・281 ignored）。
- `cargo semver-checks -p fandhe-auth-core --release-type minor`（base は取り込んだ `origin/main`）: 208 checks 全て pass（71 skip）。
- `make non-exhaustive`: 失敗（スクリプトの終了コード 1・make は 2）。指摘は 62 件で `attempt_gate` のものは 0 件。この変更が触れるソースに指摘は無いが、base 単独では流していない。
- `make api-diff`・`make lib-api`: 未検証（`cargo-public-api` が無い）。
- セキュリティの確認は実装と継続を担当した側の自己確認だけで、`security-auditor` の監査は通していない。
