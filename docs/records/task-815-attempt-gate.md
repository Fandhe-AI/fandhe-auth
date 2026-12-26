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

## 2/8 招待の検証への結線（#6477）

### 形

- `check_invite_value` は `gate: &G`（`G: AttemptGate + ?Sized`）を先頭に取る `async fn` になった。`decide_invite_start` は変えない。
- 呼ぶのは crate 内の `check_value_reason` の 1 か所で、値の有無・書式を見る前に 1 回だけ `admit(Invitation, None)` を問う。
- 第 1 段で呼ぶ理由: 組込み先の照会は第 1 段と第 2 段の間に入るので、照会の前を満たすのは第 1 段だけ。第 2 段は、外から作れず複製もできない `InviteValueChecked` を値で消費するので、第 1 段を通らずに進めない。
- `async` にした公開の関数は 1 つ。両方で呼ぶと 1 回の試行で 2 回になる。
- `redeem_invite_start`（`pub(crate)`）も `async` にし、同じ口を受ける。`InviteLookup` は同期のままで、この future が `Send` であることは確かめていない（`TASK-584` で照会の形を決めるときに見る）。

### 拒否の返し方（Claude の案。人の確認待ち）

- 内部の理由 `NotAdmitted`（仮称）を足し、外へは `InviteInvalid` の 1 種類に畳む。新しい公開の型は足さない。
- 理由: 口の答えを返す・持つ公開の型と関数は #6479 の走査で違反になる（`D-2026-12-24-3` の (3)(b)）。
- 代償: 戻り値では招待の無効と前段の拒否を区別できない。429 などに分けるのは組込み先で、要求ごとの実装に答えを持たせる。公開の区別を足すかは利用者の判断待ち。

### 後続への引き継ぎ

- #6479: `InviteValueChecked` は口の許可の後にしか得られない。これを「前段を通ったことを示す公開の型 0 個」（`D-2026-12-22-11` の (3)(c)）に数えるか、`decide_invite_start` を型の鎖で満たすと読むかは利用者の判定待ち。
- #6481: 印は値にも試行にも結び付かない（同じ値であることは型で縛れない既存の限界）。

### 版の扱い（利用者の判断待ち）

引数が増える破壊的変更だが、workspace の版は上げていない（自動のランは版を上げない。`D-2026-12-17-4` の (3)(b)）。`api-diff` は赤になる見込み。

### 検証の結果（2/8。`origin/main` の `bbf8b141` からの作業ツリーで実行）

- `make lint`・`make build`・`make check`: 終了コード 0。
- `make test`: 終了コード 0（6184 passed・0 failed・281 ignored）。
- `cargo test -p fandhe-auth-core --doc --locked`: 終了コード 0（2 組の実行で 127 passed と 248 passed、どちらも 0 failed）。
- `cargo semver-checks -p fandhe-auth-core --baseline-rev origin/main --release-type minor`: 失敗（206 pass・2 fail）。指摘は `check_invite_value` の引数の数と型引数の数の 2 件で、どちらも意図した変更。
- `make lib-api`・`make api-diff`: 未検証（`cargo-public-api` が無い）。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。

### 限界

- 〔仮想〕の試験で、`HOST-26` を満たしたとは読まない。常に許可する実装を渡すことは型で防げない。
- 招待以外の検証の関数は未結線（#6478）。

### 追記（2026-12-25。上の文は記録した時点のもの）

- 版の上げ方が決まったので（`D-2026-12-25-4` の (3)(j)・`D-2026-12-25-5` の (3)(c)）、この PR で workspace の版を `0.0.1` から `0.0.2` に上げた。手順は `task-717-version-bump.md`。
- 版を上げる前の `make api-diff`（`8a12615f` に `d112a9eb` を取り込んだ状態）は終了コード 1。項目は `invitation::check_invite_value` の引数の数・型引数の数・署名の変化だけで、`CHANGELOG.md` の破壊的変更の項に対応する。
- 版を上げた後の `api-diff` は走る検査が 0 件で、互換を示さない。
- 版を上げた後に、base `941a5392`（`8a12615f` に取り込んだ状態）に対して `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` を流した。`fandhe-auth-core` は 206 pass・2 fail（`check_invite_value` の引数の数と型引数の数。版を上げる前と同じ）、`secret`・`db-tests`・`client`・`plugin-oidc` は指摘なし。
- 監査を受けて、`AttemptGate` の実装側の義務を足した。並列でも上限を超えて許可せず、判定と計数を不可分にする（`THRT-2`・`AUDB-27`）。`Allow` を返す前に数え終える・future が途中で捨てられても数えた分を戻さない・全ての種類に当てる、の 3 点は行の字句を超える Claude の案で、人の確認待ち。回数・窓の値は本体に置かない。
- 前段の拒否の応答は、上の「429 などに分けるのは組込み先」を改め、`THRT-25` に合わせて組込み先の義務の文にした（上限を超えた後は、登録済みと未登録で同じ HTTP 429 `rate_limited`）。要求ごとの実装に答えを持たせる見分け方は Claude の案。
- 完了の側の招待の値の照合（`invitation/finish.rs` の `verify_registration_finish` の再送の照合と結び付けの照合。`pub(crate)`）は、口を呼ばない。対象外とする決定は無い。対象に入るかは未決で、残る検証の関数を扱う #6478 で一覧に書いて追う（案）。#6479 の走査は公開の関数が対象なので、この関数は見ない。
- `AttemptGate` の境界は、口を実装しない型（`()`）を渡せないことを `compile_fail` の doctest で確かめる（`compile_fail` を外して一度流すと `E0277` で落ちた）。限界: stable の `compile_fail` は失敗の理由を問わず、境界が `()` も実装しない別の trait に替わった場合は見つけない。
- 再監査を受けて、実装側の義務の「並列の要求」を「複数のインスタンス・プロセスからの並列の要求」に直した（`AUDB-27` の前提）。
- 同じく義務に、許可を他の要求・経路の検証に使わせないことを足した（`HOST-26` の使い回し 0 件・`D-2026-12-24-3` の (3)(b)）。`admit` 1 回を 1 試行として数え 1 回の許可を 2 回目以降の `admit` に使わない（再試行も新しい 1 回）・答えを実装に持たせるのは 429 の見分けのためだけ、の 2 点は Claude の案で、人の確認待ち。
- `attempt_gate` の使い方の例と、minimal-host の試験用の口 2 つ（`flow/mod.rs`・`ports.rs`）を、`admit` 1 回だけ許可する形に直した。2 回目が拒否になることは、例の doctest と `host26_one_admission_is_not_reused_by_a_second_attempt` で確かめる。core の試験の代替実装（`FakeAttemptGate`・`FixedGate`）は、答えを注入する道具なので変えていない。
- 限界: 型では使い回しを塞げない。上の例と試験は、組込み先の実装が使い回さないことの確かめではない（`HOST-26` を満たしたとは読まない）。

### 追記（2026-12-26。上の文は記録した時点のもの）

- 利用者の受け入れ（2026-12-26 02:19 UTC の一括の答え「推奨で」。個々の問いへの答えではない。`D-2026-12-26-1` の (3)(c)）: 今の 2 段の形で入れ、`InviteLookup` を公開するときに `check_invite_value` と `decide_invite_start` を 1 つの関数にまとめる。`D-2026-12-22-11` の (3)(c) に関わる緩める向きの読みである。
- 残る危険: `InviteValueChecked` は値にも要求にも結び付かない。ある要求の許可で得た印を別の値の判定に使うことが、型で止まらない。それまでは `decide_invite_start` の doc で、同じ要求の同じ値の照会結果だけを渡すと求める。
- 未決: #6479 の走査で `InviteValueChecked` を「前段を通ったことを示す公開の型 0 個」に数えるか。上の受け入れは、0 個と数えてよいという答えとは読まない（`D-2026-12-26-1` の (4)(c)）。
- 未決: 誰でも作れる公開の値 `AttemptDecision::Allow` の扱い。
- 未決: 上限超過でない拒否（接続不可・時間切れ・内部の誤り）の応答の形。追跡は #6478。
- 照会を公開するときに 2 段を 1 つの関数にまとめる件の追跡は #7982。

### 検証の結果（2026-12-26。手元の取り込みのコミット `257334c3` に `origin/main` の `9d9637e9` を取り込んだ作業ツリー）

- 版を上げる前（版だけを一時的に `0.0.1` に戻した木）の `make api-diff`: スクリプトの終了コード 1（`make` は 2）。項目は `check_invite_value` の引数の数・型引数の数・署名の変化だけ。`cargo semver-checks --release-type minor`: core は 206 pass・2 fail、`plugin-oidc` は指摘なし。
- 版を上げた後の `make api-diff`: スクリプトの終了コード 3（署名の変化 1 件。人の確認が要る）。4 crate とも走る検査が 0 件で、互換を示さない。`cargo semver-checks --release-type minor`: core は同じ 2 件、ほか 4 crate は指摘なし。
- `make lint`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 終了コード 0（6582 passed・0 failed・316 ignored）。1 回目は出力先に `CACHEDIR.TAG` が無く、`it-harness` の置き場の試験 1 件が落ちた。cargo が書くのと同じタグを置いて全体を流し直した（試験は変えていない）。
- この版の上げと検査の `security-auditor` の監査結果は PR 本文に書く。
