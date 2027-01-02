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
- 引数は総称型（`G: AttemptGate + ?Sized`）で受ける。検証の関数が検証の直前に 1 回呼び、許可を外へ返さない。`HOST-21` の一覧には足さない。本体の試験は仕組みまで（2026-12-24。#6475 のコメント。spec への記録はまだ）。（→ 2026-12-28: `D-2026-12-24-3` の (3)(a)〜(c) に記録された。上の文は記録した時点のもの）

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

## 3/8 残りの検証の関数（#6478）

### 結論と調べ方

- この段で新しく結線した関数は 0 件。前提が名指す復旧コード・ユーザーコード・TOTP・メール／SMS のコード・確認コードの検証の入口は、core にまだ無い。関数の署名と本体は変えていない。
- 調べた base は `3b944f6c`。`HOST-26` が引く行の ID で `crates/*/src` を grep し、提示された秘密を消費・比較する操作（下の (b)〜(d) の名前）の、試験以外の呼び出し元を grep した。`verify`・`check`・`consume` 等で始まる関数名の一覧にも目を通した。
- 型の側からも確かめた。`PresentedRecoveryCode`・`PresentedReinvitation`・`AuthCodeValue`・`PresentedRefresh`・`UserCode`・`LowEntropyHmac`・`DeliveredCode` などを定義の外で使う箇所に、照会や消費をする本体の検証の入口は見つからなかった。`PresentedInvitation` は 完了の側の照合（(b)・(c)）も使う。
- spec の本文は共有の checkout の `docs/spec`（HEAD `9d9f12c5`）を読んだ。この repo の pin は `70fde470` で、2 つの差は確かめていない。
- 以下の区分はすべて Claude の読みで、決定ではない。`HOST-26` を満たしたとは読まない。

### 一覧

(a) 結線済み: `check_invite_value`（`check_value_reason` の中で 1 回）と `redeem_invite_start`（`pub(crate)`。同じ 1 回を通る）。第 2 段の `decide_invite_start` は口を呼ばない（#7982）。引く行は `THRT-19`（招待の受け取り）と、`THRT-6` の招待の部分。

(b) 実装があり、対象に入るかが未決（結線していない。公開の口か本番の経路につなぐ前に伺う）:

| 関数（`pub(crate)`） | 入ると読む材料 | 入らないと読む材料 |
| --- | --- | --- |
| `verify_registration_finish` と `complete_registration`（`invitation/finish.rs`） | 前者は招待の値を再送の照合と結び付けの照合（`bind_registration`）で確かめ、後者は `redeem_invitation` で消費する（後者の呼び出し元は試験だけ） | 開始の側で口を通る。完了でも呼ぶと 1 回の登録で 2 回数え、確定済みの再送（`LIFE-11`）も数える |
| `verify_api_key_recorded`（`api_key/audit.rs`。中で `verify_api_key` を呼ぶ） | 根拠が引く `AMTH-1` が方式に API Key／PAT を挙げ、検証の前に上限が掛かることを前提に引くとする | 前提の例に API Key は無く、`AMTH-15`〜`AMTH-24` の各行の全文に試行の制限の記述は見当たらない（`AMTH-19` の「上限」は期限の上限、`AMTH-18` が引く `THRT-25` は応答の同形）。口は成否を受けないので正しいキーも 1 試行になる。結線には `AttemptKind` の列挙子が要る |

(c) 部品と、部品を使う別の入口:

- `consume_state`・`consume_login_state`・`consume_finish_state_id`・`consume_finish_state`・`consume_state_text`（`passkey_state`）は部品。`consume_finish_state` と `consume_state_text` は文字列の `state_id` を受け、今の呼び出し元は前者が試験だけ、後者が `consume_login_state` と試験。部品に口を足すと、入口（#1783・#1920）ができたときに 1 試行で 2 回呼ぶ。
- `consume_finish_state_id` の今の呼び出し元（試験以外）は `verify_registration_finish`・`finish_passkey_add`（`passkey_add.rs`。`pub(crate)`）・`consume_finish_state` の 3 つ。`finish_passkey_add` は直近の認証を条件にした credential の追加で、(e)・(f) に挙げた行の全文を追加・登録の語で確かめ、追加の応答の検証を挙げるものは見当たらないので、対象外と読む。(b) の伺いに含める。
- `UserCode::normalize`、`low_entropy_hmac`・`keyless_hash` の比較、`invitation/binding.rs` の照合、`verify_api_key` は部品。口は、これを使う入口が 1 回だけ呼ぶ。
- `exchange_approval_once`（`approval_exchange.rs`。承認済みの要求の ID で 1 回だけ交換する）と `check_public_code_exchange`（`client_registry/public_exchange.rs`。public クライアントの交換を受け付けるかの判定で、コードの照合はしない）は、どちらも `pub(crate)` で、試験以外の呼び出し元は見つからない。トークンエンドポイント（`THRT-22`）の部品と読み、口は入口（(e)）が呼ぶ。

(d) 保存の操作（公開の契約。本体の検証の関数ではないと読む）: `RecoveryCodeStore` の `consume_recovery_code`・`find_recovery_code_owner`、`RecoveryFlowStore::start_recovery`・`complete_recovery`、`InvitationStore` の `redeem_invitation`・`redeem_reinvitation`（提示された招待・再招待の値を受け取って消費する）・`match_registration_attempt`、`AuthCodeStore::exchange_auth_code`、`TokenStore::rotate_refresh`、`DeviceRequestStore::exchange_device_request`（要求の ID で交換する）、`WebauthnStateStore::consume_webauthn_state`、試験専用の `adapter-pg` の `consume_recovery_code_in`（`ApiKeyStore::lookup_api_key` は `pub(crate)` の trait）。公開の操作は口を通らずに呼べるので、#6479 の走査で数えるかを #6479 の計画で伺う。セッションの値（`PresentedSession`）と保留した認可要求の鍵（`PendingAuthzKey`）を受け取る操作と、許可の ID を受け取る `EnrollmentStore::consume_first_passkey_grant` は、`HOST-26` が引く行の検証に当たらないと読み、挙げていない。

(e) まだ実装が無い（残り）。下の検証のうち、対応する `AttemptKind` の列挙子があるのは復旧コード（`RecoveryCode`）で、再招待に `Invitation` を使うかは未決。ほかは足す段で末尾に足す。移管済みの ID は、上限の実行が組込み先で、当たる本体の検証を示すために引く。

| 検証 | 引く行 | 入れる issue |
| --- | --- | --- |
| 復旧コードの検証・消費（`RecoveryCode`） | `THRT-1`・`THRT-2`・`THRT-18`・`IRUI-14` | #1740・#6340 |
| 復旧の確認コード | `LIFE-63` | #6340 |
| ユーザーコードの照会 | `THRT-4`・`THRT-5`・`THRT-24`・`DGRT-16`・`DGRT-19` | #2910（保留中）。照会の入口を作る issue は未確認 |
| TOTP | `THRT-31`・`AMTH-7` | #5614（保留中） |
| メール・SMS のコード | `THRT-32`・`AMTH-10` | #5634。提出の照合の段は未確認 |
| 招待の確認コード | `LIFE-16`・`IDLK-15` | #4139・#5550 |
| ログイン | `THRT-3`・`THRT-12`・`THRT-13`・`CSRF-45` | #1782・#1783 |
| 再認証 | `OPRV-30`・`THRT-15`・`THRT-17`（`THRT-13` も当たる） | #1920 |
| クライアント認証 | `THRT-20`・`THRT-21` | #3556（保留中） |
| トークンエンドポイントの提出（認可コード・refresh・デバイスコード） | `THRT-22` | #3579・#3233。refresh の入口を作る issue は未確認 |
| 再招待の値の受け取り | `THRT-19`（再招待に当たるかは未確認。`rate-limit.md` に再招待の語は無い） | #2307・#2308 |

追記（2026-12-26。上の表は記録した時点のもの）: #1740 で、復旧コードの検証（`recovery_code_redeem` の段 1。crate 内で本番の呼び出し元はまだ無い）に口を結線した。消費の段では口を呼ばない。確認コードの検証は #6340 に残る。

(f) 検証の関数を持たないと読んだ行:

- 計数・単位・値・記録・送信元の上限: `THRT-9`・`THRT-26`・`THRT-30`・`AUDB-27`・`CSRF-18`・`CSRF-43`・`CSRF-52`・`AAUD-39`・`OPRV-24`・`LIB-1`
- 上限に達した後の判定と表示: `LGUI-12`
- 移管済み（実行は組込み先）の行のうち、計数・待ち時間・通知の規則と、発行の要求の上限（検証ではないと読む）: `THRT-7`・`THRT-8`・`THRT-10`・`THRT-11`・`THRT-14`・`THRT-23`

移管は上限の実行の置き場の話で、本体の検証の関数が無いことは意味しない。検証に当たる移管済みの行は (a)・(e) に挙げた（`THRT-12`・`THRT-15`・`THRT-18`・`THRT-19`・`THRT-20`・`THRT-22`・`THRT-24`。`THRT-6` は複数の入口にまたがる）。

追記（2026-12-31）: クライアント認証の結線は `TASK-305` の記録の 2/6。

### 検証の関数を足す段への引き継ぎ

- 口は入口で 1 回だけ、値を見る前に呼ぶ。部品には足さない。
- `G: AttemptGate + ?Sized` で受けて `match` し、許可を外へ返さない。
- 種類は `AttemptKind` の末尾に足す。本人 ID は、検証の前に分かっているときだけ渡す。
- 拒否なら検証・照会・消費が 0 件、呼び出し 1 回、種類と本人の一致の試験を、同じ PR で足す（手本は `invitation/tests/redeem_tests.rs`）。

### 上限超過でない拒否の応答の案（決定ではない）

口は許可か拒否だけを返し、口の失敗も拒否になる。本体の戻り値は `InviteInvalid` の 1 種類なので、理由を知るのは要求ごとに作る組込み先の実装だけである。

| 案 | 内容 | 長所 | 代償 |
| --- | --- | --- | --- |
| A（推奨） | 上限超過は今のとおり 429 `rate_limited`。接続不可・時間切れ・内部の誤りは 503（戻る時刻が分かるときだけ `Retry-After`）。公開の型は足さず義務の文だけ足す | 障害が、試行のしすぎや招待の無効と混ざらない。公開 API は変わらない | 見分けは組込み先の実装に頼り、型では強制できない |
| B | 拒否は全て 429 | 形が 1 つ | 障害中に、試行していない人へ「多すぎる」と返す |
| C | 上限超過でない拒否は招待の無効と同じ 401 | 今の戻り値のまま写せる | 有効な招待を無効と伝える |
| D | `check_invite_value` に前段の拒否を区別する公開の誤りを足す | 型で分けられる | 破壊的変更。口の答えを持つ公開の型になり、#6479 の走査と `D-2026-12-24-3` の (3)(b) に触れる |

- どの案でも応答は招待・ハンドルの有無で変えず（`THRT-25`）、本文に内部の理由を書かない。口は値を見る前に呼ぶので、この拒否は値の有効性に依存しない。
- 出典（2026-12-26 に確認）: RFC 6585 の 4 章（429。`Retry-After` は任意。原文のテキストを読んだ）。RFC 9110 の 15.6.4（503）と 10.2.3（`Retry-After`）。15.6.4 の字句は一時的な過負荷・保守で、口の失敗に当てるのは読み。OWASP の Authentication Cheat Sheet の「Authentication and Error Messages」（誤りの応答の一様化。要約の道具を通して読み、逐語は確かめていない）。
- `AVLB-22` の 503 は前提が違うので、近い先行の形としてだけ引く。
- 案 A の義務の文は、答えが出るまで doc に足さない。

### 利用者への伺い（答えはまだ無い）

1. `verify_registration_finish`（と `complete_registration`）は `HOST-26` の対象か。Claude の案は、開始の側で 1 回通るので対象外とし、公開の口につなぐ前に決める（`finish_passkey_add` を対象外と読んだことも併せて）。
2. `verify_api_key_recorded` は対象か。対象なら `AttemptKind` に列挙子を足す別の段が要る。
3. 応答の形は案 A でよいか。よければ義務の文を doc に足す段を作る。
4. (d) の保存の操作を #6479 の走査で数えるか（#6479 の計画のとき）。

この段が閉じた後の追跡先は親の #6475（`TASK-815`）とする。(e) の各 issue への追記と起票はこの段では行わない。

### 限界と検証の結果

- 調べ方は名前と行の ID の grep で、漏れが無いことの証明ではない。公開の関数の走査は #6479、使い回しの試験は #6481、後から足す関数への走査は #6482。
- 振る舞いを変えないので、試験は足していない。
- 2026-12-26、`origin/main` の `3b944f6c` にこの段の変更を載せた作業ツリーで実行した。
  - `make check`・`make lint`・`make build`・`make secret-scan`: 終了コード 0（`secret-scan` は 0 件）。
  - `make test`: 終了コード 0（6596 passed・0 failed・316 ignored）。
  - `cargo test -p fandhe-auth-core --doc --locked`: 終了コード 0（128 passed と 252 passed、0 failed）。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。

## 4/8 公開の関数と型の走査（#6479）

記録は [attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md)。

## 5/8 口の実装と許可を作る箇所（#6480）

記録は [attempt-gate-scan-task-815.md](attempt-gate-scan-task-815.md) の「5/8」の節。

## 6/8 許可の使い回し 0 件の試験（#6481）

記録は [attempt-gate-reuse-task-815.md](attempt-gate-reuse-task-815.md)。

## 7/8 後から足す検証の関数に掛かる走査（#6482）

記録は [attempt-gate-later-task-815.md](attempt-gate-later-task-815.md)。

## 8/8 CI の確かめ（#6483）

[attempt-gate-later-task-815.md](attempt-gate-later-task-815.md) の「8/8」の節。

## 追記: 2 段を 1 つの関数にまとめた（#7982。上の文は記録した時点のもの）

根拠は `D-2026-12-27-1` の (3)(f)。事実だけを書き、`HOST-26` を満たしたとは読まない（`ACPT-7`）。

- 公開の入口は `verify_invitation` の 1 本。口 → 形 → `InvitationStore::find_invitation` → 判定。口の拒否・値なし・形の不正では照会しない。書き込みは 0 回（`invitation/tests/verify_tests.rs`）。
- 結果 `VerifiedInvitation` は検証した値を持つ。1 回の許可で得た結果を別の値に使う道は無くした。`check_invite_value`・`decide_invite_start`・途中の型・`InviteLookup`・`redeem_invite_start` は削除した。
- 拒否は `InvitationVerifyError::Invalid` の 1 種類。保存先の失敗は種類を捨てて `LookupFailed`。上の「拒否の返し方」の代償（前段の拒否を戻り値で区別できない）は変わらない。
- 照会は必須のメソッド（既定の実装は無い）。契約は `crates/core/src/db_contract/invitation.rs` の doc、表は `contract::invitation::lookup`（5 件）。失効の行は、置く操作が契約に無いので表では見ない。
- 残る限界: 組込み先の口が許可を使い回すこと、`find_invitation` を直接呼んで口を通らないことは、型で防げない。`find_invitation` は走査の表で判定待ち。
- 走査の G3 の例外は 1 件だけ（`core/src/invitation.rs`・`VerifiedInvitation`・`invitation`）。理由は、後の段が検証した値を使うため。最後の結果の型は「前段を通らずに使える公開の口が 0 個」に数えない。
- 走査の表は 187 行から 188 行（`decide_invite_start` を外し、`VerifiedInvitation::invitation` と `find_invitation` を足した）。判定待ちは 35 のまま。
- 版の上げと差分検査・監査は [t815-verify-invitation.md](t815-verify-invitation.md)。
