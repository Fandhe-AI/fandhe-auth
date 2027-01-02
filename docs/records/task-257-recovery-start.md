# TASK-257 復旧の開始の経路の記録（#1745）

〔モック〕の試験による記録。`LIFE-20`・`LIFE-23`・`LIFE-62`・`THRT-25` などを満たした・確定にしたという記録ではない（`ACPT-7`・`CG-2`）。
**停止中・削除済みの本人は拒否しない**（`LIFE-52`・`LIFE-54`。#2331）。公開・結線はしていない（`D-2026-12-31-3` の (3)(x)。公開の条件は #8321）。

## 経路

入口は `crates/core/src/recovery_code_redeem.rs` の非公開の `start_recovery_by_handle`（名前・置き場は仮称。`LIB-15`）。

1. セッション値を作る（乱数の失敗を入力の正誤と結び付けない）
2. ハンドルがあれば本人を 1 回引く。見つからなくても打ち切らない
3. 段 1 `verify_recovery_code`（前段の制限を問うのはここの 1 回だけ）
4. 時刻を読み直し、期限を「時刻 + 15 分」にする（既定かつ上限は `D-2026-12-31-3` の (3)(z)。設定が無い間の固定は Claude の案）
5. 段 2 `start_recovery_with_verified_codes`（コードの消費と発行の 1 操作。再試行しない）
6. 成功のときだけ平文を返す

## 受け入れの観点と試験

試験は `crates/core/src/recovery_code_redeem/tests/entry_tests.rs`。

| 観点 | 試験 |
| --- | --- |
| 返した値で復旧セッションとして認証できる | `a_handle_and_a_code_start_a_recovery_session` |
| 有効時間 15 分 | `the_session_lives_for_fifteen_minutes` |
| 誤ったコード・確認の印では開始せずコードが減らない | `a_wrong_code_starts_nothing`・`a_wrong_confirmation_starts_nothing` |
| ハンドルの登録の有無で拒否が変わらない | `refusals_do_not_depend_on_the_handle` |
| 前段の拒否・乱数の失敗・照会の失敗・開始の失敗 | `a_denied_attempt_looks_up_no_code`・`a_random_failure_touches_nothing`・`a_failed_lookup_starts_nothing`・`a_failed_start_returns_no_value` |
| 時刻の読み直し・桁あふれ | `the_time_is_read_again_before_the_start`・`an_overflowing_time_starts_nothing` |
| 1 回だけ・誤りの `Debug` | `a_code_starts_only_once`・`the_entry_error_debug_is_fixed` |
| 陰性対照 | `the_tally_reports_a_split_store`・`the_tally_reports_a_store_that_ignores_the_owner` |

コードの使用済み化と発行が 1 操作であることの根拠は、保存先の契約テスト（`crates/db-tests/src/contract/recovery_flow/`）で、
上の試験が示すのは開始の操作を 1 回だけ呼ぶことまで。

## 書き換えによる確かめ

入口を 1 か所ずつ壊し、`cargo test -p fandhe-auth-core --lib --locked recovery_code_redeem` が終了コード 101 になることを見た（壊した形は残していない）。

| 壊し方 | 落ちた試験の数 |
| --- | --- |
| 本人が引けないとき段 1 の前で返す | 1 |
| 時刻を段 1 の前に読む | 1 |
| 開始の失敗でも値を返す | 2 |
| 有効時間に 1 ms 足す | 3 |
| 値と関係のない `SessionId` を渡す | 3 |

## 工数

Claude の見積もり（`D-2026-12-09-2` の (3)(T-03)・`D-2026-12-22-10` の (3)(a)）: `LIFE-62`〜`LIFE-64` の分は #6340・#6341・#6342 の 3 件 × 2h = 6h（0.75 日）。
この段は元の 2h の枠の中とする。06 の合計には数えていない。

## 限界

- 〔モック〕の試験だけで、入口を PostgreSQL・`minimal-host` の保存先・実際の HTTP では流していない。
- 確認コードは試験用の印で見た。生成・照合・送信と、最初の要求の応答を分けないこと（`LIFE-63`）は #6340。
- ハンドルの照会は前段の制限より先に起きる（前段が本人を受け取る形のため）。
- 応答時間の差は測っていない（`THRT-29`）。本人への通知の記録は #2498。
- 入口は非公開なので `free_text_judgement_scan` の対象外。走査を通ったことを安全の根拠にしない。

## 人の確認待ち

- 入口の名前と置き場（`LIB-15`）
- `SessionId` の導き方（値の SHA-256 の小文字 16 進は仮置き。`TASK-213`・`TASK-504`）と、契約に書くか `RecoveryStart` にハッシュを持たせるか
- 公開の範囲を広げるとき、`free_text_judgement_scan` の表に `PrincipalHandle` の行が要る見込み（行の追加は利用者の承認）
- `pub` にするときは、`attempt_gate_scan` の `GATED` に 1 行が要る。`RecoveryStartPorts` は型引数の境界に口の名前が無く、
  「口を持つ公開の型は 0」の規則では検出されない。公開の形では、口の束を公開の型にしないか、境界を書いて走査に掛ける。

## 申し送り

- #6340: 確認の印と要求の ID の作り方、最初の要求の応答
- #8321: 公開の条件、「人の確認待ち」の 4 点、ハンドルの照会が前段の制限より先に走ること（制限に掛からない読み取りを
  組込み先の前段で抑える前提にするか、順を変えるか。`THRT-1`）
- #1746: 復旧セッションの用途の制限

## 流したコマンド

`main` の `061c3e842` を取り込んだ後のコードで流した。semver-checks の基準も `061c3e842`。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check`・`make build`・`make lint`・`make test`・`make check`・`make secret-scan` | 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --features fault-injection --test recovery_flow_contract_pg --test recovery_flow_pg --test recovery_start_concurrent_pg -- --ignored` | 0 |
| `cargo semver-checks -p fandhe-auth-core --baseline-rev 061c3e842 --release-type patch` | 0 |
| `make api-diff`（`cargo-public-api` が手元に無く未検証） | 2 |

セキュリティの確認は、実装した担当自身が OWASP Top 10 の観点で差分を見たもので、`security-auditor` の独立した監査ではない。

## #1746 復旧セッションの用途の制限

〔モック〕の試験による記録。`LIFE-29`・`LIFE-28`・`IRUI-15`・`SESS-38`・`SESS-45` の確定の範囲を広げた・満たしたという記録ではない（`ACPT-7`・`CG-2`）。

### 形

拒否そのものは前からあり、この段で足したのは 403 を出せる種類。`reauth_gate::resolve_session` が復旧のスコープを内部の理由 `RecoverySession` にし、
`fold()` が状態コード 403 の `ReauthGateRejection::RecoverySession` にする。スコープ未保存・未知・失効は `SessionInvalid` のまま。
API Key の操作は外向き 1 種類と監査の語を保つため、`SessionInvalid` へ写す。復旧セッションが成立するのは復旧の完了
（`ledger_append::complete_recovery_ledger_first`）。`session_logout::revoke_current_session` はスコープを見ず自分のセッションを終わらせる。
`session_value::authenticate_and_touch_session` は復旧セッションも認証する（スコープは保証しない）。

`D-2026-12-25-3` の (3)(c) と `D-2026-12-25-4` の (3)(f) は、復旧セッションの拒否を「セッションが無効」のままとしていた。
復旧セッションの分だけ、`LIFE-29` の 403 に合わせて変える（利用者の答え: 2027-01-02 02:44 UTC。#1746 の issuecomment-8297102019。
spec への記録は次の仕様の提出で行う）。（→ 追記: spec の `D-2027-01-02-1` の (3)(k) に記録された。）再認証を促すエラーを返さないことと、スコープ未保存の扱いは変えない。

### `TASK-236` の記録の表との関係

`docs/records/` の接頭辞 `task-236-` の付いた `reauth-freshness.md` の 8 章と 12 章の表の `SessionInvalid` から、
有効な復旧セッションを分けた。外向きの種類は `RecoverySession`（403。コードの語は無い。`LIFE-29`）。
再認証にも新しいログインにも送らず、新しい passkey の登録を続ける案内にする（Claude の案。画面は組込み先）。
スコープ未保存・未知・失効は `SessionInvalid` のまま。

### 試験

| 観点 | 試験 |
| --- | --- |
| 起点・窓・窓の設定の不正によらず 403、固定の出力 | `reauth_gate/tests.rs` の `life29_…` |
| 追加・再発行・削除・連絡先・招待の入口で成功 0 件・状態不変 | `recovery_use_tests::life_29_a_recovery_session_never_succeeds` |
| 同じ復旧セッションで完了が成立し、通常のセッションは拒否 | `…::life_29_the_same_recovery_session_completes_the_recovery` |
| 陰性対照（復旧のスコープを通常と読む保存先） | `…::the_tally_reports_a_store_that_widens_the_recovery_scope` |
| 期限切れ・使用済み・失効済みの復旧セッションは「セッションが無効」 | `…::life_29_a_dead_recovery_session_is_not_told_apart` |
| 書き込みまで行う 5 つの入口の外向きの写しも 403 の種類のまま | `…::life_29_each_entrance_keeps_the_outward_kind` |
| 招待の一覧は復旧セッションを認可の前に拒否 | `invitation_revoke/tests.rs` の `a_refused_list_reads_nothing_and_is_audited` |
| 招待の取り消し・再招待の発行・本人の状態の変更と削除・保存まで行う招待と再招待も、復旧の理由で拒否し書き込み 0 件（認可の口がある入口は問い合わせ 0 件） | 関門の拒否の一覧（`recovery` の 1 件）を回す各入口の試験。取り消し・状態の変更・保存の 2 入口には問い合わせの件数の確かめを足した |

### 書き換えによる確かめ

1 か所ずつ壊し、`cargo test -p fandhe-auth-core --lib --locked` が終了コード 101 になることを見た（壊した形は残していない）。

| 壊し方 | 落ちた試験の数 |
| --- | --- |
| `resolve_session` が復旧のスコープを通す | 22 |
| 復旧を `SessionInvalid` に戻す | 15 |
| スコープ未保存を `RecoverySession` にする | 12 |
| 403 を 401 にする | 3 |
| `fold()` が `ReauthRequired` に写す | 6 |
| 復旧の完了が通常のスコープを求める | 16 |

上の件数は、`main` の `ee605869e` を基準にした版で数えた。監査の指摘への対応で足した試験と、その後に取り込んだ `main` の試験は
含まない（数え直していない）。

### 限界と人の確認待ち

- 本体は HTTP を受けない。403 は種類が持つ値で、応答として出すのは組込み先。Cookie 経由と直接の区別は core に無いので、
  `LIFE-29` の経路別の件数を満たしたという記録ではない。画面側の直接の要求の確認は #4537。
- 名前（`RecoverySession`・`RecoverySessionRefused`）と、403 に添えるコードの語（`TASK-34`。置いていない）。

### 申し送り

- #1748: 復旧セッションで登録を始める入口と、そのための state の種類（`PKEY-14`）はまだ無い。
- #1747: 連絡先の変更の拒否が復旧の制限によることは `RecoverySession` で確かめられる。
- セッションの一覧・他の全失効・個別の失効は、復旧セッションを拒むが 403 の種類を持たない（`IRUI-15` の「他の操作」に当たるかは未決。決める人は利用者。追跡先: #8449）。
- 承認の画面の `session_valid` に、復旧セッションを真で渡さない前提がある（`TASK-177`・`TASK-238`）。
- 入口の公開・結線はしていない。公開の条件は #8321 のまま。

### 流したコマンド

`main` の `ee605869e` を基準にした作業ツリーで流した。semver-checks の基準も `ee605869e`。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check`・`make build`・`make lint`・`make check`・`make test`・`make secret-scan` | 0 |
| `cargo semver-checks -p fandhe-auth-core --baseline-rev ee605869e --release-type patch` | 0 |
| `make api-diff`（`cargo-public-api` が手元に無く未検証） | 未実行 |

保存の条件・SQL は変えていないので、PostgreSQL の試験は流していない。
セキュリティの確認は、実装した担当自身が OWASP Top 10 の観点で差分を見たもので、`security-auditor` の独立した監査ではない。

監査の指摘への対応（試験・コメント・記録）の後に、`main` を取り込んだ `5493ba0ba` を基準にした作業ツリーで流した分:

| コマンド | 終了コード |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked`（通過 4861・失敗 0・無視 2） | 0 |
| `cargo clippy -p fandhe-auth-core --all-targets --all-features --locked -- -D warnings` | 0 |
| `cargo fmt --all -- --check` | 0 |

足した試験は、次の形に壊して `--lib` の対象の 1 件が終了コード 101 になることを見た（壊した形は残していない）。
無効なセッションを `RecoverySession` にする（期限切れで失敗）。〔モック〕が使用済み・失効の復旧の行にも答える（使用済みで失敗。
失効済みの分だけが落ちることは単独では見ていない）。招待の一覧がスコープを見ない認証を使う。
関門が復旧のスコープを通す形に壊すと、取り消し・状態の変更（管理者・本人）・保存の 2 入口の試験 5 件が落ちる。

## #8449: 一覧・他の全失効・個別失効の拒否を 403 の種類にそろえる

2027-01-02 の追記。上の「申し送り」の #8449 の行（未決）は記録した時点の文で、書き換えない。この節が追記である。

### 位置づけ

- 進める根拠は「今後の確認は推奨で進める」という一括の指示（番号 391。#8449 の issuecomment-8299446610。Claude が書いた記録）で、この 3 操作への個別の答えでも承認でもない。利用者の確認の条件にはチェックを付けていない。
- `D-2026-12-25-3` の (3)(c) と `D-2026-12-25-4` の (3)(f) のうち、復旧セッションの分だけを変える。spec への記録は別の仕様の提出で行う（この変更では行っていない）。

### 形

- `SessionListDisplay`・`RevokeOthersError`・`RevokeOwnSessionError` に `RecoverySession` を足し、403 への写しは各型の `session_rejection()` だけに置く。

| 結果 | `session_rejection()` |
| --- | --- |
| `Invalid` | `SessionInvalid` の種類 |
| `RecoverySession` | `RecoverySession` の種類（403） |
| ほか（`Shown`・`Unavailable`・`Store`・`Refused`） | `None`（セッションの拒否の種類ではない。成功の意味ではない） |

- スコープ未保存・未知・失効・期限切れ・使用済みは「無効」のまま（`THRT-25`）。
- 変えていないもの: `revoke_current_session`（復旧セッションでも成立する）、保存先が失効の時点で返す拒否、関門 `reauth_gate` の判定。
- 戻すときは `session_rejection()` の `RecoverySession` の写し先を `SessionInvalid` にする。
- 2 ファイルが `ReauthGateRefusal` を使うので、`tests/external_strength_scan.rs` の `GATE_FILES` に足した（対象を広げる向き）。

### 観点と試験

| 観点 | 試験 |
| --- | --- |
| 有効な復旧セッションは 403 の種類で、照会・失効の呼び出し 0 件 | `session_list_display::tests::only_standard_scope_reaches_the_list`、`session_logout` の `an_unusable_current_session_revokes_nothing`・`a_current_session_without_the_standard_scope_revokes_nothing` |
| 死んだ復旧セッション（失効・期限切れ・使用済み）と未保存は「無効」 | `session_logout` の上の 2 件 |
| 写し | 各型の `only_session_refusals_carry_an_outward_kind` |
| 応答の模型は 403 で、`Location`・`Set-Cookie`・セッション値が無い | `page_tests::a_recovery_session_is_refused_without_a_redirect`・`list_page_never_contains_a_session_value` |
| 復旧セッションのログアウトは成立する | `old_value_tests::a_recovery_session_can_still_log_out` |

修正の前は `cargo test -p fandhe-auth-core --lib --locked session_` が終了コード 101（失敗 7。復旧の期待だけ）、後は 0。

### 書き換えによる確かめ

1 か所ずつ壊し、`cargo test -p fandhe-auth-core --lib --locked --no-fail-fast` の終了コード 101 を見た（壊した形は残していない）。

| 壊し方 | 落ちた試験の数（一覧 / 他の全失効 / 個別失効） |
| --- | --- |
| 復旧を `Invalid` に戻す | 6 / 1 / 1 |
| 復旧を通す | 6 / 1 / 1 |
| 未保存を `RecoverySession` にする | 4 / 1 / 1 |
| `session_rejection()` の復旧を `SessionInvalid` に写す | 3 / 1 / 1 |

`revoke_current_session` はスコープの口を受けないので、入口を「復旧を拒む」形に壊すとコンパイルが止まる。代わりに、模型の保存先が復旧の行の失効を拒む形に壊し、`old_value_tests` の 1 件が落ちることを見た。

### 流したコマンド

`main` の `3a0cea6bc` を基準にした作業ツリーで流した。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check`・`cargo clippy -p fandhe-auth-core --locked -- -D warnings`（`--all-targets --all-features` の形も） | 0 |
| `cargo test -p fandhe-auth-core --locked --no-fail-fast`（通過 4894・失敗 0・無視 2） | 0 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan` | 0 |
| `cargo semver-checks -p fandhe-auth-core --baseline-rev 3a0cea6bc --release-type patch` | 0 |

SQL と保存の条件は変えていないので、PostgreSQL の試験は流していない。
セキュリティの確認は、実装した担当自身が OWASP Top 10 の観点で差分を見たもので、`security-auditor` の独立した監査ではない。

### 限界と人の確認待ち

- 〔モック〕の試験で、`LIFE-29`・`IRUI-15` などを満たした・確定にしたという記録ではない（`ACPT-7`・`CG-2`）。応答を出すのは組込み先。
- 列挙子と `session_rejection()` の名前、403 に添えるコードの語（`TASK-34`。置いていない）、3 操作をそろえたことの最後の確認。

## #1747 連絡先の変更の拒否

〔モック〕の試験による記録。`LIFE-29`・`SESS-45` の確定の範囲を広げた・経路別の件数を満たしたという記録ではない（`ACPT-7`・`CG-2`）。
本番のコード・公開 API・SQL は変えていない。

### 経路の当て方（Claude の読み。人の確認待ち）

本体の連絡先の変更の入口（`contact_change::change_contact_with_session`）が受けるのは提示された値だけで、認証済みのセッションを
受ける入口は無い。PoC-8 の「直接」は、認証済みの復旧セッションを操作へ直に渡し、操作の側がスコープで拒むことを見る形で、
下の「直接」とは違う。その形は今の型では作れず、書き込みの条件（#1734）ができるまで試せない。そこで次のように当てた。
下の 2 経路は同じ関門を通る。

| 経路 | 試験での形 |
| --- | --- |
| Cookie 経由 | Cookie の行を `SessionCookieAttributes::read_session_value` で読み、入口へ渡す（試行のたびに読む） |
| 直接 | 読み取りを通さず、値から作った `PresentedSession` を入口へ渡す |

`ContactChange` を作る箇所が関門の後の 1 つであることは、走査 `crates/core/tests/important_operation_gate_scan.rs` を引く（発見的な走査）。
#1746 の節の「Cookie 経由と直接の区別は core に無い」は変わらない。足したのは Cookie の値の読み取りを通す試験で、HTTP の経路ではない。
CSRF の Gate は模型に入れていない（拒否が同じ 403 で、理由が分からなくなるため）。

### 試験

試験は `crates/core/src/reauth_gate/stale_session_tests/recovery_use_tests.rs`。

| 観点 | 試験 |
| --- | --- |
| 両方の経路で 100 回ずつ、成功 0 件・復旧の制限の拒否 100 件・状態の変化 0 件。後もセッションは有効 | `life_29_a_contact_change_is_refused_on_each_path` |
| 陽性対照（通常のセッションは両方の経路で成立） | `a_standard_session_changes_the_contact_on_each_path` |
| 陰性対照（復旧のスコープを通常と読む保存先では成功を報告） | `the_contact_tally_reports_a_store_that_widens_the_recovery_scope` |

### 書き換えによる確かめ

1 か所ずつ壊し、`cargo test -p fandhe-auth-core --lib --locked recovery_use_tests` が終了コード 101 になることを見た（壊した形は残していない）。
上の #1746 の表とは絞り込みが違うので、件数は比べられない。

| 壊し方 | 落ちた試験の数（8 件中） |
| --- | --- |
| `resolve_session` が復旧のスコープを通す | 3 |
| 復旧の拒否を `SessionInvalid` に戻す | 3 |
| `fold()` が復旧を `ReauthRequired` に写す | 3 |
| `read_session_value` が常に `None` を返す | 3（足した 3 件） |

### 限界と申し送り

- 実際の HTTP・ブラウザ・PostgreSQL では流していない。
- 同じ復旧セッションを繰り返し使う（試行ごとに作り直していない）。
- 拒否の監査の記録は見ていない（入口に記録の口が無い。#7992・#2122）。
- 経路の一覧 `PATHS` は手で書いたもので、入口が増えても落ちない。入口の増加は上の走査が見る。
- #1734: 連絡先の変更の書き込みの契約はまだ無い。書き込みの側で、操作中のセッションが通常のスコープであることを確かめる条件はそこで試験する。
- #4537: 画面の側の直接の要求が 403 になることの確認。

### 流したコマンド

基準は `main` の `b9b90380d`。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check`・`make build`・`make lint`・`make check`・`make secret-scan` | 0 |
| `cargo test -p fandhe-auth-core --locked`（通過 4892・失敗 0・無視 2） | 0 |
| `make test`（通過 8845・失敗 0・無視 502） | 0 |

公開 API を変えていないので、semver-checks・api-diff は流していない（版も上げない）。保存の条件・SQL を変えていないので、
PostgreSQL の試験は流していない。
セキュリティの確認は、実装した担当自身が OWASP Top 10 の観点で差分を見たもので、`security-auditor` の独立した監査ではない。
