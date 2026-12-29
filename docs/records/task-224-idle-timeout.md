# TASK-224 無操作の期限

## 1/8（#1132）: 無操作の期限の長さを行に持つ

根拠は `SESS-19`・`SESS-24`・`D-2026-12-25-3`（(3)(f)(g)）・`D-2026-12-22-10`（(3)(a)(b)）。どの行も満たしたとは記録しない（`ACPT-7`）。

### 範囲

| 対象 | この段の扱い |
| --- | --- |
| `insert_session`・`rotate` が作る行 | 作成時の長さ（`idle_timeout_ms`）を書く |
| `authenticate_session` | 「現在 < 期限」に加え「現在 < 最終操作の時刻 + 行の長さ」。桁あふれは拒否 |
| 操作の定義 | 変えない（#1133） |
| `touch_session` の条件 | 変えない（#1134） |
| refresh の回転 | 変えない（#1135） |
| 最終操作の更新の間引き | 変えない（#1136・#1137） |
| 設定の変更・時計の差の試験 | 足さない（#1138） |
| `list_principal_sessions`、再認証の記録・更新・スコープの保存、`ActingSessionCondition`、コードの交換 | 変えない（拒否し一覧に出さないと決定。#8096） |

### 途中の状態

- 利用者の決定（2026-12-27）: 無操作の期限が切れたセッションは、refresh の回転でも拒否して最後の操作の時刻も更新しない（#1135）。ほかの操作でも拒否し、本人の一覧には出さない（#8096）。失効には条件を足さない。
- #1134 まで `touch_session` は無操作の期限を見ない。無操作の期限が切れた行にも直接呼べば最終操作の時刻が進み、照会がまた通る。
- 照会以外の操作は、無操作の期限が切れた行も有効として扱う。見ていない操作は、refresh の回転・コードの交換・一覧・再認証・値の入れ替え・認証時刻の読み取り・スコープの保存・重要な操作の条件。追跡は #1134・#1135・#8096。

### 行を直接作る経路（提案。人の確認待ち）

復旧セッションと試験の準備の行は、長さを「絶対期限 − 作成時刻」（最小 1）と上限（1 時間）の小さい方にする（監査の指摘の後）。
`RecoveryStart` の形は変えていない。復旧セッションに設定の長さを使うかは未決（決める人は利用者）。
参照実装の表は、長さが 0 より大きく 1 時間以下の `CHECK` を持つ。上限の値が core と同じことは試験で確かめる。

### 未決（決める人は利用者）

- 復旧セッションに設定の無操作の長さを使うか。
- 名前（`idle_timeout`・`idle_timeout_ms`・`session_idle_cases`・`IdleTimeoutTooLong`・`IdleTimeoutTooShort`）。

### 限界

- 復旧セッションの行の長さが上限（1 時間）を超えないという義務は、契約テストが見ない（#8096）。

### 参照実装の差

PostgreSQL の参照実装は「最終操作の時刻 + 行の長さ」が `bigint` を超えると、`None` ではなく保存先の誤りになる（通さない向き）。
そうなる行は試験の準備の行でだけ作れる。

### 版の検査

- base `c16c4c0fa`（`origin/main`）、head はこの段のコミット（版を上げる前は未コミットの作業ツリー）。
- `cargo semver-checks --baseline-rev c16c4c0fa --release-type minor`: `core` は `SessionRecord::at_login`・`at_login_without_active_auth` の引数の数の変化だけで不合格。`secret`・`db-tests`・`client`・`plugin-oidc` は指摘なし。
- `make api-diff` はローカルに `cargo-public-api` が無く実行できなかった（終了コード 2）。このため版を 0.0.6 に上げた根拠は `cargo semver-checks` の結果である。

### 流した確かめ（2026-12-26。版を上げた後の作業ツリー）

- `make build`・`make test`・`make check`・`make lint`・`make db-contract`・`make secret-scan`: 終了コード 0。
- Docker を使う試験（`#[ignore]`）: `it-harness` は終了コード 0。`adapter-pg` は `make it-db` を一度に流さず、試験ファイルごとに分けて流し、全ファイルの合格を確かめた（版を上げる前で、`main` の取り込み前の作業ツリー）。
  コミット `9bf25298c` では、セッション系と `minimal_host_pg`・`principal_scope_pg` の 14 ファイルを流し直し、55 件合格・失敗 0（終了コード 0）。ほかのファイルは流し直していない。
  分けて流す途中で、コンテナの起動の失敗（`principal_scope_pg`）と、直す前の形の deadlock が 0 件（`refresh_deadlock_repro_pg`）が 1 回ずつ出て、流し直しで通った。
- 検知力（メモリの代替の `session_idle_cases`）: `<` を `<=`、条件の削除、行の値の代わりに固定の 1 時間、起点を作成時刻にする、の 4 つで落ちることを確かめ、元に戻した。
- 検知力（絶対期限。レビュー指摘の後）: メモリの代替の `authenticate_session` から `valid(now_ms)`（未失効と「現在 < 期限」）の条件を外すと、直す前は `sess_12_renewal`・`oprv_26_renewal_count` が通った（無操作の期限が絶対期限と同じ時刻で、先に拒否していた）。2 つの表の絶対期限を無操作の期限より短く（55 分）直した後は 2 件とも落ちることを確かめ、元に戻した。更新の拒否（`renew_session_value`）はこの段で無操作の期限を見ないため、該当の表は変えていない。
- 版を上げた後の `cargo semver-checks --release-type minor` は、`core` が同じ 2 関数だけを指摘し、`db-tests` は指摘なし。

### 確かめていないこと

- 参照実装・メモリの代替・fake の合格は、組込み先の実装の合格ではない。
- `security-auditor` への委譲の監査は実行していない（実装の担当が自分で差分を見ただけ）。

### 入れ替えで作る行の確かめ（2026-12-26。上の確かめの後）

- `session_idle_cases` に `SESS-19/rotate-new-row-keeps-idle`（仮称）を足し、表は 4 件になった。長さ 60 分の行を 30 分の行へ入れ替え、新しい行が 30 分で切れることを見る。表を流すには `rotate_session_with_notice` の実装が要る。
- 検知力: 偽の実装で入れ替えの行だけ固定の 1 時間を書くと、このケースだけが落ちる。
- `cargo test --locked -p fandhe-auth-db-tests -p fandhe-auth-minimal-host` と、参照実装の `session_idle_cases_pass_on_reference_impl`（Docker）は終了コード 0。

### `origin/main` の取り込みと値の入れ替えの確かめ（2026-12-27。上の確かめの後）

- 取り込み: main で足された `SessionRecord::at_login` の呼び出し（`invitation/issue.rs`・`session/write_record.rs`・`adapter-pg` の試験 2 ファイル）に長さを渡した。`write_record.rs` の行の寿命は、期限切れの拒否が無操作の期限と同じ時刻にならないよう 30 分にした。
- `session_idle_cases` に `SESS-19/renew-value-keeps-idle`（仮称）を足し、表は 5 件になった。長さ 30 分の行の値を `renew_session_value` で入れ替え、作成から 30 分で切れることを見る。
- ID の印は、同じ領域の再認証・認証の表とも、認可コードの拒否の表（#8007 の `0x91`〜`0x9D`）とも重ならないよう `0x71`〜`0x75` にした。
- ほかの領域の偽の実装（`session_write_record_fake.rs`・`invitation_issue_fake.rs` など）は無操作の期限を持たない。この表を流さず、照会は期限の中だけで呼ぶため。検知力は `session_idle_fake.rs` で見る。
- 検知力（値の入れ替え）: `session_idle_fake.rs` で、長さを固定の 1 時間・「絶対期限 − 作成時刻」に付け直す形と、最後の操作の時刻を進める形が、新しいケースだけで落ちる。
  メモリの代替の `renew_value` と参照実装の入れ替えの SQL に固定の 1 時間の書き込みを一時的に足すと、どちらも落ちることを確かめ、元に戻した。
- 件数: 取り込み後の `suite::session` は 17 表 63 件（メモリの代替で不合格 0。〔モック〕）。
- 取り込んだ `main` は `56c6dadf3`。`cargo test`（6 crate。合格 5978・不合格 0・`#[ignore]` 288）・`cargo check`・`clippy -D warnings`・`fmt --check`・`make db-contract`・`make secret-expose`・`editorconfig-checker` は終了コード 0。
- `adapter-pg` の Docker の試験は全ファイルを流した。コンテナの起動の失敗（`StartFailed`）になったファイルは流し直し、全て合格した。

### 監査の指摘の直し（2026-12-27）

- 復旧セッション・準備の行の長さを上限（1 時間）以下にし、参照実装の表に `CHECK` を足した。上限を外す変異で、メモリと参照実装の復旧の試験が落ちることを確かめ、元に戻した。
- `session_clock_skew_pg.rs` の準備の行は作成から 24 時間後が期限で、上限の後は無操作の期限で先に切れていた。期限の 1 分前まで延長を重ねて絶対期限だけで決まる形にし、食い違い 0 件の試験に通る組と拒否の組の数の確認を足した。
- 直しの後の確かめ: `fmt --check`・`clippy --tests -D warnings`（4 crate）・`core`／`db-tests`／`minimal-host` の試験（合格 3986・不合格 0）・`adapter-pg` の時計のずれの試験（3 件）と行を置く側の試験 28 ファイル（79 件）は終了コード 0。延長を外すと時計のずれの 3 件が全て落ちることを確かめ、元に戻した。`adapter-pg` の全件は、次の `main` の取り込みの後に流す。

### `main`（`351c489a`）の取り込み（2026-12-27。上の確かめの後）

- 期限の範囲の表（#8050）の上限超のケースは、期限の 1ms 前（作成の 24 時間後）の照会が無操作の期限でも拒否されるため、作成時刻で読む形にした。照会の確認だけを残すと、直す前は上限超の行を見逃し、直した後は落ちることを確かめ、元に戻した。
- 件数: `suite::session` は 18 表 66 件（メモリの代替で不合格 0。〔モック〕）。
- 取り込み後の確かめ: `cargo check --workspace`・`clippy --tests -D warnings`（4 crate）・`fmt --check`・`editorconfig-checker` は終了コード 0。4 crate の試験は合格 5595・不合格 0。`adapter-pg` の Docker の全件は合格 294・不合格 1（`outbox_lease_sigkill_pg` の回復時間の計測が、負荷の高い状態で「kill の前に貸出中の行が無い」で失敗。この変更はこの試験の経路を触っていない）。

### `main` の取り込みの続き・監査・版の上げ直し（2026-12-27。上の文は記録した時点のもの）

- 上の「監査は実行していない」は、その時点のもの。その後に `security-auditor` の監査（AI による一次監査で、安全の確定ではない。`CG-2`）を 3 回行った。1・2 回目の指摘は直した。3 回目（`351c489a` の取り込みの後）は高 0・中 3・低 3 で、中 3 件は全て以前からの不足（この変更で悪化していない）。
- 以前からの不足と追う先: `touch_session` が無操作の期限の切れた行も延ばす（#1134）、refresh の回転が切れたセッションでも通る（#1135・#2954）、認可コードの交換・重要な操作・再認証・値の入れ替え・一覧が無操作の期限を見ない（#8096）。後の 2 つは拒否すると決まっている（`D-2026-12-27-2` の (3)(a)）。
- この 3 件を持ち越したままこの PR をマージしてよいと、利用者が 2026-12-27 07:02 UTC に答えた（2 つの伺いへの一括の答え「推奨で」。緩める向き。この PR に限る。仕様への記録は次の仕様の PR で行う）。（→ 2026-12-28: `D-2026-12-27-3` の (3)(b) に記録された。上の文は記録した時点のもの）
- `outbox_lease_sigkill_pg` の失敗は、`main` だけの写しでも同じ箇所で起きるので、この変更によるものではない。知らせの欠け・余りは 0 件で、#8102 で追う。
- 版: 上の「0.0.6 に上げた」は、並行の PR が先に 0.0.6〜0.0.8 へ上げたので使わない。`main` を取り込んで版を `main` と同じにした状態で差分検査を流してから、1 つ上げ直す（`AGENTS.md` の 2026-12-25 の追記・`task-717-version-bump.md`）。
- 差分検査（`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`、0.52.0）: base `8c97f7570f0806276974d81968dee6e262f7abc5`（`main`。0.0.8）・head `c8aedbc03682bd9b422f0c9f17abe85459e15938`（版を上げる前。0.0.8）で、core は `SessionRecord::at_login`・`at_login_without_active_auth` の引数の数の変化（`method_parameter_count_changed`）だけ。secret・db-tests・client・plugin-oidc は 0 件。意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた。その後に 0.0.9 へ上げた。上げた後の結果は PR 本文に書く（この記録は自分自身の head を書けない）。
- 版を上げると CI の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。この低下を受け入れるかは人が判断する。

### 最終の確かめと監査の 4 回目（2026-12-27。上の文は記録した時点のもの）

- 対象は `64b718fd8a2a41368ea84fe4d040c6463951fbaa`（`main` の `8c97f7570` を取り込み、版を 0.0.9 に上げた形）。その後に変えたのはこの記録だけ。
- `make check` の中身の 16 種・`make lint`・`make secret-scan`・`make secret-expose`（呼び出しの総数 201）は終了コード 0。7 crate の試験は合格 6293・不合格 0・ignored 305。
- `adapter-pg` の Docker の全件（116 ファイルを 2 回に分けて流した）は合格 296・不合格 1。不合格は `refresh_deadlock_repro_pg`（直す前の形で deadlock が起きることの再現）で、deadlock が 0 件だった。単独で 4 回流し直すと 4 回とも合格（134・114・85・168 件）。直す前の形は試験の中の非公開の保存先にだけあり、この変更はそのロックの取り方を変えていない。
- `outbox_lease_sigkill_pg` は今回は合格した（#8102 の現象は出なかった）。
- 件数: `suite::session` は 18 表 67 件（一覧の表が 4 件から 5 件になった。上の 66 件はその前の数）。
- 監査（AI による一次監査。`CG-2`）の 4 回目は、この変更の分が高 0・中 0・低 3、以前からの中が 3（上の 3 件で、悪化なし）。
- PR のレビューの後（head `425dacef44267d1519020f815f8f856119b5cacb`）: 復旧セッションの試験の直書きの値を実行時に作る形にし、参照実装の 3 か所（準備・復旧・refresh の系列の行）で長さを決める引き算を `numeric` にした（`bigint` の桁あふれを、制約違反と別の誤りにしない）。`make check`・`make lint`・`make secret-scan` は終了コード 0、`core`・`client` は合格 4530・不合格 0、`minimal-host`・`db-tests`・`adapter-pg` は合格 1602・不合格 0、Docker は触った範囲の 11 ファイルで合格 40・不合格 0。差分検査は同じ base で `method_parameter_count_changed` だけ。

## 2/8（#1133）: 操作の定義

根拠は `SESS-19`・`SESS-20`・`SESS-43`。どの行も満たしたとは記録しない（`ACPT-7`）。

### 範囲

- 定義と判定の表は `crates/core/src/session_value/operation.rs`、表の試験は `operation_tests.rs`。全て `pub(crate)` で、公開 API は変えていない。
- 本番の呼び出し元はまだ無い。`touch_session` の条件（#1134）・refresh の回転（#1135）・間引き（#1136・#1137）・ほかの操作の判定（#8096）は変えていない。
- 契約テスト（`db-tests`）の表は足していない。保存先が定義を守ることは #1134・#1135 で条件と一緒に確かめる。

### 未決（決める人は利用者）

- 型と module の名前・置き場（`LIB-15`）。
- `SESS-43` が延命の起き方として触れる新しい本人トークンの交換を、操作に数えるか。この段では数えない（短く終わる側）。
- 認証は通ったが後の関門（CSRF など）で拒まれた要求を数えるか。この段では「Cookie を伴い認証が通った要求」と読む。順は #1134・#1136 の計画で確かめる。

### 流した確かめ（2026-12-27）

- `make build`・`make lint`・`make check`・`make secret-scan`: 終了コード 0。
- `make test` は時間の上限を超えたので止め、同じ範囲を 2 つに分けて流した。`cargo test --locked -p fandhe-auth-core`（合格 4130・不合格 0）と `cargo test --locked --workspace --exclude fandhe-auth-core`（合格 3306・不合格 0）は終了コード 0。
- 検知力: `Invalid` を数える・エージェントの系列を数える・`ReuseDetected` を数える・`Other` を数える、の 4 つの変異で試験が落ちることを確かめ、元に戻した。

### 確かめていないこと

- Docker を使う試験は未実行（`adapter-pg` は変えていない）。
- `security-auditor` への委譲の監査は実行していない（実装の担当が自分で差分を見ただけ）。

### レビューの後（2026-12-27）

- 操作でないものの試験は、本番の入口の 2 つ（再認証の記録と値の入れ替え）だけに絞った。模擬を直接呼ぶだけの確認は外した。模擬は `touch_session` の呼び出しを記録し、時刻の値と呼び出し列の両方を見る。陰性対照は 2 つの入口の両方に置いた〔モック〕。
- 検知力: 2 つの入口のそれぞれに、結果を捨てる `touch_session` の呼び出しを一時的に足すと試験が落ちることを確かめ、元に戻した。

## 3/8（#1134）: 延長の条件に無操作の期限と間引きを入れた（2026-12-28）

根拠は spec の `D-2026-12-22-10` の (3)(b) と `D-2026-12-28-1` の (3)(d)（後者は固定先の submodule に無い。ID で引く）。

### 範囲

- `SessionStore::touch_session` の 1 操作で、有効の判定・間引き・書き込みを行う。型は `SessionTouchInterval`・`SessionTouchOutcome`（名前は仮称）。
- 参照実装（PostgreSQL）とメモリの代替に入れ、契約テストの表 `session_touch_cases`（6 件）を足した。
- 変えていないもの: refresh の回転（#1135・#2954）、ほかの操作と一覧（#8096）、入口から設定の値を渡す結線（#1136）、件数の多い書き込みの試験（#1137）。

### 参照実装の 1 文の形の理由

- 更新が 0 行のときに同じ文で行を読み直す形は、行ロック待ちの間の失効を見ないので、失効の commit の後に成功を返す。そのため、間隔の外では先に行をロックしてから判定する。
- 間隔の内は読み取りだけで返し、行を書き換えもロックもしない。
- ロックは `FOR NO KEY UPDATE` にする（記録の表の外部キーが取るロックと衝突させない）。

### 流した確かめ

監査の低を直した後に流し直したもの（2026-12-28）。

- `cargo fmt --all --check`、`core`・`db-tests`・`adapter-pg`・`minimal-host` の clippy（`--all-targets --locked -D warnings`）、`make check`・`make secret-scan`: 終了コード 0。
- `29103fff` で `cargo test --locked --workspace`: 合格 7792・不合格 0。`make check`・`make lint`・`make secret-scan`・`make secret-expose`: 指摘 0。
- Docker を使う `adapter-pg` の `session_touch_pg`・`session_contract_pg`・`session_pg`・`session_insert_pg`・`session_principal_pg`・`session_clock_skew_pg`・`session_renewal_tokens_pg`: 合格 31・不合格 0。
- 検知力: 偽の実装の変異は 10 種で、`tests/session_touch_fake.rs` が持つ。拒否して時刻を書く形は、絶対期限切れ（表の位置 2・5 が落ちる）・無操作の期限切れ（0・1 が落ちる）・失効済み（落ちない）に分けて流す。足した確かめを外す、または足した変異を外すと、この試験は落ちる（確かめた後に元へ戻した）。

前の版で流したもの（ランの担当の記録で、直した後は流し直していない）。

- 参照実装から無操作の期限・行のロック・間引きを外すと試験が落ちる。メモリの代替から無操作の期限・間引きを外すと試験が落ちる（確かめた後に元へ戻した）。

### 版の上げ（0.0.16 から 0.0.17）

- 版が基準と同じ状態で `cargo semver-checks -p <crate> --baseline-rev b1c561ac3ce28d029b4678443d03c40d92f6a6aa --release-type minor` を流した。対象のコードは `b6e512620b828055b25eea13e084aa6c2a2cff27`。
- 落ちたのは `trait_method_parameter_count_changed` の 2 件だけ（`core` の `SessionStore::touch_session` と `db-tests` の `SessionPausedTouch::touch_session_paused`）。意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に対応する。`secret`・`client`・`plugin-oidc` は 0 件。
- この項を足したコミットは、版の数字・版の対応表・この記録だけを変える。版を上げた後の `api-diff` は走る検査が 0 件で、その合格は互換を示さない。

### `main` の取り込み（2026-12-29）

- `main` に新しく入った試験用の保存先 2 つ（`invitation_issuer_fake.rs`・`auth_code_session_scope_fake.rs`）を、新しい引数の形に合わせた。
- 契約テストの入れ物 `Placed` を `PlacedSession` に改名した。`session_token_store/interleave.rs` の別の型と名前が重なり、`check-principal-exits.sh` が取り違えて落ちるため（検査は変えていない）。

### 確かめていないこと・未決

- `make api-diff` は `cargo-public-api` が無く流せていない。`make it-db` の全体も流していない。
- AI の独立の監査を 2 回流した（2026-12-28）。1 回目はこの PR の分が高 0・中 1（版上げの差分検査の記録の欠け）・低 4、2 回目は記録の低 2 で、直した。以前からの中 2（#1135・#2954、#8096）は残る。この PR は悪化させていない。
- `Recorded` は実装の自己申告で、組込み先の書き込み回数は契約テストでは証明できない。
- 失効済みの行を拒否しつつ時刻を書く実装は、契約テストで落とせない（失効済みの行は本人の一覧に出ず、時刻を読む口が無い）。
- 名前と型の形は人の確認待ち。この段で `SESS-19`・`SESS-20`・`AUDB-21` を確定にしない（`ACPT-7`）。

## 4/8（#1135。refresh の回転と無操作の期限。2026-12-29）

回転の契約に、無操作の期限の拒否と、回転と同じ単位での最後の操作の時刻の更新を足した。上の各節の「refresh の回転は変えない」は、それぞれの段の時点の記録である。

- 利用者の決定: 切れたセッションの回転は拒否し、時刻も更新しない（`D-2026-12-27-2` の (3)(a)）。
- Claude の案（決定ではない）: 判定は失効・絶対期限と同じ操作の中で行う。ちょうどは期限切れ。時刻は小さくしない。再利用の検知・失敗した回転では進めない。発行先の照合と再利用の検知の順は変えない。
- 参照実装: 持ち主のセッションの行のロックを共有から `FOR NO KEY UPDATE` に変えた（同じ行を書くので、格上げを避ける）。共有に戻すと、同じセッションの 2 系列の同時の回転が 40P01 の再試行になることを `tests/refresh_idle_pg.rs` で確かめた（確かめた後に元へ戻した）。
- 検知力: `db-tests` の `tests/refresh_idle_fake.rs` が 12 の壊し方を持つ。どれも、この表を足す前の回転の表には全て合格し、足した表では決めたケースだけで落ちる。
- 準備の行: `seed_refresh` が置くセッションは回転の時刻を知らないので、参照実装とメモリの保存先は `last_active_at` を refresh の期限に置く。
- 共通の表が見ないもの: 拒否・再利用のときの発行の記録と通知の件数（共通の読み返しに無い）。拒否の分は参照実装の試験が件数で見る。
- 残り: #2954（期限切れ後の refresh の拒否。重なりは人が確かめる）・#8096（交換・一覧・再認証などほかの操作）・本番の経路への結線。この段で `SESS-19`・`SESS-20` を確定にしない（`ACPT-7`）。
