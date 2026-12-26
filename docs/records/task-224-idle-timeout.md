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
| `list_principal_sessions`、再認証の記録・更新・スコープの保存、`ActingSessionCondition`、コードの交換 | 変えない（条件を足すかは未決） |

### 途中の状態

- #1134 まで `touch_session` は無操作の期限を見ない。無操作の期限が切れた行にも直接呼べば最終操作の時刻が進み、照会がまた通る。
- 照会以外の操作は、無操作の期限が切れた行も有効として扱う。

### 行を直接作る経路（提案。人の確認待ち）

復旧セッションと試験の準備の行は、長さを「絶対期限 − 作成時刻」（最小 1）にし、無操作の期限で先に切れないようにした。
`RecoveryStart` の形は変えていない。復旧セッションに設定の長さを使うかは未決（決める人は利用者）。
DB 側の長さの上限の制約は置いていない（#8050 で期限の制約と合わせて扱える）。

### 未決（決める人は利用者）

- 復旧セッションの無操作の期限の扱い。
- `authenticate_session` 以外の照会・書き込みに同じ条件を足すか。
- 名前（`idle_timeout`・`idle_timeout_ms`・`session_idle_cases`・`IdleTimeoutTooLong`・`IdleTimeoutTooShort`）。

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
