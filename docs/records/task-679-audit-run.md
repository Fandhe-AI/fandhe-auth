# TASK-679 監査の実行の入口の記録

`DPOL-33`・`DPOL-34` の実行の入口（TASK-679）の実測・設計・限界・未決の記録。2/4〜4/4 は 2 章以降へ追記する。
この記録は `DPOL-33`・`DPOL-34` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。パスは `<cargo-home>`・`<tmp>` と書く。

## 1/4 advisory DB の取得を 1 回に固定する（#370）

### 実測（cargo-deny 0.19.8・cargo-audit 0.22.2。2026-12-19。使い捨ての HOME）

| 確かめたこと | 結果 |
| --- | --- |
| 古い DB で通信を塞いだ `cargo-deny --locked fetch` | 終了コード 0・出力なし・HEAD は古いまま（失敗が見えない） |
| DB が無く通信を塞いだ `cargo-deny fetch db` | 終了コード 1 |
| 通信を塞いだ cargo-audit の取得 | 終了コード 1 |
| cargo-audit に古い DB を更新させる | HEAD は進むが、上流で削除・改名されたファイルが未追跡で残る。`check-audit-config.sh no-fetch` は変更ありで 2 になる |
| 2 つの DB の置き場 | cargo-audit は `<cargo-home>/advisory-db`、cargo-deny は `<cargo-home>/advisory-dbs/advisory-db-<hash>` |

### 設計（〔提案〕。名前は暫定）

`scripts/fetch-advisory-db.sh` が、設定の検査（`check-audit-config.sh fetch`）・cargo-deny の版の固定・`deny.toml` の `db-path`/`db-urls` の拒否・更新前の DB が清潔であることの確認を通信の前に行い、
git でリモートから 1 回だけ取得し（clone か fetch と fast-forward）、cargo-deny 用の DB は 1 つ目の DB からローカルで埋める。事後に 2 つの HEAD の一致・変更 0 件・`check-audit-config.sh no-fetch` の合格を確かめる。
自動で消さない（変更のある DB・fast-forward できない DB は 2）。再試行は置かない。

### 検証

- `make test-hooks` の part 25（通信しない）: リモートの取得がちょうど 1 回・HEAD の一致・改名ファイルが残らない・失敗時に HEAD が動かない・2 で止まる各形・1 で止まる形・隔離を固定。
- 実物の道具での実行（使い捨ての HOME）: DB が無い場合と取得済みの場合に終了コード 0・2 つの HEAD の一致・origin が GitHub の URL。通信を塞いだ実行は 2 で HEAD が動かない。
  取得後に実物の `cargo-audit --no-fetch` が 1662 件を読んだ。実物の cargo-deny の取得なしの実行は、使い捨ての HOME に toolchain が無いため未検証。
- 既知の脆弱性を持つ lockfile での陽性対照は未検証（2/4 で取得なしの入口と一緒に行う）。

### 限界

`HOME` の差し替え・偽の git リポジトリ・既存 DB のローカルの git 設定（`insteadOf`・`filter.*`）と index の細工は防げない（`check-audit-config.sh` と同じ種類）。取得の後に別のプロセスが DB を更新することも防げない（実行の前後の不変の確認は 4/4）。DB のロックは取らない。
出力の取得の時刻は取得の段の値で、記録の様式ではない（3/4 で決める）。

### 未決（人が決める）

- ターゲットとスクリプトの名前
- 変更のある DB の自動の掃除を入れるか（以前に cargo-audit が残したファイルがある環境では最初に 2 になり得る）
- cargo-deny の版を上げたときの DB のディレクトリ名の測り直しの手順
- 範囲外: `ci.yml` への結線（TASK-680）・定期の実行（TASK-681）
