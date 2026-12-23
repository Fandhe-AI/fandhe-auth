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

## 2/4 取得なし・`--locked` の実行の入口（#371）

`scripts/run-dependency-audit.sh`（`make audit-run`。名前は暫定）を足した。前に `make audit-fetch` で DB を 1 回取得しておく。取得はしない。DPOL-33 を満たした・確定したとは書かない（ACPT-7）。

### 設計

- 事前の条件（1 つでも欠ければ道具を起動せず 2）: `check-audit-config.sh no-fetch` が 0・cargo-deny の版が測った版と一致・`deny.toml` に `db-path`／`db-urls` が無い・2 つの DB が clean で main ブランチ上・HEAD が一致・両 lockfile の `Cargo.toml`・`Cargo.lock` が通常のファイル。
- cargo-deny: 検査ごとに別の実行（4 検査 × 2 lockfile）。`cargo-deny --locked --format json check --config <root>/deny.toml --disable-fetch <検査>` を直接起動し、cwd を各ディレクトリに固定する。
- cargo-audit（各 lockfile で 1 回）: 直前に同じ cwd で `check-audit-config.sh no-fetch` を流し、`cargo-audit audit --no-fetch --file Cargo.lock --json` だけを起動する。`--ignore`・`--stale`・`--db`・`-D` 等は付けない。
- **cargo-audit 0.22.2 には `--locked` が無い**（`--help` で確認）。受け入れ条件の「全ての実行に `--locked`」は cargo-deny にだけ成り立つ。cargo-audit は `--no-fetch --file Cargo.lock`・cwd の固定・lockfile が通常のファイルであることの事前確認で代える。
- 判定（fail-closed）: 終了コード 0 かつ error 0 件で合格、非 0 かつ error（cargo-audit は vulnerability）1 件以上で検出あり（1）、読めない・食い違いは 2。cargo-deny の終了コードのビットは入口の終了コードにしない。失敗が出ても残りの実行は全て流す。
- 出力は版・件数・advisory ID・ラベル化したディレクトリだけ。道具の生の出力と絶対パスは出さない。この出力は 3/4 の記録の様式ではない。

### 検証

- `make test-hooks` の part 25（通信しない）: 偽の道具で argv・cwd・実行回数（10 回）・各 1／2 の形・事前の条件で道具の起動が 0 回・定数の一致・argv の静的な走査（陽性対照つき）。
- 実物（cargo-deny 0.19.8・cargo-audit 0.22.2）で `make audit-fetch` の後に `make audit-run` を実行（参考結果）: 10 回の実行が全て読め、DB の commit が表示された。cargo-audit は 2 つの lockfile とも脆弱性 0 件。cargo-deny の advisories・sources は 0 件。bans は root で error 10 件・fuzz で 1 件、licenses は fuzz で error 1 件があり、終了コード 1（検出あり）になった。これらの中身の判定は人が行う（DPOL-35）。
- 既知の脆弱性を持つ lockfile での陽性対照・通信を塞いだ実行・使い捨ての HOME での実行は未検証。

### 限界

`HOME` の差し替え・偽の git リポジトリ・DB の git 設定の細工・実行中の DB の更新（TOCTOU）は防げない。実行の前後の不変の確認は 4/4、記録の様式は 3/4、`ci.yml` への結線は TASK-680。

### 未決（人が決める）

- ターゲットとスクリプトの名前
- `--offline` を足すか（yanked の確認で index を取りに行くかは未検証）
- cargo-audit に `-D` を付けるか（unmaintained・yanked を失敗にするか）
- cargo-deny の版を上げたときの argv の形の測り直し
- `check-license-exceptions.sh` を入口から呼ぶか
- `.claude/rules/dependency-policy.md`・`.claude/agents/quality/dependency-auditor.md` の暫定の手順（`cargo deny fetch` と取得を兼ねる cargo-audit）の置き換え。両ファイルは context 予算を超えており、原文を移す整理と一緒に別の作業で行う

## 3/4 commit と取得日の記録の様式（#372）

様式を `docs/dependency-audit/record-form.md`（名前は暫定）に置いた。`DPOL-33` を満たした・確定したとは書かない（ACPT-7）。

### 設計

- 取得日を知っているのは取得の段（`make audit-fetch`）だけで、実行の段は知らない。様式で各欄の出どころの行を固定し、取得の段と実行の段の commit を突き合わせる。
- 一致しない・欠ける・40 桁の 16 進でないときは「未記録」に倒す（fail-closed）。取得日を commit の日時・mtime・reflog・記入日で代えない。
- `scripts/*.sh` の本体は変えない。`<cargo-home>` の下に状態ファイルを作らない（DB の中に置くと変更ありで止まる）。

### 検証

- `make test-hooks` の part 25: 様式が引く出力の行がスクリプトの `echo` と様式の両方にあること（陽性対照つき）、取得の時刻の形・commit が 40 桁の 16 進であること、実行の commit が配置済み DB の HEAD と一致すること。

### 限界

- 取得の時刻はファイルに残らないので、取得の出力を失えば「未記録」になる。時刻は取得を始める直前の値。
- 取得から実行までに DB が変わらないことは commit の一致でしか見ない。実行の途中の不変は 4/4。

### 未決（人が決める）

- 様式のパスと名前
- 取得の時刻を DB の外のファイルに残すか
- スクリプトが記録の行を直接出すか
- 記入済みの記録の置き場（`TASK-680`・`TASK-681`）
- dependency-auditor の暫定の手順の「未記録」を様式へ切り替える時期（context 予算を超えている `.claude/rules/dependency-policy.md`・`.claude/agents/quality/dependency-auditor.md` の整理と一緒に行う）

## 4/4 実行の前後の不変の確認（#373）

`scripts/run-dependency-audit.sh` が、実行の前の控えと実行の後の照合を行う。`DPOL-33` を満たした・確定したとは書かない（ACPT-7）。名前・行の文言は暫定。

### 設計

- 実行の前: 2 つの DB の HEAD（互いに一致済み）を基準とし、各 `Cargo.lock` の内容の sha256 を `python3 -I` の `hashlib` で求めて変数に持つ（一時ファイルを足さない）。
- 実行の後（全ての経路が通る、結果の判定の前）: 2 つの DB が clean（未追跡・無視を含む）・`main` 上・実行の前の HEAD のまま、各 `Cargo.lock` が通常のファイルで sha256 が同じ、を確かめる。
- 変われば `audit-run: invariant: changed (<項目>)` を出して終了コード 2（検出あり 1 より優先）。読めなければ `unreadable` で 2。不変なら `audit-run: invariant: unchanged`。パス・ハッシュ値は出さない（SECR-23）。DB・lockfile は直さず戻さない。
- 実行ごとの照合は入れない（git の呼び出しが増えるため。受け入れ条件は前後）。

### 検証

- `make test-hooks` の part 25: 最後の cargo-audit の実行の中で、lockfile の追記・cargo-deny による root lockfile の変更・各 DB の未追跡ファイル・2 つの DB が同じ新しい commit へ進む形・別ブランチへの切り替え・lockfile のシンボリックリンク化を起こし、いずれも 2 と `changed` の行になること。検出あり 1 との併発は 2。同じ内容の書き直しは `unchanged`。
- 実物の道具での実行は未検証。

### 限界

- 前後の比較のため、途中で変わって戻った変化・1 回の実行の最中の変化は見えない。DB のロックは取らない。
- 内容の比較のため、同じ内容での書き直しは不変と扱う。`Cargo.toml`・`deny.toml` は比較しない。
- `HOME` の差し替え・偽の git リポジトリ・DB の git 設定の細工は 2/4 と同じく防げない。

### 未決（人が決める）

- 実行ごとの照合を入れるか
- `Cargo.toml`・`deny.toml` も比較するか
- 行の文言と名前
- 記入済みの記録の置き場（`TASK-680`・`TASK-681`）

## 追記（#7500）

2026-12-23 の追記（上の文は記録した時点のもので、書き換えない）: 上の「`check-license-exceptions.sh` を入口から呼ぶか」は、#7500 で呼ぶ形にした（Claude の案で、決定ではない）。入口は `check-deny-settings.sh` も呼び、`cargo`・`jq` が要る。
