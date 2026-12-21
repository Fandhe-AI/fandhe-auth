# TASK-680 5 つの検査の CI 実行の記録

`DPOL-34` の 5 つの検査（cargo-deny の advisories・bans・licenses・sources と cargo-audit）を例外なしの厳格な設定で CI に載せる作業（TASK-680）の記録。2/6〜6/6 は 2 章以降へ追記する。
この記録は `DPOL-34` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。パスは `<cargo-home>`・`<tmp>` と書く。

## 1/6 5 つの検査の設定を整える（#1039）

### 設定の所在と例外の棚卸し

| 検査 | 設定の所在 | 例外 |
| --- | --- | --- |
| advisories | `deny.toml` の `[advisories]` | `ignore = []` |
| bans | `deny.toml` の `[bans]` | `skip`・`skip-tree`・`allow-wildcard-paths` なし。`multiple-versions` は warn |
| licenses | `deny.toml` の `[licenses]` | `r-efi@=6.0.0` の 1 件（利用者の決定 `D-2026-12-19-12` の (3)(a)。期限 2027-06-12） |
| sources | `deny.toml` の `[sources]` | `allow-git = []`・`allow-org` なし |
| cargo-audit | (i) `scripts/check-audit-config.sh` が承認済みの設定ファイルは無しを検査 (ii) `scripts/run-dependency-audit.sh` の固定の argv (iii) `--ignore`・`--stale`・`--no-yanked`・`--db`・`-D` を外から渡す口が無い | `audit.toml` なし |

「例外を含まない」と `r-efi` の 1 件の関係は人が判定する（未判定）。

### 変えたこと

- version の無い path 依存 21 行（10 の Cargo.toml。`crates/trial-deps/fuzz` を含む）に `version = "=0.0.1"`（workspace の version）を書き、bans の `wildcard` を解消した。`Cargo.lock` は変わらない。
- `deny.toml` はコメントだけ直した（キー・値は不変）。

### 残り（人が決める）

- (a) fuzz の licenses に `libfuzzer-sys` の NCSA が 1 件ある。許可に足すか crate 限定の例外にするか未決（TASK-668・`D-2026-11-20-9`）。`deps-audit` への結線（2/6）で全 PR が赤になりうるので、結線の前に決める。
- (b) `r-efi` の例外と「例外を含まない」の関係。
- (c) cargo-audit に `-D warnings` を付けるか。付けると `summarize()` と `test-hooks-25.sh` の argv の試験も直す。cargo-audit は lockfile 全体、cargo-deny は metadata の木を見る。
- (d) `multiple-versions` を deny に上げるか（上げると skip の例外が要る。Claude の案は warn のまま）。
- (e) `.claude/rules/dependency-policy.md` に NCSA が許可リストにあるという古い文が残る。予算超過のファイルなので縮める作業と一緒に直す。
- (f) 例外が空であることの機械の検査を足すか。
- (g) workspace の version を上げるときは `=0.0.1` の全箇所を直す。

## 2/6 CI への結線（#1040）

### 結線の形

- `ci.yml` の `deps-audit` に、`scripts/install-msrv.sh`・`make audit-fetch`・`make audit-run` の 3 step を既存の 3 step の後ろへ足した。ジョブ ID・名前（required の context）・`needs`・`permissions: {}` は変えず、`if:`・`continue-on-error` は付けない。
- `check-ci-complete.sh` の許可リスト（step のキー・env・uses）は広げていない。
- 契約の記述は `docs/rules/github-actions/deps-audit.md` へ移した（元は `.claude/rules/github-actions.md`）。

### 実測（2026-12-21、main の写し、`--disable-fetch`）

- root の bans・licenses・sources は rc=0。fuzz の bans・sources は rc=0。fuzz の licenses は rc=4（`libfuzzer-sys` の NCSA）。
- advisories と cargo-audit は PR の実際の run の行を正とする（ローカルでは未検証）。

### 人の判断が要る点（マージを止める）

- (a) NCSA の許可の範囲。決まるまで `deps-audit` は赤になり、`ci-complete` も赤になる。許可・例外は足していない（DPOL-20）。
- (b) 信頼の形。入口と `deny.toml` は PR の head の版で走り、PR が書き換えられる。trusted にするには入口の改修が要る。
- (c) 名前の「frame」と required の context の差し替え（利用者の指示待ち。ruleset は触らない）。
- (d) `CARGO_HOME` が runner で設定されていると入口は 2 で止まる。実際の run で確かめる。

### 範囲外

3/6 以降（成功の条件の確認・失敗する変更の作成・マージ拒否の確認・定期の実行との境界）。この記録は `DPOL-34` を満たした・確定したとは述べない。
