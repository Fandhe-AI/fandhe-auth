# TASK-669 jsonwebtoken の暗号 backend と rsa の検査の記録

`DPOL-17`・`DPOL-18` を扱う `TASK-669`（#328）の記録の置き場。段ごとの節を各 issue が追記する。
規則・表・名前はどれも Claude の案で〔提案〕・暫定。決めるのは人（ACPT-7）。

## 1/4 jsonwebtoken の暗号 backend の確認（#329）

### 1. 目的と範囲

- 本番の木で `jsonwebtoken` を使うとき、暗号 backend が `aws_lc_rs` だけで `rust_crypto`（`rsa` を引く）が有効な構成が 0 件であることを、`cargo tree -e features` の機械の検査で確かめる（`DPOL-17`）。
- 作ったもの: `scripts/check-jwt-features.sh`・`make jwt-features`・自己試験（T1-T13・Q1-Q4）。`make lint`・CI へは結線しない（`TASK-669` 4/4・#332）。
- 規則は F1（`rust_crypto` が有効）・F1x（feature の節に `rust_crypto`）・F2（`aws_lc_rs` が無い）・F3（許可の表 `aws_lc_rs`・`use_pem`・`default` の外）。走査 A（本番メンバー）だけが合否で、B・C・D は参考の警告。

### 2. 基準

- base: `2a01e50a`（origin/main）。cargo 1.100.0・rustc 1.100.0。`PROD_FEATURES` は未設定。

### 3. 実行の結果

- `make jwt-features`: 終了コード 0。`selftest ok (T1-T13, Q1-Q4)`。
- 走査 A: `jsonwebtoken` の節 0 件・違反 0 件。走査 B・C: 節 0 件。走査 D（試験専用メンバーと dev の辺を含む）: 節 1 件（`crates/trial-deps` の dev 依存）・違反 0 件。
- 検出器の反転の確かめ: F1 の比較を一時的に壊すと自己試験 T3 が外れ終了コード 1。戻すと 0。
- `make check`・`make test-hooks`（failed: 0）・`make lint` は終了コード 0。

### 4. 限界

- 走査 A は対象 0 件で合格する。本番の木に `jsonwebtoken` が入るまで `DPOL-17` の前提が成り立たず、`DPOL-17` を満たしたとは言わない。
- 組込み先の最終バイナリ・別 workspace の `crates/trial-deps/fuzz`・名前を変えた fork は対象外。
- 名前の表に頼る発見的な検査で、人のレビュー（`TASK-83`）の代わりにならない。CI には載っていない（#332）。
- `rsa` の混入そのものの検査は #330（2/4）、RP 向け crate の範囲は #331（3/4）。

### 5. 未決・人が決めること

- F3 の許可の表（`aws_lc_rs`・`use_pem`・`default`）と、F3 を合否に入れること。
- 走査 B・C・D を合否に入れないこと（特に dev の辺の D）。
- `aws_lc_rs` を持たない古い版を F2 で落とすこと。
- ターゲット名 `jwt-features` とスクリプト名。

判定者・日付・結果: （空。人が記入する）

## 2/4 本番 crate 全体の rsa の混入の確認（#330）

### 1. 目的と範囲

- 本番 crate 全体で `rsa`（RUSTSEC-2023-0071）が 0 件であることを、厳格版 `deny.toml` の bans と `cargo tree -i rsa` の 2 経路で確かめる（`DPOL-18`）。bans と tree は見るグラフが違う（dev の辺・optional の扱い）ため、両方 0 件を合格にする。
- 作ったもの: `scripts/check-rsa-absent.sh`・`make rsa-absent`・自己試験（偽 crate F1-F7・設定の形 C1・tree の分類 T1・bans の読み B1）。`make lint`・CI へは結線しない（`TASK-669` 4/4・#332）。RP 向け crate が範囲に入ることの検査は #331（3/4）。
- 規則: B1（`banned` 診断が 1 件以上）・T1（本番の木に `rsa` が出る。一致なし、または木が空のときだけ合格）・C1（`deny.toml` の `rsa` の項目が版なし・`wrappers` なしで 1 つ、`[graph]` が `all-features = true` だけ）。

### 2. 基準

- base: `66d01bb4`（origin/main）。cargo 1.100.0・cargo-deny 0.19.8。`PROD_FEATURES` は未設定。

### 3. 実行の結果

- `make rsa-absent`: 終了コード 0。`selftest ok`・B1 0 件・T1 合格（一致なし）・C1 ok。参考: bans の `wildcard` の error 10 件・`duplicate` の warning 4 件。lockfile の `rsa` は 0 件。
- 検出器の反転の確かめ: `deny.toml` の `rsa` の項目を外す・`wrappers` を足すと終了コード 1。`cargo-deny` を `PATH` から外す・不正な `PROD_FEATURES` は終了コード 2。
- 偽 crate の対照: 直接・推移・別名は bans 1 件・tree が木を返す。dev だけは bans 1 件・tree は空。optional は bans 1 件・tree は一致なし。なし・`rsa-x` は 0 件。

### 4. 限界

- `DPOL-18` は満たしたと言わない。期待に bans の違反 0 件が含まれ、`wildcard` の error が 10 件残る（`rsa` 由来ではない）。`rsa` は bans・逆引きとも 0 件。
- `wildcard` の解消は本段で直さない。案は、path 依存に `version` を足す、または `allow-wildcard-paths`（例外。期限つきの人の承認が要る。`DPOL-20`）。
- #332 への申し送り: CI の `lint` ジョブは cargo-deny を導入していない（導入は `deps-audit` ジョブ）。結線先を決めるときに要る。
- 組込み先の最終バイナリ・名前を変えて公開された fork は対象外。発見的な検査で `TASK-83` の代わりにならない。

### 5. 未決・人が決めること

- 規則 B1・T1・C1、bans の `rsa` 以外の error を合否に入れない扱い、ターゲット名 `rsa-absent` とスクリプト名。
- `wildcard` の解消の方法（追跡先は未起票）。

判定者・日付・結果: （空。人が記入する）

## 3/4 RP 向け crate を検査の範囲に含める（#331）

### 1. 目的と範囲

- RP 向け crate（`fandhe-auth-client`）が `jwt-features`・`rsa-absent` の走査の範囲に入っていることを確かめる（`DPOL-17`・`DPOL-18`。関連 `DPOL-21`）。今までは `--workspace` から試験専用メンバーを除いた範囲に結果として入っていただけで、入っていることを確かめる処理は無かった。
- 作ったもの: `scripts/check-openssl-vendored.sh` の共有部に `RP_PKGS`・`rp_missing`・`check_rp_scope`・`rp_selftest`。2 つの検査が自己試験の後と走査の前に呼ぶ。新しいスクリプト・make ターゲット・検査を外す口は足さない（`DPOL-30`〜`DPOL-32`）。
- 規則 RP: 走査と同じ引数に `--depth 0` を付けた `cargo tree` の根の一覧に RP 向け crate が無ければ検査不能（終了コード 2）。取得の失敗・空の一覧・空の表も 2。範囲に入ったときは `RP scope: <名>` を 1 行出す。
- 自己試験 RP1-RP8: 合成（あり・なし・似た名前・空の一覧・空の表）と、偽 workspace での実際の `cargo tree`（含む・`--exclude`・`members` に無い）。

### 2. 基準

- base: origin/main（`195d3c62`）。`PROD_FEATURES` は未設定。

### 3. 実行の結果

- `make rsa-absent`・`make jwt-features`: 終了コード 0。`selftest ok (RP1-RP8)`・`RP scope: fandhe-auth-client`。
- 反転の確かめ（一時的な変更で、戻した）: `client` を `TEST_ONLY_PKGS` へ移すと両方とも終了コード 2。変更前は両方とも黙って 0 だった。`members` から外して `exclude` に入れた形は偽 workspace の自己試験 RP8 で 2 相当（不足）を確かめた。

### 4. 限界

- `client` の本番の依存は今 0 件で、合格は「範囲に入っている」ことの証拠にとどまる。
- `DPOL-18` を満たしたとは言わない（bans の `wildcard` の error 10 件が残る）。`DPOL-17` も、前提の `jsonwebtoken` が本番の木に 0 件のため同じ。
- RP 向け crate の検証部とその bans の検査は `DPOL-21`・`TASK-672`。`lint`・CI への結線は #332（4/4）。
- `classify_tree` は、他の cargo が package cache のロックを待つ行が標準エラーに混じると 2 を返す（誤った合格にはならない。2/4 の不具合）。流し直しで通る。

### 5. 未決・人が決めること

- 試験専用の `rp-stub` を RP 向けに含めるか、`RP_PKGS` の持ち方、不在を終了コード 2 にすること。
- 規則 RP は〔提案〕で暫定。

判定者・日付・結果: （空。人が記入する）

## 4/4 CI への搭載（#332）

### 1. 結線先と理由

- `jwt-features`（`DPOL-17`）は `scripts/lint.sh` の末尾に足した。`make lint` と CI の `lint` ジョブの両方で流れる。
- `rsa-absent`（`DPOL-18`）は `cargo-deny` が要るため `lint.sh` には入れず、`lint` ジョブの別 step（`scripts/install-cargo-deny.sh` → `make rsa-absent`）に置いた。`lint.sh` に入れると `cargo-deny` の無い手元で `make lint` が落ちる。
- 導入の版と SHA256 は最上位の `env`（`CARGO_DENY_VERSION`・`CARGO_DENY_SHA256`）を `deps-audit` ジョブと共用する。
- 変えていない: `deps-audit` ジョブ（`TASK-680`）、ジョブの追加・check 名、`ci-complete` の本文と `needs`、`deny.toml`、2 つの検査の判定の規則。

### 2. 確かめたこと

- `make ci-needs`: 終了コード 0。`scripts/hooks/test-hooks-12.sh`: 部品の試験（`lint.sh` の結線・`ci.yml` の step・`install-cargo-deny.sh` の負の試験）が通る。
- CI 上の `lint` ジョブの結果は push 前のため未検証。

### 3. 限界

- `DPOL-17`・`DPOL-18` を満たしたとは言わない（上の 4 章と同じ。`jsonwebtoken` は本番の木に 0 件、bans の `wildcard` の error が残る）。
- 4 検査と `cargo-audit` の結線（`DPOL-34`）は `TASK-680` のまま。本 PR の緑をその合格と書かない。
- `pull_request` では PR の版の `ci.yml`・`scripts/` が走る既存の限界がある（#5985）。
- 人のレビュー（`TASK-83`）の代わりにならない。

### 4. 人が決めること

- `rsa-absent` を `lint` ジョブの別 step に置くこと、導入スクリプトの名前、ターゲット名（暫定）、`TASK-680` のときに `deps-audit` の導入を同じスクリプトに揃えるか。

判定者・日付・結果: （空。人が記入する）
