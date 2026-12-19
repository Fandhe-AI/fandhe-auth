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
