# TASK-669 jsonwebtoken の暗号 backend と rsa の検査の記録

`DPOL-17`・`DPOL-18` を扱う `TASK-669`（#328）の記録の置き場。段ごとの節を各 issue が追記する。
規則・表・名前はどれも Claude の案で〔提案〕・暫定。決めるのは人（ACPT-7）。

## 1/4 jsonwebtoken の暗号 backend の確認（#329）

### 1. 目的と範囲

- 本番の木で `jsonwebtoken` を使うとき、暗号 backend が `aws_lc_rs` だけで `rust_crypto`（`rsa` を引く）が有効な構成が 0 件であることを、`cargo tree -e features` の機械の検査で確かめる（`DPOL-17`）。
- 作ったもの: `scripts/check-jwt-features.sh`・`make jwt-features`・自己試験（T1-T12・Q1-Q4）。`make lint`・CI へは結線しない（`TASK-669` 4/4・#332）。
- 規則は F1（`rust_crypto` が有効）・F1x（feature の節に `rust_crypto`）・F2（`aws_lc_rs` が無い）・F3（許可の表 `aws_lc_rs`・`use_pem`・`default` の外）。走査 A（本番メンバー）だけが合否で、B・C・D は参考の警告。

### 2. 基準

- base: `2a01e50a`（origin/main）。cargo 1.100.0・rustc 1.100.0。`PROD_FEATURES` は未設定。

### 3. 実行の結果

- `make jwt-features`: 終了コード 0。`selftest ok (T1-T12, Q1-Q4)`。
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
