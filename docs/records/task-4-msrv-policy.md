# TASK-4 MSRV の方針の記録

`TASK-4`（Issue #6374）の追記分。MSRV の方針の文書を、新しい TASK を足さずに `TASK-4` の追記に含める
（`D-2026-12-03-16`）。原文は spec の `05-tasks.md` の `TASK-4` を参照する（この repo は public のため、spec の本文はまとまって写さない）。

この文書は事実と ID の対応だけを書く。人の判定の記録ではなく、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
この文書を根拠に「確定」「検証済み」とは書かない。

## 1. 値

- MSRV は 1.100、edition は 2024（`D-2026-11-20-12`）。この文書は値を変えない。
- 値の持ち方（実体の確認。2026-12-18 時点の `main`〔commit `02a8e94b`〕の内容）:
  - ルートの `Cargo.toml` の `[workspace.package]` に `rust-version = "1.100"`・`edition = "2024"` を書く。メンバーは `rust-version.workspace = true` で受ける。
  - `scripts/msrv.sh` が、ルートの値と全メンバーの `rust_version` の一致を確かめて版を出す。ルートに値が無い・メンバーが違う・読めない形は終了コード 2 で止める。
  - CI の `build-test`・`lint`・`it-db-ci`・`api-diff` ジョブは、`scripts/install-msrv.sh` でその版の toolchain を入れて流す。
    新しい stable での検査はしていない（足すかは未定。`.github/workflows/ci.yml` のコメントのとおり）。
  - 変えるときは `Cargo.toml` の 1 か所だけを直す。

2026-12-18 の追記（#6375。上の文は記録した時点のもので、書き換えない）: MSRV と edition の値の正は、ルートの `Cargo.toml` の `[workspace.package]` の
`rust-version`・`edition` で、この文書は値を持たない。上の 1.100・2024 は、`D-2026-11-20-12` の決定と、記録した時点の `Cargo.toml` の内容を写したもので、
値を変えても更新しない。今の値は `Cargo.toml` で確かめる（MSRV だけは `scripts/msrv.sh` の出力でも確かめられる）。

## 2. 方針

- 最新の安定版に追随し、猶予は置かない（`D-2026-12-03-15` の (3)(g)・(5)(a)）。
- MSRV を上げる変更は、別の決定として記録し、minor の版で上げる（`D-2026-12-03-16`）。
- 最新の安定版が MSRV を超える場合・advisory がある場合の版の選び方と、例外の記録・承認は `D-2026-11-21-2` に従う（`DPOL-20`・`DPOL-34`）。
- 公開版はまだ無い（ルートの `Cargo.toml` は `version = "0.0.0"`・`publish = false`）。minor で上げる運用は公開版が出てから実際に効く。版付けの全体は `task-717-versioning.md` を参照する。 （→ 2026-12-21: `TASK-504` 4/8 の PR（#7295）で、利用者が workspace の版を `0.0.1` に上げると決めた。根拠は `D-2026-12-17-3`、(3)(b) の例外は `D-2026-12-21-1`。`CHANGELOG.md` の Unreleased を参照。以降の実測の版は `0.0.1`）

## 3. 置き場

- 実装 repo の `docs/records/` に置き、README から 1 行で引く（`D-2026-12-18-2` の (3)(a)。利用者の決定）。
- ファイル名と README のどの節から引くかは同 (5)(a) で未決で、今の名前（`task-4-msrv-policy.md`）と、README の「ビルド」の節から引く形は仮である。
