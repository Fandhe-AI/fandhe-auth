# TASK-555 グレースフルな停止の記録

`TASK-555`（親 Issue #666）の記録の置き場。対象のビヘイビアは `AVLB-32`（移管）と `AVLB-33`（SPLIT。本体の契約＋組込み先の実行）。
1/10（Issue #667）の節を埋め、2/10〜10/10 は見出しだけ置く。
2026-12-18 の追記: 2/10 の節を埋めた（#668）。

この文書は前提と所在の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
spec の本文・組込み先の本文は転記せず、ID で引く。

- 基準: `docs/spec` の pin は `5f97f38cddf6e3d4e813ec2a416243968e53294c`。

## 1/10 停止の合図で受付を止める（#667）

### 1. 対象 ID の分類

- `AVLB-32`（グレースフルな停止）は `availability.md` の移管の表にあり、移管先は組込み先である。`migration/library-boundary-map.md` の分類も組込み先である。
- `AVLB-33` は SPLIT（本体の契約＋組込み先の実行）。本節では扱わず、3/10 以降の sub-issue と `TASK-480`（`AAUD-9`）の担当に任せる。
- 前提の `TASK-556`（#659）は組込み先への移管で not planned として閉じている。この repo に accept ループは無い。

### 2. 本体が持たない理由

- HTTP の受付・実行は組込み先の担当で、本体は受けない（`LIB-1`・`D-2026-10-30-1`）。
- 段階 1 の crate は非同期ランタイム・サーバー側の HTTP の枠組みに依存しない（`LIB-2`）。
- `host-ports.md`・`library-boundary.md` に、停止・受付の打ち切りに当たる本体の契約は無い。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|accept\(|TcpListener|tokio" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend` の結果は 0 件。
- 既存の道具は障害注入の `InstanceFaultHandle::sigterm`（`docs/harness/fault-injection.md`、`TASK-13` の 3/8）で、子プロセスへ合図を送るところまで。受付の停止は確かめない。
- 本体の crate にコードは足していない。`crates/backend` にも足していない（`D-2026-11-20-3`）。

### 4. 受け入れ条件の状態

- 「`SIGTERM` で新規の受付が止まる」「`AVLB-32`」は、この repo では未実施（実行は組込み先）。本記録は満たしたことを意味しない。

### 5. 人が決めること

- #667 を完了として閉じるか、not planned として閉じるか。
- `TASK-555` の成果物「グレースフルな停止の実装」をこの repo で数えるか。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。
- spec の `TASK-555` に `TASK-556` のような「扱い: 移管」の行が無い点を、spec の側で直すか（spec の編集はこの repo ではしない）。

## 2/10 進行中の要求の完了を待つ処理と時間の上限（#668）

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- `AVLB-32`（グレースフルな停止。完了待ちの上限）は `availability.md` の移管の表にあり、移管先は組込み先である。`migration/library-boundary-map.md` の対応表でも組込み先で、本体の API 契約は「なし」。
- `AVLB-33` は本節で扱わない（3/10 以降と `TASK-480`〔`AAUD-9`〕の担当）。
- 完了待ちの上限の値は spec の `TASK-555`・`AVLB-32` の ID で引き、ここへ数値は写さない。

### 2. 本体が持たない理由

- 本体は HTTP を受けない（`LIB-1`・`D-2026-10-30-1`）。
- 段階 1 の crate は実行環境に依存しない（`LIB-2`）。
- `crates/backend` には中身を足さない（`D-2026-11-20-3`）。
- 前提の `TASK-556`（自前の accept ループ）は移管済みで、この repo に accept ループは無い。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|graceful|shutdown" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend crates/minimal-host` の結果は 0 件。
- 障害注入の `InstanceFaultHandle::sigterm`（`docs/harness/fault-injection.md`、`TASK-13` の 3/8）は合図を送るところまでで、完了待ち・上限・強制終了は確かめない。
- 本体の crate にも `crates/backend` にもコードは足していない。

### 4. 受け入れ条件の状態

- 「進行中の要求の完了を待ってから終了する」「待ち時間の上限を設定で受け、超えたら強制終了する」の 2 つとも、この repo では未実施（実行は組込み先）。本記録は条件を満たしたことを意味しない。

### 5. 人が決めること

- #668 を完了として閉じるか、not planned として閉じるか。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。
- 1/10 の 5 章の未決（spec の `TASK-555` に「扱い: 移管」の行が無い点）は今も同じ。
- #668 に `hold:boundary` が付いていない点の扱い（#667 には付いていた）。

## 3/10（#669）

未記入（該当の sub-issue で埋める）。

## 4/10（#670）

未記入（該当の sub-issue で埋める）。

## 5/10（#671）

未記入（該当の sub-issue で埋める）。

## 6/10（#672）

未記入（該当の sub-issue で埋める）。

## 7/10（#673）

未記入（該当の sub-issue で埋める）。

## 8/10（#674）

未記入（該当の sub-issue で埋める）。

## 9/10（#675）

未記入（該当の sub-issue で埋める）。

## 10/10（#676）

未記入（該当の sub-issue で埋める）。
