# TASK-298 設定の再読み込みの口の記録

`TASK-298` の記録の置き場。対象のビヘイビアは `OCL-6`・`OCL-7`・`OCL-8`。この段は 6/8（Issue #460）と 7/8（#461）。
8/8（#462）は同じファイルへ追記する。

この文書は設計の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`OCL-8` のステータスは検討中のまま変えない。spec の本文は転記せず、ID で引く。

## 6/8 再読み込みの口の列挙（#460）

### 分担

- 分担は `D-2026-10-30-1`・`A-2026-10-30-5`。本体は登録を不変のスナップショットとして受け取り、稼働中の設定を変える API（再読み込み）を公開 API に持たない。
- 反映の手順（新しいインスタンスの起動・前段の切り替え・拒否理由の通知）は組込み先の担当で、この文書では扱わない。
- 根拠は `D-2026-10-17-26` の (5)・`D-2026-10-17-47` の (1)（検査の経路が起動時の 1 つ）。置き場は今の core のまま（`LIB-15` の判定まで）。

### 列挙

走査は `crates/core/tests/no_config_reload_scan.rs`。規則 ID と語の一覧は〔提案〕で、決めるのは人。対象は本体 4 crate（`core`・`secret`・`db-tests`・`client`）。

| 経路 | 規則 | 本体の該当 | 確かめ方 |
| --- | --- | --- | --- |
| HTTP などの受け口 | RL1 | 0 件（本体は HTTP を受けない） | 走査と `make lib-deps` の http の区分 |
| シグナル | RL2 | 0 件 | 走査と `make lib-deps` の runtime の区分 |
| 設定ファイルの監視・更新時刻のポーリング | RL3・RL8 | 0 件 | 走査（ソースと直接の依存）と `make test-paths` の設定ファイル・process・socket の区分 |
| 再読み込みの名前の API | RL4 | 0 件 | 走査 |
| 登録のスナップショットの変更口 | RL5 | `&mut self` / `mut self` のメソッド 0 件 | 走査（`ClientRegistration`・`LoadedRegistrations` を型名に含む `impl` ヘッダ全般。registry の本番ファイル全体） |
| 登録の内部の可変性・外からの読み込み | RL6 | 0 件（`HOST-22`） | 走査（`client_registry` の本番の部分） |
| 公開の設定の型の変更口 | RL7 | `&mut self` 0 件 | 走査（`AuthConfig`） |

### 経路ではないもの

- `AuthConfig::with_*` は値を消費して作り直す builder で、稼働中のインスタンスを変えない。
- `load_registrations` は新しい値を作るだけで、既存のスナップショットを変えない。稼働中に呼び直して差し替えるかは組込み先の反映手順で、本体の走査の外。

### 限界

- 語の一覧に無い名前・マクロで組む名前・推移の依存・組込み先の最終バイナリは見えない。
- 走査は文字列の走査で、型の解決をしない。型の別名（`type X = ClientRegistration;`）経由の `impl`、マクロが生む `impl`、`#[cfg(test)] mod` より後ろの本番コードは見えない。
- 外す口（許可リスト・環境変数・feature）は置かない（`DPOL-30`〜`DPOL-32`）。

### 実行の記録

- 2026-12-20。`cargo test -p fandhe-auth-core --test no_config_reload_scan --locked`: 10 件 pass・失敗 0（終了コード 0）。
- 本体 4 crate の違反は 0 件。結果は〔仮想〕で、`OCL-8` を確定にしない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

## 7/8 違反する設定の拒否と旧い写し（#461）

### 分担

プロセス単位（待ち受けを始めない・終了コード・旧いプロセスの生存・切り替え）は組込み先の反映手順の担当（`OCL-8` の分担・`D-2026-10-30-1`・`A-2026-10-30-5`）。
本体にはプロセスが無いため、「旧いインスタンスが影響を受けない」を「先に読み込んだ `LoadedRegistrations` が、違反する設定の `Err` の後も変わらず使える（適用された件数 0）」と読み替えて確かめる（計画上の読みで、判定は人）。

### 本体で確かめたこと

試験は `crates/core/src/client_registry/lifetime_limit/old_snapshot_tests.rs`。期待はリテラルで、旧い写しの件数・順・寿命・上限・`issued_window` の幅・無い `client_id` の 6 点が変わった件数を数える。

- `ocl8_rejected_lifetime_configs_leave_the_old_snapshot_unchanged`: 宣言した上限の超過・共通の上限の超過を先頭・途中・末尾に置いた 6 通りで、位置と理由を確かめ、件数 0。
- `ocl8_rejection_of_a_config_reusing_old_client_ids_applies_nothing`: 旧い `client_id` を別の寿命で持つ設定の拒否で、一部も適用されない。
- `ocl8_other_load_failures_leave_the_old_snapshot_unchanged`: 同じ `client_id` の 2 件・項目の欠けでも件数 0。
- `ocl8_old_snapshot_keeps_issuing_after_rejections_and_a_new_valid_load`: 拒否の後と正しい別の設定の読み込みの後も旧い写しは変わらず、新しい写しと状態を共有しない。
- `ocl8_old_snapshot_serves_while_a_violating_load_is_rejected`: 2 スレッドで、旧い写しの参照と違反する設定の拒否を 1,000 回ずつ並べ、違いが 0・拒否が 1,000。

### 構造による保証

`load_registrations` は入力を所有で受ける純関数で、共有の状態を持たない。変更口と内部の可変性が 0 件であることは 6/8 の走査（RL5・RL6）が確かめる。この試験は、将来キャッシュや共有の登録表が入ったときの回帰の見張りである。

### 限界

- プロセス単位の確かめは未検証（組込み先）。
- `AuthConfig::validate`（仮称）への結線は TODO(#5294)。
- 拒否理由の通知と更新手順は 8/8（#462）。

### 実行の記録

- 2026-12-20。`cargo test -p fandhe-auth-core --locked old_snapshot`: 5 件 pass・失敗 0（終了コード 0）。
- 結果は〔モック〕で、`OCL-8` を確定にしない（`ACPT-7`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

## 残り

- 8/8: 拒否理由の通知と更新手順（#462）。
- `AuthConfig::validate`（仮称）への結線は TODO(#5294)。
- 監視・シグナルの crate を `check-lib-deps.sh` の禁止の表に足すかは人が決める。
