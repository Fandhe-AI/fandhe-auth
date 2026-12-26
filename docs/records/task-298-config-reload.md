# TASK-298 設定の再読み込みの口の記録

`TASK-298` の記録の置き場。対象のビヘイビアは `OCL-6`・`OCL-7`・`OCL-8`。この段は 6/8（Issue #460）・7/8（#461）・8/8（#462）。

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

## 8/8 拒否理由の通知と更新手順（#462）

本体の側の口と、組込み先が持つ手順の契約上の段取りだけを書く。実装・値は扱わない。

### 分担

根拠は `OCL-8` の分担・`D-2026-10-30-1`・`A-2026-10-30-5`。運用者への通知の経路・終了コード・待ち受け・前段の切り替えは組込み先が持つ。本体が渡すのは `RegistrationLoadError` だけ（`std::error::Error`。英語の `Display`、`D-2026-11-20-13`）。

### 本体が渡すもの

文は 1 行で制御文字を含まない。何件目か（0 始まり）・項目名または理由の位置を持ち、値・`client_id`・一覧に無い項目の名前は持たない（`SECR-11`・`SECR-23`）。

| 理由（`LoadFailure`） | 文の形 | 含むもの | 含まないもの |
| --- | --- | --- | --- |
| 寿命が宣言した上限を超える | `registration {i}: rejected item token_lifetime_secs: exceeds declared_max_lifetime_secs` | 位置・項目名・理由 | 寿命・上限の値、`client_id` |
| 宣言した上限が共通の上限を超える | `registration {i}: rejected item declared_max_lifetime_secs: exceeds common lifetime limit` | 位置・項目名・理由 | 同上 |
| 同じ `client_id` | `registration {i}: duplicate client_id` | 位置 | `client_id` の値 |
| 項目の欠け・不正・重複 | `registration {i}: missing / invalid / repeated item {name}` | 位置・項目名 | 値 |
| 一覧に無い項目 | 位置だけ | 位置 | 項目の名前 |

### 更新手順（組込み先が持つ。契約上の段取り。〔提案〕）

根拠は `D-2026-10-17-26` の (5)・`D-2026-10-17-47` の (1)。

1. 新しい設定で新しいインスタンスを起動する。稼働中のインスタンスの設定は変えない（口は 0 件。6/8）。
2. 起動の中で、DB に触れる前に登録の読み込みと検査を呼ぶ（今は `load_registrations`、結線の後は仮称 `AuthConfig::validate`。TODO(#5294)）。
3. `Err` のときは待ち受けを始めず 0 以外で終了し、`Display` の文を運用者へ届ける。旧いインスタンスは動き続ける（本体側の裏付けは 7/8）。
4. `Ok` のときは待ち受けを始め、前段で新しいインスタンスへ切り替える。切り替えの後で旧いインスタンスを止める。
5. 戻すときも同じ手順で、旧い設定の新しいインスタンスを起動して切り替える（再読み込みは使わない）。

具体の通知の経路・切り替えの方法・待ち時間などの値は組込み先が決めるもので、ここには書かない。

### 本体で確かめたこと

試験は `crates/core/src/client_registry/lifetime_limit/rejection_text_tests.rs`。期待はリテラル。

- `ocl8_load_error_is_a_standard_error_the_embedder_can_report`: `Error + Send + Sync + 'static` で、`Box<dyn Error>` にしても文が変わらない。
- `ocl8_each_lifetime_rejection_gives_a_distinct_operator_text`: 2 つの理由を先頭・途中・末尾に置いた 5 通りで、文がリテラルと一致し互いに異なる。
- `ocl8_rejection_text_has_position_item_and_reason_but_no_values`: `Display`・`Debug` に値と `client_id` が出ない。
- `ocl8_rejection_text_is_a_single_printable_line`: 改行・制御文字なし。同じ `client_id` の文も確かめる。

### 限界

- 文が運用者に実際に届くこと、プロセス単位の確かめは未検証（組込み先）。
- 型は `pub(crate)` のため、組込み先へ届くのは #5294 の結線の後。公開の範囲は人が決める。
- `OCL-8` は検討中のまま。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

### 実行の記録

- 2026-12-20。`cargo test -p fandhe-auth-core --locked rejection_text`: 新しい 4 件 pass・失敗 0（終了コード 0）。再読み込みの走査 `no_config_reload_scan` は 11 件 pass。
- `make lint`・`make test`（workspace 4104 件 pass・失敗 0）・`make check` はいずれも終了コード 0。
- 結果は〔モック〕で、`OCL-8` を確定にしない（`ACPT-7`）。

## 残り

- 8/8（拒否理由の通知と更新手順）は済み（#462）。
- `AuthConfig::validate`（仮称）への結線は TODO(#5294)。
  2026-12-26 の追記: #5294 は閉じた。本ファイルの `TODO(#5294)`・`#5294 の結線` の記述（上の行と、7/8 の限界、8/8 の更新手順の 2 と限界）は全て、登録の読み込みを公開の口に結ぶ作業の追跡先を #7977 と読み替える（形の答えは #7976。未回答）。
  2026-12-26 追記（#7977）: 登録の読み込みの公開の入口 `client_registry::load_registrations` を実装した（`task-726-reg-loader.md` の 12 章）。RL5 の型名に `RegistrationEntry`・`RegistrationLifetimeLimits` を足した。
- 監視・シグナルの crate を `check-lib-deps.sh` の禁止の表に足すかは人が決める。
