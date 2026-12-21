# advisory DB の commit と取得日の記録の様式

`TASK-679` の 3/4（#372）。対象は `DPOL-33`。監査で使った advisory DB の commit と取得日を書くための **空の様式** であり、記録そのものではない。
この様式は `DPOL-33` を満たした・確定したと述べない（ACPT-7）。commit・版は根拠の記録で、要件の値ではない。名前（ファイル名・ターゲット名）は暫定。

## 欄と値の出どころ

各欄の値は次の出力の行からそのまま写す。加工・推測をしない。

| 欄 | 出どころ |
| --- | --- |
| 記入日（UTC） | 記入した日 |
| 対象の repo の commit | 監査を流した checkout の HEAD（40 桁の 16 進） |
| 取得の段の DB の commit | `fetch-advisory-db: commit: ` の行（`make audit-fetch`） |
| 取得日時（UTC） | `fetch-advisory-db: fetched at (UTC): ` の行（値は取得を始める直前の時刻） |
| 取得日 | 上の日付の部分 |
| 実行の段の DB の commit | `audit-run: db commit: ` の行（`make audit-run`） |
| 2 つの commit の一致 | 一致／不一致 |
| 実行の段 | `audit-run: stage: no-fetch` の有無 |
| 道具の版 | `cargo-deny --version`・`cargo-audit audit --version` の出力 |
| 実行の結果 | `audit-run: result: ` の値。参考結果で、中身の判定は人が行う（`DPOL-35`） |
| 例外の期限の確認 | `audit-run: exception expiry: ` の行（`ok`／`findings (exit 1)`／`error (exit N)`）。行が無いときは「未確認」 |
| 実行の前後で DB・Cargo.lock が不変か | `audit-run: invariant: ` の行（`unchanged`／`changed (...)`／`unreadable`）。行が無いときは「未確認」 |

## 未記録の規則

次のどれかに当たれば、取得日と commit の欄に「未記録」と書き、理由を 1 行添える。

- 同じ記録に属する `make audit-fetch` の出力が無い
- 2 つの commit が一致しない
- 値が 40 桁の 16 進でない
- 必要な行が無い

`audit-run: invariant: unchanged` の行が無いときは、不変の欄を「未確認」とする（`changed`・`unreadable` はその値のまま写し、実行の結果は error になる）。

取得日は、DB の commit の日時・ファイルの mtime・reflog・記入日・`ls-remote`・道具の取得のログのどれでも代えない。

## 書かないもの

絶対パス・ホスト名・道具の生の出力・秘密値（SECR-23。置き場は `<cargo-home>` と書く）。private の spec の実測の値も写さない。

## 記入済みの記録の置き場

未決（人が決める）。CI での記録は `TASK-680`、定期の実行ごとの取得日は `TASK-681`（`DPOL-35`）。

## 空の表

| 欄 | 値 |
| --- | --- |
| 記入日（UTC） | `<YYYY-MM-DD>` |
| 対象の repo の commit | `<40 桁の 16 進>` |
| 取得の段の DB の commit | `<40 桁の 16 進>` |
| 取得日時（UTC） | `<YYYY-MM-DDThh:mm:ssZ>` |
| 取得日 | `<YYYY-MM-DD>` |
| 実行の段の DB の commit | `<40 桁の 16 進>` |
| 2 つの commit の一致 | `<一致／不一致>` |
| 実行の段 | `<no-fetch／無し>` |
| 道具の版 | `<cargo-deny の版>`・`<cargo-audit の版>` |
| 実行の結果 | `<ok／findings／error>` |
| 実行の前後で DB・Cargo.lock が不変か | 未確認（4/4 #373） |
