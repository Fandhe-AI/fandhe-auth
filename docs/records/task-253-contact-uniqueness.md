# TASK-253: 連絡先の固定・一意・統合なし（記録）

対象は `LIFE-18`（関連 `LIFE-19`・`IDLK-26`）。spec は `70fde470` で読んだ。行のステータスは変えない。参照実装の合格は組込み先の合格に数えない（`ACPT-7`）。

## 1/4（#1733）: 連絡先を招待に固定して一意にする

### 前からあったもの

- 一意: 参照実装の一意制約、契約ケース `AUDB-49/contact-unique-sequential`・`-concurrent`、代替実装の重複の拒否。
- 固定: 招待の消費の入力に連絡先の引数は無く、連絡先は招待の行から引く。連絡先の無い招待は拒否する（#6451）。

### 足したもの

- `Contact` を、保存・配送に使う元の値（`as_str`。書き換えない）と、一意の比較用キー（`comparison_key`）に分けた。`new` は ASCII の図形文字だけを受ける。
- 参照実装は連絡先の表に比較用キーの列を足し、一意制約をその列に移した。招待の行の値も `Contact` の規則を通す（外れる行は `Unknown`）。

### 比較用キーの正規化は仮の案（決定ではない。人の確認待ち）

- 根拠: PoC-8 の実行前の固定は小文字化。空白は PoC が前後を削るのに対し、この案は拒否する（より厳しい側）。
- 代償: 非 ASCII のアドレスは登録できない。ローカル部の大小を区別するサーバーの別の宛先どうしは、同じ連絡先として 2 件目を拒否する（拒否の側）。
- 事業者ごとの同一視（`+tag`・ドット）はしない。
- `Contact` の `==` は元の値の完全一致。一意の判定には `comparison_key` を使う（実装の義務）。変種の契約テストは #1734。

### 含めないもの

| 項目 | 行き先 |
|---|---|
| 連絡先の変更の保存の契約と実装、操作中のセッションの条件を同じ 1 操作で確かめること（引き継ぎの項） | #1734（前提: #7896 の答え・#1587） |
| 招待の発行での重複と連絡先の無い発行の拒否 | #1724・#1725（TASK-245） |
| 変種 100 件の試験、`contract::principal` の変種のケース | #1734 |
| 本人・招待の契約テストのケースの追加 | #8002・#8008 |

### `IDLK-26` の工数の増分（案。spec への記録は利用者）

- 済み: 消費の側の必須化と拒否（#6451）。
- 残り: 発行の拒否と本人の作成の拒否の試験（各 100 件。発行の操作が要る）。増分の案は 2h の 1 件分。

### 確かめ

- `make check`・`make lint`・`make build`・`make test`・`make db-contract`・`make secret-scan` は終了コード 0。
- `adapter-pg` の Docker の試験（`#[ignore]`）を全部流した。1 回目の失敗は 2 件: `invitation_pg` は追加した試験の連絡先の衝突で、直して単独で通した。`outbox_lease_sigkill_pg` は kill 前の状態が作れない失敗で、変更の対象外の経路。単独の流し直しは通った。
- `it-harness` の Docker の試験は流していない（変更していない）。
- `make api-diff` は未検証（`cargo-public-api` が無い）。公開の口の変更は `Contact::comparison_key` の追加だけ。
- 手元の変異（コミットしない。比較用キーを分ける前の形で流した。分けた後は流していない）: 小文字化を外すと、core・`minimal-host`・`third-party-host` の変種の試験が落ちた。
- 手元の変異（コミットしない）: 招待の行の値を `Contact` に通す処理を外すと、非 ASCII の行の確かめが落ちた（消費が成功した）。
- 比較用キーを分けた後の確かめ: 上の make の `check`・`lint`・`build`・`test`・`db-contract`・`secret-scan` は終了コード 0。`adapter-pg` の Docker の試験は `invitation_pg`・`invitation_contract_pg`・`principal_contract_pg`・`profile_ops_pg`・`registration_finish_pg`・`enrollment_pg`・`storage_dump_pg`・`serializable_consume_once_pg`・`expiry_boundary_pg`・`minimal_host_pg`・`type_roundtrip_pg` と `ops_registry_pg`（`operation_secrets_are_registered` の 1 件）が通った。残りの Docker の試験はこの形では流し直していない。
