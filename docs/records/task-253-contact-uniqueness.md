# TASK-253: 連絡先の固定・一意・統合なし（記録）

対象は `LIFE-18`（関連 `LIFE-19`・`IDLK-26`）。spec は `70fde470` で読んだ。行のステータスは変えない。参照実装の合格は組込み先の合格に数えない（`ACPT-7`）。

## 1/4（#1733）: 連絡先を招待に固定して一意にする

### 前からあったもの

- 一意: 参照実装の一意制約、契約ケース `AUDB-49/contact-unique-sequential`・`-concurrent`、代替実装の重複の拒否。
- 固定: 招待の消費の入力に連絡先の引数は無く、連絡先は招待の行から引く。連絡先の無い招待は拒否する（#6451）。

### 足したもの

- `Contact` を、保存・配送に使う元の値（`as_str`。書き換えない）と、一意の比較用キー（`comparison_key`）に分けた。`new` はメールアドレス（WHATWG HTML の valid email address で、全体 254 文字まで。RFC 3696 の Errata 1690）か電話番号（E.164）だけを受ける（Claude の案・利用者の確認待ち）。`Contact` の `PartialEq` は外した。
- 契約テスト: `AUDB-49/contact-unique-case-variant`（大小だけ違う 2 人目の拒否と、登録した値がそのまま読み返せること）。読み返しの口 `PrincipalContactProbe::stored_contact` を足した。
- 契約テスト: `AUDB-15/redeem-contact-case-variant`（大小だけ違う招待の受諾の巻き戻し、固定した値の読み返し、電話番号の受諾）。`AUDB-49/contact-unique-concurrent` は大小の変種を混ぜ、全員の保存値から持ち主が 1 人であることを見る。読み返しの口 `InvitationReadBack::read_redeemed_contact` を足した。
- 参照実装の `principal_contacts.contact` と `invitations.contact` に同じ形の CHECK を足し、境界の値で `Contact::new` と受理が一致すること（拒否は 23514 と制約名）を `principal_contract_pg` で確かめる。規則外の行を作る `invitation_pg` だけは制約を外す。
- 参照実装は連絡先の表に比較用キーの列を足し、一意制約をその列に移した。招待の行の値も `Contact` の規則を通す（外れる行は `Unknown`）。

### 受ける形と比較用キーの正規化は仮の案（決定ではない。人の確認待ち）

> 2026-12-27 の注: 上の見出しと、下の「Claude の案・利用者の確認待ち」は記録した時点のもの。同日 02:32 UTC に、利用者が複数の伺いへの一括の答え「推奨で」で、この節の形（メール: 元の値のまま保存・配送し、重複の判定だけ小文字。HTML 標準の形で 254 文字まで。電話番号: 国際形式だけ）を選んだ（個々の問いへの答えではなく、範囲は示した推奨の文まで）。根拠は #1733 のコメント（issuecomment-8109921200）。spec には `D-2026-12-27-1` の (3)(e) として記録した。行を確定にしない（`ACPT-7`）。国ごとの番号計画を見ないことと、正しい国際形式で渡すのが呼び出し側の責任であることも、同じ (3)(e) に入っている。電話番号の桁数の下限を決めていないことは (3)(e) に無く、Claude が書いた補足である。

- 受ける形は 2 つ。`Contact` の型は 1 つで、種類は `@` の有無で決まり、2 つの形は重ならない。
  - メールアドレス: 上の WHATWG の形で全体 254 文字まで。
  - 電話番号: `+` の後に数字だけ、先頭は 1〜9、15 桁まで（E.164）。空白・ハイフン・丸括弧・`00` 始まり・`+` だけは拒否する。桁数の下限は出典が無いので決めていない（1 桁以上を受ける）。比較用キーは元の値と同じ。
  - `Contact::new` は国ごとの番号計画を見ない（国内の先頭の 0 を残した `+81090…` と `+8190…` は別の値になる）。正規の E.164 にしてから渡すのは呼び出し側の義務。
  - 根拠: `IDLK-26`・`LIFE-62`（どちらも Must・検討中）は登録の連絡先にメールと SMS の宛先の両方を挙げる。
  - 電話番号を登録できることは SMS のコードを有効にすることではない（`AMTH-28`〜`32` は変わらない）。SMS を有効にしない構成で電話番号だけを登録した本人は、確認コードを受け取れない。
- メールの形の根拠の案: PoC-8 の実行前の固定は小文字化で、形は `@` が 1 個であることと長さを見ていた。この案との差は次のとおり。
  - 空白は PoC が前後を削るのに対し、拒否する（より厳しい側）。
  - `@` の数は同じ（1 個）。長さは全体 254 文字とドメインのラベル 63 文字を上限にする。
  - 使える文字を絞る。前は atext と `.`、後ろは英数字とハイフンのラベル。1 つの値が複数の宛先（カンマ区切り）や飾り（山括弧・コメント）に読まれないようにする。
- 代償: 引用符つきの local-part と国際化アドレスは登録できない。`@` の前の大小を区別するサーバーの 2 つの宛先は、同じ連絡先として 2 件目を拒否する（拒否の側）。
- 事業者ごとの同一視（`+tag`・ドット）はしない。
- 一意の判定には `comparison_key` を使う（実装の義務）。

### 含めないもの

| 項目 | 行き先 |
|---|---|
| 連絡先の変更の保存の契約と実装、操作中のセッションの条件を同じ 1 操作で確かめること（引き継ぎの項） | #1734（前提: #7896 の答え・#1587） |
| 招待の発行での重複と連絡先の無い発行の拒否 | #1725・#1734（実装は #1725、変種 100 件の試験は #1734） |
| 空白・タブ・制御文字を含む変種 100 件の試験 | #1734 |
| 本人・招待の契約テストのケースの追加 | #8002・#8008 |

### `IDLK-26` の工数の増分（案。spec への記録は利用者）

- 済み: 消費の側の必須化と拒否（#6451）。
- 残り: 発行の拒否と本人の作成の拒否の試験（各 100 件）。発行の操作 `issue_invitation` は #1724 で保存先の契約に入ったが、本体の発行の流れにはまだつながっていない（2026-12-27 の時点）。増分の案は 2h の 1 件分。

### 確かめ

- `make check`・`make lint`・`make build`・`make test`・`make db-contract`・`make secret-scan` は終了コード 0。
- `adapter-pg` の Docker の試験（`#[ignore]`）を全部流した。1 回目の失敗は 2 件: `invitation_pg` は追加した試験の連絡先の衝突で、直して単独で通した。`outbox_lease_sigkill_pg` は kill 前の状態が作れない失敗で、変更の対象外の経路。単独の流し直しは通った。
- `it-harness` の Docker の試験は流していない（変更していない）。
- `make api-diff` は未検証（`cargo-public-api` が無い）。この時点の公開の口の変更は `Contact::comparison_key` の追加だけ（受ける形を絞った後は、下の追記の変更が加わる）。
  - 2026-12-27 の注: 版を上げた後の `api-diff` の結果は PR #8069 の本文にある。
- 手元の変異（コミットしない。比較用キーを分ける前の形で流した。分けた後は流していない）: 小文字化を外すと、core・`minimal-host`・`third-party-host` の変種の試験が落ちた。
- 手元の変異（コミットしない）: 招待の行の値を `Contact` に通す処理を外すと、非 ASCII の行の確かめが落ちた（消費が成功した）。
- 比較用キーを分けた後の確かめ: 上の make の `check`・`lint`・`build`・`test`・`db-contract`・`secret-scan` は終了コード 0。`adapter-pg` の Docker の試験は `invitation_pg`・`invitation_contract_pg`・`principal_contract_pg`・`profile_ops_pg`・`registration_finish_pg`・`enrollment_pg`・`storage_dump_pg`・`serializable_consume_once_pg`・`expiry_boundary_pg`・`minimal_host_pg`・`type_roundtrip_pg` と `ops_registry_pg`（`operation_secrets_are_registered` の 1 件）が通った。残りの Docker の試験はこの形では流し直していない。
- 受ける形を 1 つのアドレスに絞り、変種の契約テストを足した後の確かめ（上の結果は前の形のもの）: `core`・`db-tests`・`minimal-host`・`third-party-host`・`adapter-pg` の `cargo test --locked --no-fail-fast`、この 5 crate の clippy（`-D warnings`・`--all-targets`）、`cargo fmt --check`、`make check`・`make db-contract`・`make secret-expose`、editorconfig-checker は終了コード 0。`adapter-pg` の Docker の試験は `principal_contract_pg`・`invitation_pg`・`invitation_contract_pg`・`profile_ops_pg`・`registration_finish_pg`・`enrollment_pg` が通った。ほかの Docker の試験と `make lint`・`make build`・`make test` はこの形では流していない。公開の口の変更は、`Contact::comparison_key` の追加と `PartialEq`・`Eq` の削除、`PrincipalContactProbe::stored_contact` と契約テストのケース 1 件の追加。
- 模擬の変異（`db-tests` の `principal_contact_fake` に常設）: 元の値で一意を判定する実装と、小文字化した値を保存する実装は、変種のケースだけが落ちる。
- 模擬の変異（常設）: 招待は「元の値で一意を判定」「小文字にして固定」が `AUDB-15/redeem-contact-case-variant` で落ちる（`invitation_concurrent`）。本人は「一意の制約は元の値で、キーの重複は読んでから書く」が同時のケースだけで落ち、元の値で判定する実装は同時と変種の 2 件で落ちる（`principal_contact_fake`。上の「変種のケースだけ」は前の形の結果）。
- 2 つの形と招待の変種のケースを足し、main（#8077 を含む）を取り込んだ後の確かめ: 5 crate の `cargo test --locked --no-fail-fast`、`cargo check --workspace --all-targets --locked`、5 crate の clippy（`-D warnings`）、`cargo fmt --check`、`make check`・`make db-contract`・`make secret-expose`、editorconfig-checker は終了コード 0。`adapter-pg` の Docker の試験は `principal_contract_pg`・`invitation_pg`・`invitation_contract_pg`・`expiry_boundary_pg`・`storage_dump_pg`・`serializable_consume_once_pg`・`consume_once_multiprocess_pg` が通った。`serializable_tables_pg`・`registration_finish_pg`・`profile_ops_pg`・`enrollment_pg` は、この後に契約ケースの乱数の取り方・字下げ・`invitation_contract_pg` の件数を直す前の流しで通った。ほかの Docker の試験と `make lint`・`make build`・`make test` は流していない。
- 追加の変異（常設。`invitation_concurrent`）: 「一意は元の値だけ／無しで、キーの重複は読んでから書く」と「拒否のときに持ち主の値を書き換える」は、`AUDB-15/redeem-contact-case-variant` だけで落ちる。このケースは、別々の招待 64 件の同時の受諾（大小の変種）と、持ち主の値の読み返し直しも見る。
- 同時の受諾の確かめを足した後の最終の形: 5 crate の `cargo test --locked --no-fail-fast`、`cargo check --workspace --all-targets --locked`、clippy（`-D warnings`）、`cargo fmt --check`、`make check`・`make db-contract`・`make secret-expose`、editorconfig-checker は終了コード 0。`adapter-pg` の Docker の試験は `principal_contract_pg`・`invitation_pg`・`invitation_contract_pg`・`serializable_tables_pg`・`registration_finish_pg`・`profile_ops_pg`・`enrollment_pg` が通った。`make lint`・`make build`・`make test` は、`main` を取り込んだ形で流した結果を PR の本文に書く。

## 追記: 発行の拒否（`TASK-245` 2/8・#1725）

上の文は記録した時点のもので、書き換えない。`InvitationStore::issue_invitation` の契約に、比較用キーが登録済みの本人の連絡先と一致する発行の拒否を足した（`LIFE-18`）。詳細は `docs/records` の TASK-245 の記録。
