# TASK-751 外部 Identity の識別と一意性の記録

`TASK-751`（親 Issue #5510）の記録の置き場。対象のビヘイビアは `IDLK-1`〜`IDLK-4`。
1/8（Issue #5511）は `IDLK-3` の案と影響の整理を書いた。2/8 以降は見出しだけ置く。
2026-12-18 追記: 3/8〜8/8 の節を埋めた。2/8 の本体は人の記録のため触れない（Issue クローズの追記のみ）（上の文は書いた時点のもの）。

この文書は判断の材料の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`IDLK-1`〜`IDLK-4` のステータスは検討中のまま変えない。spec の本文は転記せず、ID と位置で引く。
「書き手の読み」と書いた箇所は決定ではなく、人が確かめる。

- 基準: この repo の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`。
  `D-2026-12-18-5` は pin に入っておらず、決定を読んだ spec の commit は `71cdeeb`（spec repo の main）である。
  本記録は `71cdeeb` の原文に基づく。pin を上げるかと時期は利用者が決める（この PR では上げない）。

## 1/8 IDLK-3 の同じ接続の 2 つ目の subject の案の整理（#5511）

### 1. 目的と範囲

- 対象は `IDLK-3`（同じ接続で 2 つ目の subject を持てるか、本人あたりの外部 Identity の数の上限）。
- 1/8 は記述だけで、コードと試験は作らない。案ごとの影響を並べ、判定は 2/8（#5512）で人が行う。
- 順序は `TASK-751` の内容に従う（先に `04-behavior/` で形を決め、その後で実装する）。

### 2. 案

`Q-2026-10-30-13` の選択肢を ID で引く。

| 案 | 内容 |
| --- | --- |
| (a) | 同じ接続では 1 人の本人に外部 Identity 1 件。別の接続なら複数持てる |
| (b) | 同じ接続でも複数を許し、本人あたりの数に上限を置く |
| (c) | 同じ接続でも複数を許し、上限を置かない |

`Q-2026-10-30-13` の推奨は (a)。(b) を採る場合の上限の値は、決定の後に設定の検査関数の境界へ置くとされている。

### 3. 案ごとの影響

どの案でも `IDLK-2`（同じ `ExternalIdentityKey` は高々 1 人の本人）と `IDLK-4`（メール一致だけでは連結しない）は変えない。

| 観点（根拠の行） | (a) 1 人 1 件 | (b) 複数・上限あり | (c) 複数・上限なし |
| --- | --- | --- | --- |
| 連結の一意性と原子的な操作（`IDLK-2`） | 鍵の一意性に加え、（本人, 接続）で高々 1 件にする判定が原子的な操作の中で要る（書き手の読み） | 鍵の一意性に加え、本人あたりの件数の上限の判定が同じ操作の中で要る（書き手の読み） | 鍵の一意性だけで足りる（書き手の読み） |
| 解除の判定（`IDLK-8`） | 残る手段は passkey と有効な接続の外部 Identity。接続あたり 1 件なので数え方は単純（`Q-2026-10-30-13` の推奨の理由） | 同じ接続の複数件が残る手段に入り、数え方の境界が増える（書き手の読み） | (b) と同じ（書き手の読み） |
| 設定の検査（`HOST-17`） | 数の境界は要らない（書き手の読み） | 上限の値と検査関数の境界が要る（`IDLK-3` の期待） | 要らない（書き手の読み） |
| 拒否の経路と監査（`IDLK-7`・`HOST-13`） | 同じ接続の 2 つ目は拒否。記録の項目は `IDLK-7` の範囲で、subject・メールの値を含めない。既存の事象に `AuthEvent::ExternalIdentityLinkRejected`（`crates/core/src/auth_event_sink.rs`）がある | 上限超過の拒否が加わる | 数による拒否は無い |
| 連結の完了処理（`IDLK-6`） | 別の本人に連結済みの拒否と、同じ本人への再連結の冪等（`IDLK-6`）に加え、同じ本人・同じ接続・別 subject の拒否が要る（書き手の読み） | 上限内かの判定が加わる | 追加は無い |
| 3/8〜7/8 への波及 | 契約テストと型に（本人, 接続）の一意性が入る | 上限の設定と境界の試験が入る | 最小 |

### 4. 04-behavior を先に決める手順と今の位置

- 順序は「案の整理（1/8）→ 人の決定（2/8）→ 04 への追記 → 実装（3/8〜）」。
- `D-2026-12-18-5` の (3)(b) に答えが記録され、`IDLK-3` に 2026-12-18 の追記がある。中身は「同じ接続では 1 人の本人に外部 Identity 1 件。本人あたりの数の上限は別に置かない」で、案 (a) と同じ向き。
- 但し書き: 答えは利用者の一括の答え「ok」で、範囲は推奨の題と説明まで。同じ接続の 2 つ目の連結を拒否する側と読むのは記録者の読み（同 (4)(b)）で、利用者の決定ではない。
- この repo では `docs/spec` を直さない。2/8 を閉じるかと、その記録の仕方は人が決める。

### 5. 人が決めること（推奨は付けない）

- 2/8 で上の答えを採るかの判定。
- 「同じ接続」の単位が接続 ID だけか、issuer・名前空間を含むか（`IDLK-1` の鍵は 3 要素の組）。
- 2 つ目の連結を拒否するときの外向きの形（`IDLK-2` は他の拒否と同じ形、`PLG-32`）。
- 無効化された接続の外部 Identity を 1 件に数えるか（`IDLK-10`・`IDLK-8`）。
- spec の pin を上げる時期。

### 6. 3/8 以降への申し送り

- pin の差（上の基準の行）。3/8 以降は、決定を読む spec の版を人が決めてから進める。
- (a) を採った場合の契約テストの候補: 同じ本人・同じ接続・別 subject の同時の連結で、成立が高々 1 件（`IDLK-2` と同じ形）。
- 数の境界を置かない場合、`HOST-17` に足すものは無いという読み（`D-2026-12-18-5` の (4)(b) にならう。書き手の読み）。

### 7. 参照

- `04-behavior/identity-link.md`: `IDLK-1`〜`IDLK-4`・`IDLK-6`・`IDLK-7`・`IDLK-8`・`IDLK-10`
- `04-behavior/host-ports.md`: `HOST-17`
- `01-brainstorm.md`: `Q-2026-10-30-13`・`D-2026-10-30-3`・`D-2026-12-18-5`
- `05-tasks.md`: `TASK-751`

### 8. 判定

空欄。記入は人が行う。

## 2/8（#5512）

未着手。

2026-12-18 追記: Issue は 2026-12-18 に閉じた。閉じたときのコメントは `D-2026-12-18-5` を引く。この節の記入の仕方は人が決める（1/8 の 4.）。

## 3/8（#5513）

外部 Identity の識別の組の型を実装した。判定は人が行う（ACPT-7）。

- 型: `fandhe_auth_core::external_assertion::ExternalIdentityKey`（仮称・置き場は〔提案〕で人の確認待ち）。実装は `crates/core/src/external_assertion/identity_key.rs`。
- 欄は接続 ID・issuer・subject の 3 つだけで非公開。メール・表示名・認証根拠は持たない（`IDLK-1`）。`ExternalAssertion::identity_key` で導く。`Hash` は手書き、`Debug` は 3 要素とも伏せる（`IDLK-18`・`SECR-23`）。
- 引いた ID: `IDLK-1`・`IDLK-18`・`PLG-15`・`SECR-23`。根拠を読んだ spec の版は `71cdeeb`（pin `fbc28b7` には `D-2026-12-18-5` が無い）。`D-2026-12-18-5` の (3)(b) の値はこの段では使わない（4/8・5/8 の受け先）。
- `IDLK-1` を満たしたことを意味しない。検討中のまま。
- 受け先: 連結の契約は 4/8、メモリ実装は 5/8、負の試験・公開 API の走査は 6/8、契約テストは 7/8、使い方の文書は 8/8。
- 人が決めること: 名前と置き場、`new` を公開することの是非、`Debug` で接続 ID・issuer を伏せるかの規約の欠け。
- 判定: 空欄。記入は人が行う。

## 4/8（#5514）

- 作ったもの: `crates/core/src/db_contract/identity_link.rs`。`IdentityLinkStore`（連結・鍵からの引き当て・本人からの一覧の 3 操作。18 個目の領域の trait）・`ExternalIdentityLink`・`IdentityLinkOutcome`（`Linked`・`Unchanged`）と、`Rejection::AlreadyLinked`。`ExternalStore` にはメソッドを足さず、互換を保つ追加にした（`!` なし）。
- 引いた ID: `IDLK-1`〜`IDLK-4`・`IDLK-6`・`IDLK-7`・`AUDB-74`・`AUDB-2`・`AUDB-3`・`AUDB-5`・`AUDB-28`・`AUDB-30`・`HOST-11`・`HOST-12`・`D-2026-12-18-5`。根拠を読んだ spec の版は `71cdeeb`（pin は上げない）。
- 契約の要点: 同じ鍵は高々 1 人の本人。別の本人の鍵は `AlreadyLinked`（付け替えない）。同じ本人の同じ鍵は `Unchanged`（行も記録も増えない）。同じ本人が同じ接続 ID の別の鍵を持つ連結は `AlreadyLinked`。別の接続は複数可。一意性は DB の条件で守る原子的な 1 操作（実装の義務で、契約テストは 7/8）。
- 試験〔モック〕: `crates/core/tests/db_contract_identity_link.rs`（試験の中の逐次の参照モデル）。`IDLK-2` を満たした根拠にならない。
- Claude の読みと案（決定ではない）: `IDLK-2` の「残りは連結済み」と `IDLK-6` の冪等を `Unchanged` で両立する読み。「同じ接続」は接続 ID だけで見る。拒否と `Unchanged` は記録を書かない。無効化された接続の数え方（`IDLK-10`）は未決で、数える側に倒した。
- 人が決めること: 名前と置き場（`IdentityLinkStore`・`ExternalIdentityLink`・`Unchanged`・`AlreadyLinked`。`AlreadyRegistered` の流用との比較）、上の読みと案、鍵の重複と同じ接続の 2 つ目で拒否の分類を分けるか、spec の pin を上げる時期。
- 受け先: メモリ実装と同時の連結は 5/8、負の試験は 6/8、契約テストと変異は 7/8、使い方の文書は 8/8、連結の保存の境界・解除・行の内部 ID は `TASK-794`、step-up・完了処理・監査は `TASK-752`。
- `IDLK-2`・`AUDB-74` を満たしたことを意味しない。検討中のまま。
- 判定: 空欄。記入は人が行う。

## 5/8（#5515）

- 作ったもの: `crates/db-tests/tests/identity_link_memory/{store.rs,main.rs}`。`MemoryIdentityLinkStore`（試験専用のメモリ実装。名前と補助の口は仮称）と、逐次の分岐・同時の連結・ロックの毒・`Debug` の試験。依存は足していない。
- 引いた ID: `IDLK-1`〜`IDLK-3`・`IDLK-6`・`IDLK-18`・`AUDB-28`・`AUDB-74`・`HOST-11`・`LIB-6`・`D-2026-12-18-5`。根拠を読んだ spec の版は `71cdeeb`（pin は上げない）。
- 試験〔モック〕: 同時の連結は実スレッドを `Barrier` で同時に出す（8 本 × 64 回）。同じ鍵で別の本人、同じ鍵で同じ本人、同じ本人・同じ接続 ID の別の鍵で `Linked` がちょうど 1 件、別々の接続 ID は全て `Linked`。プロセス内のロックだけで守るので `IDLK-2`・`AUDB-74` を満たしたことを意味しない。検討中のまま。変異を検知する枠は 7/8。
- Claude の読みと案（決定ではない）: 置き場は `tests/` の中（`session_memory` の前例）。行と記録を 1 つのロックで持つ。記録の種別は検査せず入力のまま足す。拒否と `Unchanged` は記録を書かない。同時の本数・回数は要件の値ではない。
- 人が決めること: 名前と置き場（TASK-716 との関係）、上の読み。
- 受け先: 負の試験は 6/8、契約テストと変異は 7/8、使い方の文書は 8/8、解除・行の内部 ID は `TASK-794`、step-up・完了処理・監査は `TASK-752`。
- 判定: 空欄。記入は人が行う。

## 6/8（#5516）

- 作ったもの: `crates/db-tests/tests/identity_link_memory/email_negative.rs`（振る舞いの負の試験）と `crates/core/tests/identity_link_no_email_scan.rs`（連結の経路の走査）。`main.rs` に `mod email_negative;` を足した。依存は足していない。
- 引いた ID: `IDLK-1`・`IDLK-3`・`IDLK-4`・`LIFE-19`・`A-2026-10-30-7`・`D-2026-10-15-10`・`SECR-23`。根拠を読んだ spec の版は pin（`IDLK-4` の行は `71cdeeb` と同じ）。
- 試験〔モック〕: 検証済みの印なし・あり・外部側でメールを変えて合わせた入力の 3 操作を各 100 件流し、メールの一致だけで連結された件数は 0 件（`idlk4_*`）。陽性対照は、明示の連結が成立すること、メールで照合する誤った解決を同じ判定が 300 件とも検知すること。走査は発見的で、`IDLK-4` を満たしたことを意味しない。検討中のまま。
- Claude の読みと案（決定ではない）: 連結の経路にメールを受ける口が無いので、振る舞いの試験だけでは空振りになる。陽性対照と、型の形・語（`mail`・`contact`）の走査で補う。走査は `external_login` も含める。
- 確かめていないこと（受け先）: 連結が `IDLK-5` の手順か `IDLK-12`・`IDLK-13` の本人の作成だけで成立する経路は、完了処理の入口（`TASK-724`）・step-up と完了処理（`TASK-752`）・JIT（`TASK-756`）ができるまで確かめられない。契約テストのケース表と変異の検知は 7/8、使い方の文書は 8/8、解除・行の内部 ID は `TASK-794`。実物の IdP での確認は〔未実行〕。
- 人が決めること: 語の一覧と走査の範囲、試験の置き場。
- 判定: 空欄。記入は人が行う。

## 7/8（#5517）

- 作ったもの: `crates/db-tests/src/contract/identity_link.rs`（公開のケース表 `cases`。7 件）、`crates/db-tests/tests/identity_link_memory/contract.rs`（メモリ実装に表を流す）、`crates/db-tests/tests/mutation/identity_link_m74.rs`（連結を重ねる 5 つの変異）。`frame.rs` の `Shape` に `ReassignsLink`・`DropsLinkUniqueness` を足した。依存は足していない。`grant_suite` には結線していない。
- 引いた ID: `AUDB-74`・`IDLK-1`〜`IDLK-3`・`IDLK-6`・`AUDB-4`・`AUDB-6`・`AUDB-15`・`AUDB-28`・`AUDB-30`・`D-2026-12-18-5`・`DPOL-31`・`LIB-6`・`SECR-23`。根拠を読んだ spec の版は `71cdeeb`（pin は上げない）。
- 試験〔モック〕: 表の 7 件（別の本人 64 人の同時の連結・付け替え 0・再連結の冪等・同じ接続の 2 つ目・別の接続・完全一致・一覧と引き当ての一致）がメモリ実装で全件合格。変異 5 件（読んでから書く・付け替え・鍵の一意の欠け・（本人, 接続 ID）の一意の欠け・再連結で行を重ねる）は全て検知。メモリ実装の `join_all` は実質逐次で、同時性の証拠にならない（実スレッドは 5/8）。`IDLK-2`・`AUDB-74` を満たしたことを意味しない。検討中のまま。
- Claude の読みと案（決定ではない）: ケース id・変異 ID・`Shape` の名前は仮称。本数・回数（64 × 100）は要件の値ではない。「同じ接続」は接続 ID だけで見る。
- 確かめていないこと（受け先）: `AUDB-74` の操作 (3) 解除と同時操作・(4) 失敗の注入・(6) 外部トークンの列の検査、記録（`ChangeKind::Link`）の件数は、契約に口が無く未充足（`TASK-794`・`TASK-752`）。提供形と変異の公開は `TASK-718`、メモリ実装の置き場は `TASK-716`。
- 人が決めること: 名前（仮称）、パラメータ、spec の pin を上げる時期。
- 判定: 空欄。記入は人が行う。

## 8/8（#5518）

記述だけの段。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`IDLK-1`〜`IDLK-4`・`AUDB-74` は検討中のまま変えない。本番コード・公開 API・依存は変えない。spec の本文は転記せず ID で引く。

### 1. 段ごとの対応

| 段 | Issue | PR | 置き場 | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/8 | #5511 | #7007 | この記録の 1/8 | なし（記述のみ） |
| 2/8 | #5512 | なし | 記録は人 | なし |
| 3/8 | #5513 | #7009 | `crates/core/src/external_assertion/identity_key.rs` | 型の単体試験・doc（本段で個別には再確認していない） |
| 4/8 | #5514 | #7010 | `crates/core/src/db_contract/identity_link.rs` | `crates/core/tests/db_contract_identity_link.rs` |
| 5/8 | #5515 | #7011 | `crates/db-tests/tests/identity_link_memory/{store,main}.rs` | 逐次・同時・ロックの毒・`Debug` |
| 6/8 | #5516 | #7012 | `.../identity_link_memory/email_negative.rs` | `crates/core/tests/identity_link_no_email_scan.rs` |
| 7/8 | #5517 | #7013 | `crates/db-tests/src/contract/identity_link.rs` | `.../identity_link_memory/contract.rs`・`tests/mutation/identity_link_m74.rs` |

### 2. 使い方

名前は全て仮称〔提案〕で、人が確かめる。新しいコード片は書かず、compile される rustdoc の例（`IdentityLinkStore` と `ExternalIdentityLink` の doc）を読む。

- 使う型: `fandhe_auth_core::external_assertion::ExternalIdentityKey`、`fandhe_auth_core::db_contract::{ExternalIdentityLink, IdentityLinkOutcome, IdentityLinkStore}`、`Rejection::AlreadyLinked`。いずれも公開（`lib.rs`・`db_contract.rs`・`external_assertion.rs` で確認）。
- 識別の組は接続 ID・issuer・subject の 3 要素の完全一致で、正規化しない。メール・表示名を持たない（`IDLK-1`・`IDLK-4`）。`ExternalAssertion::identity_key` で導く。`Debug` は値を伏せる（`IDLK-18`・`SECR-23`）。
- 保存の実装を足すときに守ること（`IdentityLinkStore` の doc が正）:
  - 同じ鍵は高々 1 人に連結する。別の本人の鍵は `AlreadyLinked` で、付け替えない。
  - 同じ本人の同じ鍵は `Unchanged`（行も記録も増やさない。`IDLK-6`）。
  - 同じ本人が同じ接続 ID で別の鍵を持つ連結は `AlreadyLinked`（`IDLK-3`・`D-2026-12-18-5`）。別の接続なら複数持てる。
  - 一意性は DB の条件による原子的な 1 操作で守り、読んでから書く形に割らない（`AUDB-2`・`AUDB-3`・`AUDB-15`）。
  - 変更と記録（`ChangeKind::Link`）は同じ単位（`HOST-11`・`HOST-12`）。成否不明は `StoreError::Unknown` で、成功と読まない（`AUDB-28`）。
  - 誤りの中身を外に出さない（`AUDB-5`・`LIB-3`・`THRT-25`）。一覧で本人が未知でも区別しない。
- 契約テストの流し方: `fandhe_auth_db_tests::contract::identity_link::cases()`（7 件）を `runner::run_cases` で自分の実装に流す。例は `crates/db-tests/tests/identity_link_memory/contract.rs`。0 件の表を合格にしない（`AUDB-6`）。`grant_suite` には結線していない。db-tests は `publish.workspace = true` だが、提供形は `TASK-718` で決まる。
- メモリ実装 `MemoryIdentityLinkStore` は試験専用で `tests/` の中にある。実 DB の実装はこの repo に無く、組込み先の担当。メモリ実装の合格はプロセスをまたぐ原子性の証拠にならない（`AUDB-15`・`LIB-6`）。`join_all` の同時は実質逐次で、実スレッドの同時は 5/8 の試験が持つ。
- 変えるとき: 拒否・結果の区分を足すなら、網羅の `match`・ケース表・変異を同じ PR で合わせる。期待を緩めない（`AUDB-6`）。公開 API の変更は、破壊的変更の印の要否を `.claude/rules/conventional-commits.md` で確かめる。

### 3. 結果（2026-12-18 に新規に実行）

基準: base は `02a14272`、`docs/spec` の pin は `fbc28b7`（この環境では submodule を取得しておらず spec の原文は再確認していない。各段の記録の版に従う）。cargo 1.100.0・rustc 1.100.0。出力の全文は載せない。

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_identity_link` | 0 | 2 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --test identity_link_no_email_scan` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --doc identity_link` | 0 | 3 passed と 2 passed（2 つの doc 試験の実行）、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test identity_link_memory` | 0 | 20 passed、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation identity_link` | 0 | 8 passed、0 failed（0 件ではない） |
| `make build` | 0 | 警告・誤り 0 |
| `make test` | 0 | 278 件の結果行で合計 3267 passed、0 failed、177 ignored |
| `make lint` | 0 | 警告・誤り 0 |
| `make check` | 0 | editorconfig・shellcheck・各走査とも違反 0（検査不能なし） |

全て〔モック〕・メモリ実装・走査の結果で、`IDLK-1`〜`IDLK-4`・`AUDB-74` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

### 4. 受け入れ条件との対応

- 使い方の文書がある: 上の「使い方」。
- `cargo test` が通る: `make test` の行（`cargo test --workspace --locked`）。
- 結果の出力を記録している: 上の「結果」の表。

### 5. 限界・残り

- 未充足の受け先: `AUDB-74` の操作 (3)(4)(6) と記録の件数（`TASK-794`・`TASK-752`）。`IDLK-5`・`IDLK-12`・`IDLK-13` の経路（`TASK-724`・`TASK-752`・`TASK-756`）。提供形（`TASK-718`）とメモリ実装の置き場（`TASK-716`）。実物の IdP での確認は未実行。人のセキュリティレビュー（`TASK-83`）。
- 走査・〔モック〕の合格を充足と数えない。
- 人が決めること: 仮称の名前、「同じ接続」を接続 ID だけで見る読み、無効化された接続の数え方（`IDLK-10`）、spec の pin を上げる時期（pin の `fbc28b7` には `D-2026-12-18-5` が無い）。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5510。

### 6. 判定

- 使い方の文書の扱い: 未記入。
- 結果の扱い: 未記入。
- 親 #5510 の成果物が spec とそろっているか: 未記入。

記入は人が行う。

### 7. 参照

- `05-tasks.md`: `TASK-751`
- `04-behavior/identity-link.md`: `IDLK-1`〜`IDLK-4`
- `01-brainstorm.md`: `D-2026-12-18-5`
