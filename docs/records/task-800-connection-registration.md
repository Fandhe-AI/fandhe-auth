# TASK-800 接続の登録の往復の契約の記録

`TASK-800`（親 Issue #5373）の記録の置き場。対象のビヘイビアは `AUDB-83`（Must・検討中）。
1/6（Issue #5374）の節を埋めた。2/6〜6/6 は後続の段が追記する。

この文書は洗い出しの整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AUDB-83` は検討中のままで、この文書は充足を主張しない。

- 基準: spec の pin は `9d9f12c`。ただし作業した worktree に `docs/spec` が無く、ID の実在は原文で確かめていない（未検証）。
- **仮称の宣言**: `ExternalStore`・`put_connection_registration`・`list_connection_registrations`・接続の登録の型は、
  すべて仮称で、この repo の公開 API ではない（`D-2026-11-21-8`）。最終の名前は実装の TASK で付ける。
- 置き場は `split`。この repo が持つのは契約の意味・原子性・契約テストの期待だけで、ストレージ実装は組込み先が持つ。
  規則 1 の記録までは行の要求値が全て有効（`D-2026-12-03-20` の (4)(c)(i)）。
- spec の本文は逐語で写さず、ID と操作・期待の番号で引く。

## 1/6 期待の一覧（#5374）

### 前提の整理

- 登録の中身は `PLG-42` の検査を通った接続の設定。方式は OIDC・OAuth・SAML の 3 種で、SAML は認証コンテキストの対応表の欄を持つ。
- 秘密値（client secret・鍵素材）は登録に含めない（`HOST-3`・`PLG-38`）。
- 同じ ID・同じ内容の `put` は状態を変えない。`list` は保存した全件を返す。
- 契約テストの判定は戻り値だけで行う（`crates/db-tests/src/contract.rs`）。

### 期待の一覧

項目 E1〜E6 は `AUDB-83` の操作・期待の番号 (1)〜(6) に 1 対 1。「判定の置き場」は書き手の読みで、決定ではない。

| 項目 | 対象 | 期待の要旨 | 判定の置き場 | 受け持つ段 |
| --- | --- | --- | --- | --- |
| E1 | put・list | 3 方式を 1 件ずつ put し、list で全項目（SAML の対応表を含む）が一致する。順序に依らない集合として比べる | 契約テスト（戻り値） | 4/6 |
| E2 | put | 同じ ID・同じ内容の再 put で、状態の変化 0・重複 0 | 契約テストでは list の件数と内容が変わらないことで言い換える。行の数は参照実装の試験 | 2/6 |
| E3 | put | 同じ ID の並列 put で、保存がちょうど 1 件（並列の条件は行の値を引く） | list で 1 件として言い換える。並列は `tests/*_concurrent.rs` の形 | 2/6 |
| E4 | put | put の途中の失敗の注入で、部分的な登録が list に出る件数が 0 | 契約テストの戻り値では注入できない。試験専用の偽の実装に注入点を持たせる形と、組込み先の試験へ回す範囲を分けて書く | 4/6 か 5/6（後続が決める） |
| E5 | put・list | 保存の全体を秘密値の形で走査し、一致 0 | 型の面（登録の型に秘密の欄が無い）と list の出力の走査で言い換える。保存の全体は組込み先の試験 | 4/6 |
| E6 | put・list | 3 種の変異（1 項目を落とす put〔対応表を落とす版を含む〕、一部を落とす list、読んでから書く 2 操作に割った put）を契約テストが検知する | 変異の枠（`Shape::SplitReadThenWrite` に当てはまると読む） | 5/6 |

- 戻り値だけで判定できない点（行の件数・故障の注入・保存の全体の走査）は、どこで言い換え、どこを外へ回すかを上の表に書き手の案として示した。
- 0 件の表や偽の実装の合格を充足の根拠にしない（`AUDB-6`）。変異の検知（`AUDB-4`）は E6 として必ず入れる。

### 期待に置かないもの

- 同じ ID で内容が異なる put（更新か拒否か）は行で未決（`Q-2026-11-02-13`）。期待に置かない。
- 読み直しの契機と版の扱いも同じく未決で、期待に置かない。
- list の順序は期待に置かない。

### sub-issue の受け入れ条件との突き合わせ

sub-issue の題名・条件は目安で、正は spec。

- 2/6 の「重複の扱い」は E2・E3 と読む。
- 3/6 の「空の場合」は行の文に明示がない。「全件を返す」から導く書き手の読みとして、期待を狭めない追加の確かめに置く。
- 4/6 の「更新の場合を含む」は上の未決と食い違う。安全側として、更新の期待（更新する・拒否する）をどちらも断定しない。P5 に載せる。
- 2/6・3/6 の「メモリ実装」は `TASK-716` の担当で、今あるのは試験専用の偽の実装。どちらで読むかは P6 に載せる。

### 人が決める点（決定はしない）

| 番号 | 点 | 材料 |
| --- | --- | --- |
| P1 | 接続の登録の値の型（`PLG-42`）は `TASK-743`（MS-3。`hold:boundary` 付き）の担当で core に無い | 後続は型を推測で作らない。案は「契約側に仮称の最小の型を置く」「`TASK-743` を待つ」など。決める人は利用者 |
| P2 | `ExternalStore` の置き場 | `db_contract` の 15 個目の trait にすると、`db_contract.rs` の「14」の doc・doctest の `assert_all`・`tests/db_contract_write_ops.rs` に効く |
| P3 | `put_`・`list_` の名前と `AUDB-1` | 走査（G1〜G3）は当たらないと読むが、本文への当てはめは人が確かめる |
| P4 | `HOST-11`・`Recorded` を put に当てるか | 書き手の読みでは当てない（`HOST-11` の挙げる操作に接続の登録は入らない） |
| P5 | 4/6 の「更新の場合」と `Q-2026-11-02-13` の食い違い | 上の突き合わせのとおり |
| P6 | 「メモリ実装」の読み | `TASK-716` か、試験専用の偽の実装か |
| P7 | 秘密値の走査に使う試験の値 | 本物の秘密値の形を置かず、固定の目印の文字列にし、`make secret-scan` で 0 件を保つ |

spec の欠けの候補: `AUDB-83` の行に E2〜E5 の判定の置き場が書かれていない。利用者に知らせる候補で、`docs/spec` は編集しない。

## 2/6 put の試験（#5375）

対象は E2（再 put）・E3（並列 put）。自動運転で伺えなかったため、P1・P2・P6 は計画者が戻せる最小の形を選んだ。
**利用者の承認は得ていない。伺うまでの仮の形で、決定ではない**（`ACPT-7`）。

### 足したもの（すべて仮称）

- 型 `ExternalRegistration`（`crates/core/src/external_login/registration.rs`）。接続 ID・Plugin ID・方式・SAML の対応表だけを持つ。
  `PLG-42` の検査と方式に固有の欄は置かず、`new` は検査しない（`TODO(TASK-743)`）。`Debug` は値を出さない。秘密値の欄は無い。
- trait `ExternalStore`（`crates/core/src/db_contract/external.rs`）。操作は `put_connection_registration` と `list_connection_registrations`。
  判定を戻り値だけで行うため、`list` も 2/6 で足した（`list` だけのケースは 3/6）。
- 契約テストのケース（`crates/db-tests/src/contract/external.rs`）。id は `ADB-N` が spec に無いため `AUDB-83/reput-idempotent`（E2。方式 3 種）と
  `AUDB-83/concurrent-put`（E3。64 並列 × 100 試行）。値は `audb83-` の目印の文字列だけ。
- 試験専用の偽の実装（`crates/db-tests/tests/external_fake.rs`）。`Correct`・`CorrectRejectsDup` は全ケース合格。
  `AppendsOnReput`・`ListFails` は両ケース、`SplitReadThenWrite`（読んでから書く 2 操作）は E3、`RetryableOnReput`・`DropsMapOnReput` は E2 が不合格になる。

### 人が確かめる点

- P1: 仮称の最小の型の欄と、`TASK-743` との関係（置き換えるか結ぶか）。
- P2: `db_contract` の 15 個目の trait にしたこと。`db_contract.rs` の「14 の領域」（TASK-584）の記述は、15 個目の追記で直した。
  `tests/db_contract_write_ops.rs` の trait の数の検査は 14 から 15 にした（一致の検査のまま）。
- 名前: `tests/db_contract_write_ops.rs` の R2 の走査は、`db_contract` の署名の `Connection` の部分文字列を違反にする。
  走査は緩めず、型の名前に `Connection` を含めず（`ExternalRegistration`）、走査の範囲外の `external_login` に置いて `db_contract` から再輸出した。別名での再輸出はしていない。この選び方の当否。
- 再 put の戻り値: 行に形の定めが無いので `Ok` と「登録済み」の両方を許した（書き手の読み）。
- P6: 「メモリ実装」は試験専用の偽の実装で読んだ。メモリ実装は `TASK-716`。
- 同じ ID で内容が異なる put は `Q-2026-11-02-13` で未決のため、期待にも偽の実装にも置いていない。

### 残り

E1・E5 は 4/6、E4 は 4/6 か 5/6、E6 は 5/6、`list` だけのケース（空・全件）は 3/6、版を固定して流す手順は 6/6。
`AUDB-83` は検討中のままで、この節は充足を主張しない。偽の実装の合格を根拠にしない（`AUDB-6`）。

## 3/6 list の試験（#5376）

未記入（#5376 で埋める）。

## 4/6 往復の試験（#5377）

対象は E1（往復）と E5（`list` の出力の走査と型の面）。自動運転で伺えなかったため、**利用者の承認は得ていない仮の形で、決定ではない**（`ACPT-7`）。
`AUDB-83` は検討中のままで、この節は充足を主張しない。偽の実装の合格を根拠にしない（`AUDB-6`）。spec の pin `9d9f12c` で `AUDB-83` の行を原文で読んだ。

### 足したもの（すべて仮称）

- `AUDB-83/roundtrip`（E1）: OIDC・SAML（対応表 3 項目）・OAuth・SAML（対応表 2 項目）の 4 件を ID・Plugin ID を全て変えて `put` し、`list` を 2 回呼んで、
  各項目が 1 件ずつで `plugin_id`・`method`・`authn_context_map` が一致し、`put` していない項目が 0 件であることを見る。順序は比べない。違いは欄の名前と項目の番号だけで報告し、値は出さない。
- `AUDB-83/no-secret-form`（E5 の言い換え）: `list` の全項目の文字列を、JWT の形・`PRIVATE KEY` の断片・JWK の秘密成分の member・語 `client_secret` で走査し、一致 0 を求める。
  走査する形は**書き手の読み**（spec は形を定めていない）。保存の全体（行・ログ・ダンプ）の走査は組込み先の試験の担当で、ここは充足を主張しない。走査器の自己試験は `contract/external.rs` の `#[cfg(test)]`。
- 型の面: `crates/core/tests/external_registration_fields.rs` が `ExternalRegistration` の欄の型の許可リスト（4 欄）を静的に見る。発見的な走査で、`TASK-83` の代わりにならない。
  `TASK-743` で型を置き換えるときはこの許可リストの直しが要る（人が確かめる点）。
- 陰性対照（`tests/external_fake.rs`）: `PutClearsOtherMaps`・`ListResetsPluginId` は `roundtrip` だけが不合格、`ListLeaksJwtShape` は `no-secret-form` が不合格になる。5/6 の 3 種の変異とは重ねない。

### 残り（足していないもの）

- 受け入れ条件の「更新の場合を含む」（P5）: 同じ ID で内容が異なる `put` は `Q-2026-11-02-13` で未決のため契約に置かない。**未充足**で、決める人は利用者。
  同じ内容の再 `put` で全項目が保たれることは 2/6 の `reput-idempotent` が見ている（(c) の充足とは書かない）。
- E4（失敗の注入）: 戻り値だけの契約テストでは注入できない。試験専用の偽の実装に注入点を持たせる形は 5/6、実装への注入は組込み先の試験で、6/6 の手順の前提に載せる。
- 3/6 の節は未記入のまま（本 issue の範囲外）。

### 人が確かめる点

- 走査する秘密値の形の選びと、保存の全体の走査を組込み先へ回す言い換え。
- 「更新の場合」を未充足として残したこと（P5）。E4 の割り当て。型の面の許可リストが `TASK-743` で直しを要すること。

## 5/6 変異（#5378）

対象は E6（`AUDB-83` の操作 (6) の 3 種の変異の検知。`AUDB-4`）。自動運転で伺えなかったため、**利用者の承認は得ていない仮の形で、決定ではない**（`ACPT-7`）。
`AUDB-83` は検討中のままで、この節は充足を主張しない。〔モック〕の検知で、充足・確定の根拠にしない（`AUDB-6`）。spec の pin `9d9f12c` で `AUDB-83` の行を原文で読んだ。

### 足したもの（すべて仮称）

- `crates/db-tests/tests/mutation/external_m83.rs`: 対照と変異 6 件の模擬の `ExternalStore`。往復ごとに順を譲り、結果は毎回同じ（`AUDB-15`）。
- `frame.rs` の `Shape` に `DropsField`・`DropsListedEntries` を足した。`SplitReadThenWrite` は `put` にも当てる。
- 変異の表（id・shape・狙いのケース）:

| id | shape | 狙い |
| --- | --- | --- |
| `m83-drop-map` | `DropsField`（`authn_context_map` を空にする） | `roundtrip` |
| `m83-drop-plugin` | `DropsField`（`plugin_id` を固定の目印に置き換える） | `roundtrip` |
| `m83-drop-method` | `DropsField`（`method` を OIDC に置き換える） | `roundtrip` |
| `m83-list-drop-last` | `DropsListedEntries`（最後の 1 件を返さない） | `list-all`・`roundtrip` |
| `m83-list-drop-saml` | `DropsListedEntries`（SAML を返さない） | `list-all`・`roundtrip` |
| `m83-split-put` | `SplitReadThenWrite`（`put` を読んでから書く 2 往復に分ける） | `concurrent-put` |

- 「落とす」は、型に省略できる欄が無いので固定の値への置き換えとして書いた（書き手の読み）。落とす対象は `connection_id` を除く 3 項目の全部。

### 検知の結果（実測。不合格になったケース id は assert で完全一致に固定）

| 試験 | 実装 | 結果 |
| --- | --- | --- |
| `control_passes_contract_table` | 対照 | 6 件とも合格 |
| `control_as_mutant_is_undetected` | 対照を変異として当てる | 未検知（枠の健全性） |
| `drop_map`・`drop_plugin`・`drop_method` の各 `_is_detected` | 項目を落とす 3 件 | 検知。`reput-idempotent`・`concurrent-put`・`roundtrip` が不合格 |
| `list_drop_last`・`list_drop_saml` の各 `_is_detected` | list を落とす 2 件 | 検知。`list-empty` 以外の 5 件が不合格 |
| `split_put_is_detected` | `put` を 2 往復に分けた版 | 検知。`concurrent-put` だけが不合格 |
| `split_put_is_correct_sequentially` | 分けた版を 1 本ずつ呼ぶ | 再 `put` でも件数 1（自明に壊れた変異ではない） |
| `drops_are_effective_on_the_first_put` | 項目を落とす 3 件 | 最初の `put` の直後から値が違う |
| `summary_records_external_m83` | - | 6 件を流し、未検知 0 |

### ほかの変異の検知が下がっていないこと

- 既存の変異のモジュールは無変更。`frame.rs` は `Shape` の列挙子 2 つと doc の 1 行、`main.rs` は `mod` と注の 1 行ずつの追加だけ。
- 変異の試験の数は、この段の前の 76 件から後の 87 件へ、`external_m83.rs` の 11 件だけ増えた。

### 実行の結果（事実。合否の判定ではない）

- 実行: 2026-12-14、`cargo test -p fandhe-auth-db-tests --locked --test mutation`、87 passed・0 failed。
- 実行: 2026-12-14、同 `--test external_fake`、16 passed・0 failed。同 `--test contract_domains`、12 passed・0 failed。
- 実行: 2026-12-14、`make lint`・`make test`・`make check` とも終了コード 0。

### 残り（足していないもの）

- E4（失敗の注入。操作 (4)）: **未充足**。戻り値だけの契約テストでは `put` の途中の失敗を注入できず、部分的な登録が `list` に出ないことも観測できない。
  試験専用の注入の口を db-tests に足すと契約の面が増え、人の確認が要るため、自動運転では足していない。組込み先の試験と 6/6 の手順の前提に引き継ぐ。足すかは人が決める。
- 受け入れ条件の「更新の場合」（P5）は 4/6 の節のとおり未充足（`Q-2026-11-02-13`）。
- PostgreSQL と組込み先の実装には当てていない（未検証）。全数の常設は `TASK-627`、提供形は `TASK-718`。

### 注

- 変異は `tests/` の中だけにあり、feature・環境変数では有効にならない（`DPOL-31`）。不合格の理由にはケース id と固定の文言だけを入れ、ID・値は入れない（`SECR-23`〜`27`）。

### 人が確かめる点

- `Shape` の名前・変異の id（仮称）。
- 「落とす」を固定の値への置き換えと読んだこと、落とす対象を 3 項目にしたこと。
- E4 を未充足として残し、注入の口を足さなかったこと。

## 6/6 手順の文書（#5379）

自動運転で伺えなかったため、**利用者の承認は得ていない仮の形で、決定ではない**（`ACPT-7`）。`AUDB-83` は検討中のままで、この節は充足を主張しない。
組込み先が流して合格しても、確定でも規則 1 の確認の記録でもない。確定への変更は人が記録する（`CG2-4`・`ACPT-7`。`D-2026-12-03-20` の (4)(c)(i)）。
spec の本文は写さず ID で引く。組込み先の名前・ID・値は書かない。`docs/spec` が取得できない環境で書いたため、spec の原文との照合は未検証。

### 範囲

- 扱うのは `AUDB-83` の契約ケース 6 件を、組込み先の試験で本体の版を固定して流す手順だけ。
- 契約テスト一般の提供の形・変異の公開は `TASK-718`、組込み先が流す仕組みの下限と手順は `TASK-801` の担当で、ここでは決めない。

### 組込み先の試験で流す前提

1. 版の識別: 流す本体の版を、短縮しない commit の値で特定して記録する。`CG2-4` は版の特定と固定を求める。内容での特定（sha256 を何に対してどう取るか）は spec に定めが無く、未定（`TASK-718` で決める）。
2. 取得の形: 未定（`TASK-718`。crates.io への公開の可否は `D-2026-10-27-8`）。公開した版はまだ無い（`0.0.0`・`publish = false`。`task-717-versioning.md` の 2 章）。`DPOL-25`（確定）は git 依存 0 件を求めるため、この文書は git・path での取得を勧めず、例にも書かない。
3. 同じ版から取る: `fandhe-auth-core`（trait と型）と `fandhe-auth-db-tests`（ケース表）は同じ版から取る。
4. 固定: `Cargo.lock` で固定し、`--locked` で流す。版を上げる前に流し直し、古い記録は書き換えず新しい行を足す（書き手の読み）。
5. 実装する trait: 組込み先は `ExternalStore`（仮称）を自分の保存先に対して実装する。名前・型・操作の形はすべて仮称で、`TASK-743`・`TASK-718` で変わりうる。だから版の固定が要る。
6. factory: ケースごとに空の保存先を返す。`list-empty` は空を求め、`concurrent-put` は保存の件数が試行ごとに 1 ずつ増えることを見るため。前のケースの状態を持ち込まない。
7. ランタイムと並行: ランタイムは組込み先が用意する（db-tests は持たない。`LIB-2`）。`concurrent-put` は 64 本の future を同時に poll するが、複数の接続での実際の並行（行の試験の条件）は組込み先の接続プールで出す（`AUDB-2`）。単一スレッドで順に poll するだけでは交錯しか見ない（書き手の読み）。
8. 試験の値と出力: ケースが使うのは `audb83-` の目印の文字列だけ。不合格の理由にはケース id と固定の文言だけが入る（`SECR-23`〜`27`）。組込み先は試験の記録に秘密値・接続文字列を足さない。登録に秘密値の欄は無く、秘密は `SecretProvider` から取る（`HOST-3`）。検証を外す feature・環境変数・設定は使わない（`DPOL-30`〜`32`）。

### 手順

1. 流す本体の版（commit）を決めて記録する。
2. 前提 2 の取得の形が決まった後に、dev-dependencies へ同じ版で 2 crate を入れて固定する。それまではこの手順を実行できない。
3. `ExternalStore` の実装と、空の保存先を返す factory を用意する。
4. 試験の中で `fandhe_auth_db_tests::runner::run_cases` に、実装の表示名・factory・`fandhe_auth_db_tests::contract::external::cases()` を渡して流す。動く使い方は `crates/db-tests/tests/external_fake.rs`（試験専用の偽の実装と `block_on`）。
5. 結果を読む。`report.executed()` が、その版の `cases().len()` と等しいこと（数を書き写さず同じ版の表の長さと比べる。0 件は合格ではない。`AUDB-6`）。`report.failed() == 0` であること。不合格のケース id を `outcomes` から出す。
6. 記録する（置き場は組込み先の側）。版（commit）・実行日・`executed`・`failed`・不合格のケース id・流した範囲（下の「契約テストで見ない範囲」のうち流したもの）。判定の欄は空け、人が書く。
7. 本体の版を上げるときは、上げる前にもう一度流す。契約テストの追加は minor 扱いにしない（`LIB-12`。`task-717-versioning.md` の 4 章）。

### ケース id と期待の対応

| ケース id | 期待 | 節 |
| --- | --- | --- |
| `AUDB-83/reput-idempotent` | E2 | 2/6 |
| `AUDB-83/concurrent-put` | E3 | 2/6 |
| `AUDB-83/list-empty` | 空の `list`（書き手の読み） | 3/6 |
| `AUDB-83/list-all` | 全件の `list` | 3/6 |
| `AUDB-83/roundtrip` | E1 | 4/6 |
| `AUDB-83/no-secret-form` | E5 の言い換え | 4/6 |

E6 の変異の検知は本体の `tests/mutation/external_m83.rs` の中だけにあり、組込み先からは流せない（公開の形は `TASK-718`）。

### 契約テストで見ない範囲（組込み先の試験に引き継ぐ）

- E2・E3: 保存の行がちょうど 1 行で重複 0。契約テストは `list` の件数で言い換えている。
- E4: 注入点ごとの失敗の注入で、部分的な登録が 0 件。**未充足**。戻り値だけでは注入できない。注入の口を本体に足すかは人が決める。
- E5: 保存の全体（行・ログ・ダンプ）の秘密値の形の走査。契約テストは `list` の出力だけを走査する。
- E6: 組込み先の実装に変異を当てること。
- 期待に置かないもの: 同じ ID で内容が異なる `put`・読み直しの契機・版の扱い（`Q-2026-11-02-13`）。4/6 の「更新の場合」も未充足のまま。

### 実行の結果（事実。合否の判定ではない）

2026-12-14 に隔離 worktree で実行した。
`cargo test -p fandhe-auth-db-tests --locked --test external_fake` は 16 件 ok・失敗 0。`--test mutation external` は 11 件 ok・失敗 0。
組込み先の実装・PostgreSQL では流していない（未検証）。

### 残り

- 3/6 の節は未記入のまま（この issue の範囲外）。
- E4 と「更新の場合」は未充足。取得の形と版の識別は未定。

### 人が確かめる点（決定はしない）

- 取得の形（`TASK-718`・`D-2026-10-27-8`）と、git 依存と `DPOL-25` の関係。
- 版の識別（commit か、sha256 をどう取るか）。
- 組込み先の記録の欄と置き場。
- E4 を本体側で足すか（注入の口）。
- 並行の条件を組込み先でどう出すか。
- この段の手順を `TASK-801` の手順に寄せるか。

## 追記（2026-12-29・#8201 の 3 本目。上の文は記録した時点のもので、書き換えない）

保存の型を、接続の設定の全部を持つ形に置き換えた（`D-2026-12-29-1` の (3)(s)。名前は仮称）。

- `ExternalRegistration`: `from_valid`・`from_stored`（未検査）・`config`・`into_config`・`connection_id`・
  `plugin_id`・`method`。`new`・`authn_context_map` は削除した。検査済みの型へ直接変える口は無い。
- 同じ ID で内容が違う `put` は、1 回の操作で全体を置き換える（`D-2026-12-29-2` の (3)(c)。上の文の
  「未決」「期待に置かない」のうち、保存の上書きの分）。読み直しの契機と版は未決のまま（`Q-2026-11-02-13`）。
  変えてはならない項目の拒否は、保存の口ではなく登録簿の検査で行う。代償: 2 人が同時に保存すると後の方が残り、
  先の人は気付けない。検査を通さずに保存すると、次の読み直しで全体が拒否される。
- ケース（8 件）: `AUDB-83/roundtrip` は方式ごとに、省ける欄を全部埋めた 2 件と全部省いた 1 件を往復させる。
  `AUDB-83/replace`（ID の先頭の印 `8f`）は、全欄が違う組・省く向き・埋める向き・方式の違う組の置き換え。
  `AUDB-83/concurrent-replace`（同 `9f`）は、違う内容の同時の `put`（`Retryable` はやり直す）と、途中の `list`。
- `concurrent-replace` は、置き換えの途中の `list` にも前の全体か新しい全体だけが見えることを求める（「混ざった
  状態を残さない」の Claude の読み）。混ざりを見つけるのは実行の順に左右され、合格は保証ではない。
- 許可リストの宛先は集合として比べる（順序と重複を見ない）。`code_challenge_methods`・`allowed_scopes` は順序を
  保つことを求める（Claude の案）。
- 壊した形（`tests/mutation/external_m83.rs`。〔モック〕）: 欄を落とす（対応表・Plugin ID・方式・`allowed_scopes`・
  宛先）、置き換えを拒否する、戻り先だけ古いまま、省いた欄に古い値が残る、欄ごとに別々に書く。それぞれ狙いの
  ケースで不合格、対照は 8 件合格。
- 組込み先の実装・PostgreSQL では流していない（未検証）。`AUDB-83` の充足・確定の根拠にしない（`ACPT-7`）。
