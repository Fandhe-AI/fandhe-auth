# TASK-741 CompleteError の分類と外向きの表示の記録

`TASK-741`（親 Issue #5489）の記録の置き場。対象のビヘイビアは `PLG-32`・`PLG-38`（Must・検討中）。
1/6（Issue #5490）・2/6（Issue #5491）・3/6（Issue #5492）・4/6（Issue #5493）・5/6（Issue #5494）・6/6（Issue #5495）の節を埋めた。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`PLG-32`・`PLG-38` のステータスは検討中のまま変えない。型があることを `PLG-32` を満たしたことと読まない（CG-2）。
spec の本文・PoC のコードは逐語で写さず、ID と仮称の型名で引く。

- 基準: `docs/spec` の pin は `9d9f12c`。
- 名前（`CompleteError`・`complete_external_login`・`FlowStateStore`・`AuthEvent` ほか）は全て仮称。最終の名前は実装の TASK で付ける
  （`D-2026-11-21-9` の (4)(n)。`D-2026-11-21-8` の (4)(k)）。
- 前提の現状: `complete_external_login`・`FlowStateStore`（`PLG-3`）・Plugin の trait はこの repo にまだ無い。
  `AuthEvent` は列挙子 0 の空の enum（`crates/core/src/auth_event_sink.rs`。受け先は `TASK-724`）。
  開始の側には同じ形の前例がある。`BeginError`／`BeginRejectReason`（`crates/core/src/external_login.rs`）と、
  `UniformFailure`／`LoginFailureReason`（`crates/core/src/uniform_failure.rs`）。
- 置き場: `PLG-32`・`PLG-38` は core（F-plugin。`D-2026-12-03-20`）。分類と 1 種類の外向きの値は本体、
  状態コード・本文・ヘッダを返す実行と応答時間の計測は組込み先が受け持つ。
- PoC（`03-poc/library-boundary-remediation/` の完了の誤りの列挙）は材料に留める。〔モック〕の範囲で確定の根拠にしない。列挙子の並びと理由の文字列は写さない。

## 1/6 内部の分類と外向きの表示の分け方（#5490）

### 1. 内部の分類の一覧（受け入れ条件 1）

分類名は役割の言葉で書く。仮称の候補は〔提案〕で、最終の名前ではない。

| 段（どこで失敗するか） | 分類（役割） | 出所の行 | 受け持つ TASK・段 |
| --- | --- | --- | --- |
| 進行中の状態の引き当てと一度だけの消費 | `state` が無い・見つからない | `PLG-3`・`PLG-32` | 保存と消費は #5390・`TASK-793` |
| 同上 | 消費済み（再提示） | `PLG-3` | 同上 |
| 同上 | 期限切れ | `PLG-3`・`PLG-32` | #5391・#5392 |
| 結び付けの照合 | 別のブラウザ（結び付けの値の不一致） | `PLG-2` の (1) | #5389・#5394 |
| 同上 | 別の処理の `state` | `PLG-2` の (2) | 同上 |
| 同上 | 別の接続のコールバック | `PLG-1`・`PLG-2` の (3) | 同上 |
| 同上 | 別の目的 | `PLG-2` の (4) | 同上 |
| 接続 | 未登録の接続 | `PLG-32` | 接続の引き当て |
| 同上 | 無効化された接続 | `PLG-40`・`PLG-32` | `TASK-746` |
| Plugin の検証の失敗 | 署名・`iss`・`nonce`・外部 IdP の障害を 1 つの段として受ける | `PLG-32`・`PLG-38` | 3/6（#5492）が `PluginError` の種別を定める |
| 本体の照合 | 根拠の欠落 | `PLG-43` | `TASK-743` |
| 同上 | 値の不一致 | `PLG-43` | 同上 |
| 同上 | 方式の取り違え | `PLG-43` | 同上 |
| 同上 | 記述子の方式と接続の方式の不一致 | `PLG-43` | 同上 |
| 連結・本人（後続が足す候補） | 連結済み | `IDLK-2`・`PLG-32` | 後続の TASK |
| 同上 | 最初の passkey の許可の拒否 | `IDLK-23`・`PKEY-42` | 同上 |
| 同上 | 本人が無効 | `PLG-32` の考え方 | 同上 |
| 依存の失敗 | 保存・秘密の取得・乱数・時間切れ | `PKEY-42`・`AUDB-5`・`AUDB-28`・`HOST-10` | 論点 (e) |

- Plugin の検証の失敗の段は、外部の応答の本文・トークンを運ばない（`PLG-38`）。
- 依存の失敗は、成功と扱わず誤りの型で区別する（上の行 ID）。ポートの誤りは種別だけを持つ（`D-2026-11-21-8` の (4)(h)(i)）。
  外向きを拒否と同じ形にするかは論点に置く（`PLG-32` が明記するのは外部 IdP の障害まで）。

### 2. 内部と外向きの分け方（受け入れ条件 2・3。2/6 が満たす制約）

前例（`BeginError`・`UniformFailure`）に揃える。型の制約として次を 2/6 に渡す。

1. 外向きの型（仮称 `CompleteError`）は欄が非公開の struct。内部の分類（仮称 `CompleteRejectReason`）は `pub(crate)` の列挙で、
  分類を返す口も `pub(crate)` に留める。公開の範囲は `AuthEvent` ができてから決め直す（`BeginRejectReason` と同じ扱い）。
2. `Display`・`Debug` は分類によらず固定の文字列。接続 ID・`state`・subject・外部の応答の本文・Plugin の誤りの文字列を含めない
  （`PLG-32`・`PLG-38`・`THRT-25`・`SECR-11` に倣う）。
3. `PartialEq`／`Eq`／`Hash`、理由・文字列からの `From`、`FromStr`／`Default` を実装しない。外から 2 種類の誤りを見分ける道と、理由を作る道を作らないため。
4. 分類の列挙子は欄を持たないか、持つなら本体の閉じた列挙だけ。外部の文字列・任意の理由・原因の誤り（`source`）を運ばない
  （`D-2026-11-21-8` の (4)(h) の「種別だけ」と、`HOST-10` の「監査に載せる文字列は列挙された型に限る」に沿う。
  ポートの決定を `CompleteError` に当てるのは書き手の読み）。
5. 分類を畳む `match` に wildcard を使わない（列挙子を足したら見直しを強いる）。
6. 監査へは列挙子で渡し、文字列にするのは送り出すときの直列化だけ（`HOST-13`・`HOST-10`。`D-2026-11-30-5` の (3)(c) の向きを外部ログインに当てるのは書き手の読み）。
  ラベルの値はここで決めない。
7. 理由を外向きに出す切り替え（feature・設定・環境変数）を作らない（`DPOL-30`〜`DPOL-32` の考え方）。
8. 本体が持つのは分類と 1 種類の値まで。状態コード・本文・ヘッダ・応答の時間は組込み先の実行で、比べる試験は組込み先の運用試験と契約テストが持つ。
  時間の差の許容値は `THRT-29` の測定の持ち越しで、数値を置かない。

### 3. `PLG-32` の期待との対応づけ

| 期待の項 | 本体の型で受け持つ部分 | 残り（後続・組込み先） |
| --- | --- | --- |
| 外向きが種別の間で同一 | 制約 1〜3（1 種類の値・固定の表示・比較の道なし） | 実応答の比較は組込み先の試験。型の試験は 2/6 |
| 区別できる情報（本文・ヘッダ）が 0 件 | 制約 2・4 | 本文・ヘッダの実行は組込み先 |
| 内部の分類が理由コードとして監査に残る | 制約 6（列挙子で渡す） | 監査の受け皿は `TASK-724`。ログ・イベントの確かめは 4/6 |
| 接続が無効・未登録も同じ形 | 分類は別、外向きは同じ（制約 1〜3） | 無効化の受け先は `TASK-746` |
| 外部の値・秘密値が出ない（`PLG-38`） | 制約 2・4 | 走査は 5/6、`PluginError` は 3/6 |

この対応は設計の整理で、満たしたことの判定ではない。

### 4. 人が決める点・未決（決めずに論点だけ置く）

- (a) 型・列挙子の最終の名前。
- (b) 監査のラベルの値と形（`HOST-13` の理由コード）。
- (c) 分類の公開の範囲（`AuthEvent` ができてから）。
- (d) Plugin の検証の失敗を `CompleteError` の中でどこまで細かく分けるか。`PluginError` の種別を包むか、畳むか。PoC は文字列を運ぶ形で、制約 4 と食い違う。
- (e) 依存の失敗の外向きを拒否と同じ形にするか。
- (f) 画面の一様な表示の型 `UniformFailure` へ畳む口を置くか。
- (g) 連結・本人の段の列挙子を 2/6 で置くか、後続（`TASK-752` など）で足すか。
- (h) `AuthEvent`・`complete_external_login`・`FlowStateStore` が未実装の間、2/6 は分類を返す口を試験からだけ呼ぶ形になる見込み。

## 2/6 型の実装（#5491）

置き場は `crates/core/src/external_login/complete_error.rs`（module 名・型名・列挙子名はすべて仮称で〔提案〕、人が決める）。
内部の分類 `CompleteRejectReason`（`pub(crate)`。1/6 の一覧のうち開始側にまだ生む処理が無い連結・本人の段を除く 15 個）と、
外向きの `CompleteError`（`pub`。欄は分類 1 つで非公開）を置いた。型があることは `PLG-32` を満たしたことではない。判定は人が行う。

### 制約 1〜8 をどこで満たしたか

| 制約 | 満たし方 |
| --- | --- |
| 1 外から作れない・欄が非公開 | `CompleteError` の欄は非公開、作る口は `pub(crate) new`。doctest の `compile_fail`（構造体リテラル・`Default`） |
| 2 `Display`・`Debug` が固定 | 試験 `plg_32_external_form_is_identical_for_every_reason`（全分類で同一、分類名を含まない） |
| 3 見分ける道が無い | `PartialEq`・`Eq`・`Hash`・`Default`・`From`・`FromStr` なし。試験の `assert_not_impl!` と doctest の `==` の `compile_fail` |
| 4 欄・原因を運ばない | 列挙子は欄なし。試験 `plg_38_error_carries_no_source` |
| 5 列挙の見直しを強いる | wildcard なしの `match`（試験の `index`）と `ALL`。試験 `plg_32_all_variants_are_listed_once` |
| 6 監査へは列挙子 | 文字列の値を持たない。`TODO(TASK-724)`。分類が残ることは試験 `plg_32_internal_reason_is_kept_and_distinct`（補足） |
| 7 切り替えを設けない | 理由を外向きに出す feature・設定・環境変数を足していない（`CompleteError` の外向きの形は 1 つだけ） |
| 8 状態コード・本文・応答時間 | 組込み先の受け持ちで、ここでは主張しない（`THRT-29` の持ち越し） |

### 1/6 の未決への扱い（書き手の案。決定ではない。人が決める）

- 名前: すべて仮称のまま。
- 監査のラベルの値: 置かない（`HOST-10`・`HOST-13`。`TODO(TASK-724)`）。
- 公開の範囲: 分類・取り出す口・作る口は `pub(crate)`、外向きの `CompleteError` だけ `pub`（`BeginError` の前例）。
- Plugin の検証の失敗: 欄なしの 1 列挙子（`PluginRejected`）に畳む。`PluginError` の種別を包むかは 3/6（#5492）。
- 依存の失敗: 欄なしの 1 列挙子（`DependencyUnavailable`）。外向きは拒否と同じで、開始側の `RandomUnavailable` に揃えた。人が見直す論点。
- `UniformFailure` へ畳む口: 置かない（画面の型との関係は人が決める）。
- 連結・本人の段（連結済み・最初の passkey の許可の拒否・本人が無効）: 入れない。生む処理（`TASK-752` など）の後で足す。
- 分類を返す口は試験からだけ呼ぶ（`cfg_attr(not(test), expect(dead_code, …))`）。

### 残り

本番で作る処理と監査への受け渡し（`TASK-724`・#5390〜#5394・`TASK-743`・`TASK-746`）、`PluginError`（#5492）、
ログ・イベントの確かめ（#5493）、走査（#5494）、全体の確かめ（#5495）。

## 3/6 Plugin の誤りの型（#5492）

書き手の案で、名前・種別の集合はすべて仮称〔提案〕。人の確認待ち（`D-2026-11-21-9` の (4)(n)）。型があることは `PLG-38` を満たしたことではない（CG-2・ACPT-7）。

- 置き場: core の `external_login::PluginError`（`plugin_error` module。`PLG-32`・`PLG-38`）。Plugin の trait は未作成で、この段では作らない。
- 形: 欄なし・`#[non_exhaustive]`・`Copy` の列挙。`OutboundError`・`SecretError` に揃えた。`Display` は種別ごとの固定の英語、`Debug` は derive、`source()` は `None`。
  `Default`・`FromStr`・文字列や外の誤りからの `From` は持たない（`assert_not_impl!` と `compile_fail` で固定）。
- 種別の候補: 署名・`iss`・`nonce`・そのほかの主張・IdP の障害・応答の形。PoC の `&'static str` を持つ形は、外部の本文を運べてしまうため採らない。
- `PartialEq`・`Eq` は Plugin の試験で比べるために持つ。利用者には見せないので `CompleteError` と違う。
- 外向き: `PluginError` は利用者へ見せない。`CompleteError` に `From<PluginError>` を作らないことを試験で固定した。
- `CompleteRejectReason::PluginRejected` は欄なしの 1 列挙子に畳んだまま。`TODO(#5492)` は `TODO(TASK-724)` に付け替えた。
  限界: 畳んだままでは、監査で署名・`iss`・`nonce`・IdP 障害を区別できない。満たしたとは書かない。
- 人が決める点: 種別の集合と名前、`PluginRejected` に種別を包むか畳むか（`AuthEvent` の形と一緒に）、通信の失敗をどの種別へ写すか。
- この段でやらない: Plugin の trait、変換の補助関数、ログ・イベントの確かめ（4/6）、走査（5/6）。

## 4/6 ログ・イベントの確かめ（#5493）

書き手の案で、型・試験の名前は仮称。試験の合格は `PLG-38`・`PLG-32` を満たしたことではない（CG-2・ACPT-7）。

- 置き場: `crates/core/src/external_login/output_secrecy_tests.rs`（crate 内の試験。`pub(crate)` の作る口を呼ぶため）。本番のコード・公開 API は変えない。
- 対象にした面: `BeginRequest`・`BeginOutcome`・`FlowState`・`PinnedConnection`・`StateToken`・`BeginError`（拒否の 4 経路）・`PluginError`（全種別）・
  `CompleteError`（全 15 分類）・`ConnectionSecrets`・`OutboundRequest`・`OutboundResponse`・`OutboundError`。
  `Display`・`Debug`・`{:#?}`・`source()` の連なりを、組込み先や Plugin が記録しうる値として扱う（core はログを持たない。`DPOL-1`）。
- 登録簿: client secret・認可コード・`nonce`・`code_verifier`・refresh・アクセストークン・ID トークン・開始で作った `state`（と結び付けの値）。
  生・base64（あり・なし）・base64url・16 進（大小）と JWT の形で数え、一致 0 件を確かめる。値は実行時に乱数から作り、ソースに置かない。
- 受け入れ条件との対応: (1)(2) `plg_38_*` の 3 試験、(3) `plg_32_plg_38_begin_rejections_are_uniform_and_clean`・`plg_32_plg_38_complete_error_is_uniform_and_clean`。
  走査の空振りの防止は `aaud_30_encoders_match_rfc4648_vectors`・`aaud_31_scanner_detects_every_form_and_jwt_shape`（最小の陽性対照）。
- この段の範囲外と受け先: ログの捕獲（core はログを持たない）、イベント（`AuthEvent` は列挙子が 0。`TASK-724`・#5277）、Plugin の trait（`TASK-738`）、
  `complete_external_login`（#5390〜#5394）、`nonce`・`code_verifier` の生成（`TASK-730`）、走査の汎用化と型を差し替える変異の検知（5/6 で実施）、
  実環境の走査（組込み先。`AAUD-30`・`SECR-23`）。
- 人が決める点: 登録簿の形の追加（percent-encoding など）、`AuthEvent` の種別と監査のラベル。

## 5/6 秘密値の走査（#5494）

書き手の案で、型・試験の名前は仮称。走査の合格は `PLG-32`・`PLG-38` を満たしたことではない（CG-2・ACPT-7）。

- 置き場（いずれも `crates/core/src/external_login/` の `#[cfg(test)]`。本番のコード・公開 API・依存は変えない）:
  `secrecy_scan.rs`（走査の部品。4/6 の試験から移して汎用化）・`secrecy_mutation_tests.rs`（検出力と変異の検知）・
  `output_secrecy_tests.rs`（面の組み立てと「0 件」）。
- 走査: 登録簿は種類つき（`Kind`）で、値ごとに生・base64（あり・なし）・base64url・16 進（大小）・10 進のバイト列（`Vec<u8>` の派生 `Debug`。`{:?}`・`{:#?}`）と JWT の形を数える。
  `Finding` は面の番号・種類・形・件数だけで、値も出力本文も持たない。空の登録簿・空の値・出力 0 件は失敗にする。
  先頭の数文字・長さ・ハッシュなど形で拾えない漏れは、値と長さが違う 2 つの登録簿で同じ面を出して比べる（`assert_value_independent`）。
- 受け入れ条件との対応: (1) 走査がある（`secrecy_scan::scan`）、(2) 今のコードで 0 件（`output_secrecy_tests` の面の 5 試験。うち 3 試験は値・長さへの非依存も確かめる。ほかに補助の確認 1 件〔`registry_values_are_fresh_per_call`〕があり、計 6 件）、
  (3) 型の差し替えの検知（`aaud_31_string_swap_is_detected`・`aaud_31_bytes_swap_is_detected`・`aaud_31_encoded_swap_is_detected`・
  `plg_38_leaky_error_display_is_detected`・`plg_38_leaky_error_source_is_detected`・`secr_11_partial_and_length_leaks_are_detected`・`aaud_31_findings_carry_no_value`）。
- 実際の型での変異: 手作業で型を変えた結果の主張だった。実行したコマンド・差し替えた型と欄・終了コードの記録が無く、再現できないため、
  下の表は全て「未確認（#5495 の全体の確かめで、型と欄・コマンド・終了コードを記録して確かめる）」とする（`verification.md`）。
  合格の根拠は上の(3)の試験（疑似の型による検知）だけである。

| 変異 | 結果 |
| --- | --- |
| `BrowserBinding` の `Debug` が値を出す | 未確認（想定: 走査が落ちた） |
| `StateToken` の `Debug` が値を出す | 未確認（想定: 走査が落ちた） |
| `StateToken` の `Debug` が先頭 6 文字だけ出す | 未確認（想定: 値を替えた比較が落ちた） |
| `ConnectionSecrets` の `Debug` が値を出す | 未確認（想定: 走査が落ちた） |
| `CompleteError` の `Debug` が分類を出す | 未確認（想定: 一様さの試験が落ちた） |
| `OutboundResponse` の本文を `String` に替える | 未確認（想定: 型が合わずコンパイルが落ちる） |
| `PluginError` に `String` の欄を足す | 未確認（想定: `Copy` の派生が合わずコンパイルが落ちる） |

- 限界: 走査は試験に並べた型だけを見る。新しい型の足し忘れは網羅 `match` では検知できず、型の一覧の検査（`TASK-512`・`TASK-514`）が受け先。
  部品は crate 内の試験専用で、crate をまたぐ共有は公開 API が増えるため行わない。形は固定の一覧で、percent-encoding などは含まない。
- 範囲外と受け先: `AuthEvent` の種別（`TASK-724`）、Plugin の trait（`TASK-738`）、`complete_external_login`（#5390〜#5394）、使い方の文書と全体の確かめ（#5495）、実環境の走査（組込み先）。
- 人が決める点: 形の追加（percent-encoding など）、名前（全て仮称）。

## 6/6 文書と全体の確かめ（#5495）

書き手の案で、型・試験の名前は全て仮称。走査・試験の合格は `PLG-32`・`PLG-38` を満たしたことではない。判定と「確定」への変更は人が行う（CG-2・ACPT-7）。
5/6 以前の節と変異の表は時点の記録なので書き換えず、結果はこの節に書く。

- 基準: base は `10490c3`（main）、`cargo 1.100.0`・`rustc 1.100.0`、実行日 2026-12-14、`docs/spec` の pin は `9d9f12c`（この環境では原文を読み直していない。ID で引くだけ）。
- 変えたのはこの記録だけで、`crates/`・依存・CI は変えていない。

### 使い方

| 誰が | 使い方 |
| --- | --- |
| 組込み先 | 外向きの完了の失敗は `CompleteError` の 1 種類として扱い、理由で分岐しない。状態コード・本文・ヘッダ・応答時間は組込み先の受け持ち。入口 `complete_external_login` はまだ無く、今は crate の外から `CompleteError` を受け取る道が無い |
| Plugin の作者 | `PluginError` の種別だけを返す。外部の応答の本文・トークン・原因の誤りを入れず、自分のログにも出さない。利用者へ見せない。`#[non_exhaustive]` なので `match` に wildcard が要る。通信の失敗をどの種別へ写すかは未決（3/6） |
| 監査 | 内部の分類を渡す口はまだ無い（`TASK-724`） |
| 走査を流す | `cargo test -p fandhe-auth-core --lib --locked external_login`（doctest は `--doc`）。`make test` に入っている。`secrecy_scan` は crate 内の試験専用で、ほかの crate からは使えない |
| 落ちたとき | `Finding` は面の番号・種類・形・件数だけを出す。「値か長さに依る」と出たら、先頭の数文字・長さ・ハッシュなどの漏れを疑う。出力本文を記録・PR・Issue に貼らない |

### 変えるときの手順

- 分類・種別を足す: 網羅 `match` と `ALL`、`output_secrecy_tests` の列挙を合わせて直す。
- 秘密値を持つ型を足す: `output_secrecy_tests` の面に加える。足し忘れはコンパイルでは検知されない。`.claude/rules/secret-values.md` の一覧も直す。
- 秘密値の種類・照合の形を足す: `Kind`・`Form`・登録簿と、`secrecy_mutation_tests` の陽性対照を足す。
- 落ちたとき: 期待・登録簿・形を減らして通さない。緩める変更は人に伺う。

### 結果 1: 全体の確かめ（新規に実行）

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 81 passed・0 failed・0 ignored |
| `cargo test -p fandhe-auth-core --doc --locked external_login` | 0 | 5 passed（陽性対照と `compile_fail`）・0 failed |
| `make test` | 0 | 全 suite 合計で 1391 passed・0 failed・17 ignored（123 suite の合算） |
| `make build` | 0 | |
| `make lint` | 0 | fmt・clippy・依存の向き・禁止の依存 |
| `make check` | 0 | editorconfig・shellcheck・暗号の自作の走査ほか（文書の完成後に実行） |
| `make secret-scan` | 0 | 追跡ファイル全体で 0 件（文書を add した後に実行） |

### 結果 2: 実際の型での変異（5/6 の表の「未確認」への結果）

外の一時コピー（`git archive` の複製）で 1 つずつ当て、変異のない複製との差分が 1 ファイルだけであることを見てから
`cargo test -p fandhe-auth-core --lib --locked external_login` を流した。変異なしの基準線は終了コード 0（81 passed）。流した後に一時コピーは削除し、この worktree には変異を残していない。
panic の出力（試験のダミー値を含む）は貼らず、試験名と誤りコードだけを書く。

| # | 型・欄の変異（5/6 の表の行） | 終了コード | 検知したもの |
| --- | --- | --- | --- |
| m1 | `BrowserBinding` の `Debug` が `value` を出す | 101 | 走査（`plg_38_begin_success_outputs_carry_no_registered_value`）と `flow_state_tests` の 2 件 |
| m2 | `StateToken` の `Debug` が `value` を出す | 101 | 走査の同じ試験と `state_tests::secr11_state_debug_redacted` |
| m3 | `StateToken` の `Debug` が先頭 6 文字だけ出す | 101 | 同じ 2 件 |
| m4 | `ConnectionSecrets` の `Debug` が `client_secret` を出す | 101 | 走査（`plg_38_external_exchange_carriers_do_not_print_secrets`） |
| m5 | `CompleteError` の `Debug` が分類を出す | 101 | 一様さの試験 4 件（`complete_error` の 1 件・`output_secrecy_tests`・`binding_tests`・`flow_store_tests` の各 1 件） |
| m6 | `OutboundResponse` の `body` を `String` に替える | 101 | コンパイル（E0308。走査による検知ではない） |
| m6' | 同 `OutboundResponse` の `Debug` を `body` を出す手書きに替える | 101 | 走査（`plg_38_external_exchange_carriers_do_not_print_secrets`） |
| m7 | `PluginError::InvalidResponse` に `String` の欄を足す | 101 | コンパイル（E0204 ほか。走査による検知ではない） |
| x1 | `BindingDigest` の `Debug` が値を出す | 101 | `binding_tests::secr11_nothing_prints_the_binding_value` だけ |
| x2 | `StateKey` の `Debug` が値を出す | 101 | `flow_store_tests::secr11_nothing_prints_the_state_key_or_binding` だけ |
| x3 | `ConsumeOutcome` の `Debug` が種別名を出す | 0 | 検知なし |
| x4 | `IssuedBrowserBinding` の `Debug` が値を出す | 101 | `binding_tests` の x1 と同じ試験だけ |

- m1〜m7 が 5/6 の表の 7 行に当たる（m6' は補足）。x1〜x4 は 5/6 の走査の面に無い型の補足。
- 結果の読み: 表の 7 行は、いずれも何かが検知した。ただし m1・m2・m3 が落とした試験の一部は走査の外の試験で、m6・m7 はコンパイルが止めたもの。走査だけが守っているとは読まない。
- x3 は検知する試験が無い。この変異が出すのは種別名だけで秘密値ではなく、型も crate 内に留まる。試験を足すかは人が決める。

### 受け入れ条件との対応

| 条件 | 根拠 |
| --- | --- |
| 1 誤りの型と走査の使い方の文書 | 本節の「使い方」「変えるときの手順」 |
| 2 `cargo test` が通る | 結果 1 の `make test`（終了コード 0・失敗 0）と `external_login` の lib・doc |
| 3 実行したコマンド・終了コード・件数・要点の記録 | 結果 1・結果 2 |

### 前の節からの変化

- 4/6 の「開始の拒否の 4 経路」は、今は `CompleteRejectReason` が 15 分類。`CompleteError` は `binding`・`flow_store` の crate 内の処理（結び付けの照合・状態の消費）でも作られる。
  出力の面の列挙は 4/6 以降に変わっていないので、足し忘れの検知は残りの項のとおり。

### 限界・残り

- x1・x2・x4 の型は `secrecy_scan` の面に無く、隣の試験が型ごとに見ている。x3 の `ConsumeOutcome` は検知する試験が無い。
- 型の一覧の検査による足し忘れの検知は `TASK-512`・`TASK-514`。
- `PLG-32` の監査に残る分類の確かめと、`AuthEvent` の走査は `TASK-724`。
- 実応答の比較・応答時間・実環境の走査は組込み先。許容値は `THRT-29` の持ち越し。
- `complete_external_login` と完了の流れの残りは #5390〜#5394 と後続、Plugin の trait は `TASK-738`。
- `complete_error.rs` の「試験だけが使う」の `TODO` の文は、`binding`・`flow_store` から呼ばれる今の形とずれている（この PR では直さない。別の変更が同じファイルを触っているため）。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5489。

### 判定の欄（人が記入。AI は埋めない）

| 項目 | 判定 |
| --- | --- |
| 使い方の文書 | 未記入 |
| 結果（結果 1・結果 2）の扱い | 未記入 |
| 残りの扱い | 未記入 |
