# TASK-771 JavaScript 無効の試験の仕様

`TASK-771`（親 Issue #5794）の 6/8（Issue #5800）の記録の置き場。JavaScript 無効のブラウザで機能することの試験の仕様（流し方と比べ方）で、試験の結果ではない。
判定・値の決定・例外の承認・「確定」への変更は人が行う（`ACPT-7`）。この記録は `UISF-*` の行を満たしたことにしない（CG-2）。
spec の本文・文言案・PoC の値は写さず、ID と項で引く。数値は ID 以外に置かない。

- 基準: 実装の base は `ff346265`、`docs/spec` の pin は `2598f1f`。
- この段は文書だけで、コード・試験・CI は変えない。
- 7/8（#5801。仕様に沿った実ブラウザの試験を作って流す）と 8/8（#5802。走査の検査への結線と全体の確認）は、この記録に節を追記する。
- 対象の行: `UISF-35`（Should・検討中）。`UISF-8`（Must・確定）は、`UISF-35` の期待が引くログアウト・全セッションの失効の部分として参照するだけで、`UISF-8` の確定の範囲は変えず、広げない。`UISF-7` は `TASK-771` の対象外で、ここでは扱わない。

## 1. 分担

`UISF-35` の 2026-12-03 の追記（`D-2026-12-03-20`）の分担を引く。

- 本体に残る部分: WebAuthn を経ない代替の経路を、決めない限り作らないこと。JS 無効のとき、ログインの成立と passkey の追加・削除が 0 件であること。置き場の予定は任意の別 crate（仮称。名前・段階は未決）。
- 外へ移る部分: JS が要ることの表示・文言と、ログアウト等が JS なしで動くことの確認（実行は組込み先）。
- 本体は画面も HTTP の受付も持たない（`LIB-1`・`D-2026-10-30-1`）。
- 受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまで、今の行の要求が全て有効（`D-2026-12-03-20` の (4)(c)(i)）。任意の別 crate は `LIB-15` の判定の後まで足さない（同 (4)(c)(ii)）。

## 2. 対象の画面と期待（試験の観点）

| 画面・操作 | 作る前提 | 数える量 | 期待 |
| --- | --- | --- | --- |
| ログイン・再認証・passkey の追加の各画面 | JS 無効のブラウザで画面を開く | passkey の操作のボタンを押した後に、状態を変える要求が受付に届いた件数、仮想 authenticator の credential の件数、JS が要ることの案内の要素の有無 | ログインの成立と passkey の追加・削除がいずれも 0 件。案内の要素がある |
| ログアウト・他の全セッションの失効 | JS 無効のブラウザで form のボタンを押す | 受付が POST として受けた件数、`current_url` の遷移、同じ経路への `GET` の件数 | 素の `<form method="post">` で完結する。`action` は固定のリテラル。`GET` は状態を変えない（`CSRF-4`。応答の値は写さない） |
| 代替の経路（WebAuthn を経ないログイン・追加） | 本体の側の観点 | 該当する経路の数 | 決めない限り 0 件。確かめる方法（静的な走査か、受付の経路の列挙か）は未決（8 章） |

`UISF-8` の確定の範囲の外を確定と読まない。

## 3. 試験用ページで流す実ブラウザの試験（7/8 が作る形。〔提案〕・人の確認待ち）

置き場の暫定の案: `crates/e2e-harness/tests/` と `tests/support/` の試験用ページ・受付（`docs/harness/e2e.md` の置き場の候補 (b) に揃える）。本番の画面・本体の crate には何も足さない。
`docs/harness/e2e.md` は画面の E2E を範囲外とするので、この試験は「試験用ページの上で、JS 無効のブラウザの振る舞いを確かめるもの」と位置づける。組込み先の画面を確かめたことにはせず、結果は〔仮想〕。採否は人の確認待ち。

JS の切り方:

- ハーネスの今の起動の引数に JS を切るものは無い。pref・flag を足すことは、検証を外す設定の扱い（`DPOL-30`〜`DPOL-32`）に照らして人に確かめる。
- この仕様は、使った方法をそのまま記録に書くことだけを求め、方法は決めない（8 章）。
- 本番の設定・feature・環境変数に、JS を切る口や切り替える口を作らない。

観測の限り:

- 使う WebDriver の命令は `navigate`・`find_elements_css`・`click`・`current_url` と、仮想 authenticator の credential の取得だけ。
- JS 無効のとき `execute_*`（スクリプトの実行）が動くかは未検証で、判定の根拠にしない。
- 状態の変化は試験用の受付の側の数（`tests/support/invite_host.rs` の `Counts` と同じ考え方）で数える。ページの表示から推測しない。

陽性対照（2 つとも必須）:

- (P1) JS が本当に切れていること。試験用ページに、JS が動けば受付へ目印の要求を送る外部スクリプト（`src` 付き。インラインにしない）を置く。JS 無効のセッションで目印が 0 件、JS 有効のセッションで 1 件以上であることを確かめる。無効の側で目印が出たら、その実行は比較不能として無効扱いにする。
- (P2) 同じページで JS を有効にすると、passkey の操作まで届くこと（仮想 authenticator の呼び出しか、受付の開始の要求のどちらか）。これを確かめずに「0 件」を合格に数えない（空の 0 件を防ぐ）。

手順:

1. 試験用の受付を起こす（loopback だけ・`Host` の完全一致。既存の support に揃える）。
2. ブラウザごと・JS の有無ごとに、新しいプロファイルのセッションを作る。
3. 画面ごとに `navigate` で開き、`click` でボタンを押す。
4. 待ち時間の後に、受付の数と credential の数を取る。
5. ログアウト・失効は、form の送信を受付が POST として受けた件数、`current_url` の遷移、`GET` の件数を数える。
6. 待ち時間・繰り返しの回数・ブラウザの種類（Chrome・Firefox）は 7/8 で暫定に決めて記録に書く。PoC の値を要件の値として写さない。

入口と記録:

- 新しい試験のファイルを足すときは、`scripts/e2e-*.sh` の `run_e2e` の target の一覧にも足し、出力の `successes:` に足した関数の完全な名前が出ることを確かめる（`docs/harness/e2e.md` の「実行の方法」(2)）。
- 試験は `#[ignore]`・`cfg(unix)` で CI の外に置く。
- 目印のスクリプトの `<script src>` は試験用ページ側にだけ置く。本番の画面のソースへは足さない（`make html-scan` の H10 は `src` 付きも数える）。

## 4. 本番相当の画面で流す手順（実施の主体は未決）

前提: 本番の画面と同じ描画の経路を持つ検証環境。試験用の本人・ハンドルは実行時に作り、実値を記録に書かない（`SECR-23`・`SECR-24`・`SECR-26`・`SECR-27`）。ブラウザの種類・版は手順で決めず、記録の欄に書く（選びは人）。

1. 新しいブラウザのプロファイル（Cookie・保存領域を持ち越さない文脈）を使う。
2. JS を無効にした方法を記録する。
3. ログイン・再認証・passkey の追加の各画面を開き、passkey の操作を試みる。
4. 状態の変化は、サーバー側の数（監査や DB の件数）で取る。画面の表示から推測しない。
5. ログアウトと他の全セッションの失効を form のボタンで行い、失効が効いたことをサーバー側で確かめる。
6. 陽性対照 P1・P2 を同じ手順で行う。どちらかが成り立たなければ、その比較の結果は有効扱いしない。
7. 6 章の欄に書く。判定は書かない。

持ち出さないもの: HAR・スクリーンショット・ネットワークの生の記録は Cookie・トークン・ハンドル・credential ID を含み得るので記録に貼らず、件数と有無だけを残す。実機の名前・内部のアドレス・URL のポート・ホームのパスも書かない。

## 5. 行と本体の試験・走査の対応

本体の試験・走査は〔仮想〕で、描画された画面を見ていない。実ブラウザの確認の代わりにならない。

| 行の部分 | 本体の試験・走査 |
| --- | --- |
| `UISF-8` の `action` のリテラル | `crates/core/tests/safe_html_escape.rs` の form の骨格の試験 |
| スクリプト・イベント属性の混入 | `scripts/check-safe-html.sh` の H10・H11（`make html-scan`。規則 ID・式は暫定） |
| `UISF-35` の代替の経路を作らないこと | 対応する本体の試験・走査は今は 0 件。未決（8 章） |

## 6. 記録の欄（値は空欄）

秘密値・実機の名前・内部のアドレスを書かない欄。

| 画面・操作 | 試験の種別（試験用ページ〔仮想〕／本番相当） | ブラウザの種類と版 | JS を切った方法 | P1 の結果 | P2 の結果 | 状態を変える要求の件数 | credential の件数 | 案内の要素の有無 | POST の件数・遷移（ログアウト・失効） | `GET` の件数 | 比較の有効性と不合格の理由 | 日時 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） | （空） |

## 7. 限界

- 実施していない。〔仮想〕〔実機〕の結果は無い。行は全て検討中のまま（`UISF-8` は確定の範囲のまま）。
- 試験用ページの合格を、組込み先の画面・実機の合格に数えない（`ACPT-7`・`ACPT-8`）。
- 本体の試験・走査は人のレビュー（`TASK-83`）の代わりにならない。要求値を緩めない。

## 8. 未決（決める人は利用者）

- JS を切る方法と、pref・flag の追加の可否（`DPOL-30`〜`DPOL-32`）。
- 試験用ページの置き場（`docs/harness/e2e.md` の (a)〜(c)）と、画面の E2E を範囲外とする同文書との関係。
- 待ち時間・繰り返しの回数・ブラウザの種類。
- 実施の主体（組込み先か `PoC-15` か）。
- 代替の経路が無いことを本体で確かめる方法。
- 受け先の行の確認（`D-2026-12-03-20` の (4)(c)(i)）。任意の別 crate の `LIB-15` の判定。

## 9. 検証の記録

`make check`・`make secret-scan` を実行（結果は下の表）。文書だけの変更で `crates/` は変えないので `make lint`・`make test` は流していない（未検証）。

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `make check` | 0 | 走査の指摘 0 件 |
| `make secret-scan` | 0 | 合計 0 件 |

## 10. 判定

（人が記入する。）

## 11. 7/8 の実施（試験用ページ・〔仮想〕）

基準: 実装の base は `a09dc96c`、`docs/spec` の pin は `2598f1f`。この節は追記で、1〜10 章の文は書き換えない。10 章の判定は空のまま。

### 11.1 採った JS の切り方（暫定・人の確認待ち。`DPOL-30`〜`32`）

- Chrome: `goog:chromeOptions.prefs` の `profile.managed_default_content_settings.javascript = 2`（第一候補）。流して P1 が成り立ったので、第二候補は試していない。
- Firefox: 既存の 2 つの pref に `javascript.enabled = false` を足す（未検証。11.4）。
- ページの CSP で代用していない（`UISF-35` の前提はブラウザの JS の無効であるため）。flag は変えず（Chrome は `--headless=new` だけ、Firefox は `-headless` だけ）、検証を外す意味の flag・pref は足していない。
- 足した場所は試験専用の crate の別の関数・別のコンストラクタ（`new_session_request_javascript_off`・`new_javascript_off`）だけ。既存の `new_session_request` は変えない。本番の設定・feature・環境変数に切り替えの口は無い。
- 8 章の未決（pref・flag を足してよいか）は答えが出ていない。承認済みとは扱わない。

### 11.2 暫定の値（ハーネスの安全上の値で、要件の値ではない）

ブラウザは Chrome と Firefox。回数は画面ごと・ブラウザごと・JS の有無ごとに 1 回。JS 無効の後の待ちは 2 秒（加えて区切りの要求を受付が数えるまで期限 10 秒）。JS 有効の陽性対照は期限 10 秒のポーリング。

### 11.3 試験のファイルと関数

- `crates/e2e-harness/tests/chrome_nojs.rs`: `javascript_off_blocks_passkey_ops_and_forms_still_work_chrome`（`#[ignore]`。`make e2e-chrome`）
- `crates/e2e-harness/tests/firefox_nojs.rs`: `javascript_off_blocks_passkey_ops_and_forms_still_work_firefox`（`#[ignore]`。`make e2e-firefox`）
- `crates/e2e-harness/tests/nojs_host.rs`: ブラウザ不要の受付の試験 7 件（`make test`）
- `crates/e2e-harness/tests/chrome_component.rs`・`firefox_component.rs`: JS 無効の要求の形を固定する試験（各 1 件）
- 受付・画面は `tests/support/nojs_host.rs`、記録は `tests/support/nojs_record.rs`（format: `fandhe-auth-e2e-nojs-record/1`）。判定に `execute_*` を使わず、受付が数えた要求と credential の件数で判定する。

### 11.4 結果（6 章と同じ列）

| 画面・操作 | 種別 | ブラウザ | JS を切った方法 | P1 | P2 | 状態を変える要求 | credential | 案内の要素 | POST・遷移 | GET | 比較の有効性 | 日時 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `/login`・`/reauth`・`/passkey/add`（JS 無効） | 試験用ページ〔仮想〕 | Chrome（主番号 159） | 暫定の pref（11.1） | 成立（`probe` 0） | 成立 | 各 0 | 各 0 | 各 1 | － | － | 有効 | 2026-12-20 |
| 同（JS 有効の陽性対照） | 試験用ページ〔仮想〕 | Chrome（主番号 159） | － | － | 成立（`probe` 3） | 累計 2・4・6（開始と終了） | 累計 1・2・3 | 各 0 | － | － | 有効 | 2026-12-20 |
| ログアウト・全セッション失効（素の form） | 試験用ページ〔仮想〕 | Chrome（主番号 159） | 暫定の pref（11.1） | － | － | － | － | － | 各 1・遷移あり（`/done` 2 回） | 各 0 | 有効 | 2026-12-20 |
| 全て | 試験用ページ | Firefox | － | 未検証 | 未検証 | 未検証 | 未検証 | 未検証 | 未検証 | 未検証 | 未検証 | － |

Firefox は未検証。作業環境に geckodriver・Firefox が無く、環境が無いときに自動で飛ばす分岐は作っていない（`DPOL-30`〜`32`）。実行は人の作業（`make e2e-firefox`）。

### 11.5 観測と単純化

- `Origin`: form の POST は `Referrer-Policy: no-referrer` の下で `Origin: null` として届いた（own 0・null 2・none 0・other 0）。受付は CSRF の判定をせず、分類を数えて記録に出すだけ。判定の扱いは本体・組込み先の担当で、この観測は人が読む。
- 3 画面とも同じ操作（`navigator.credentials.create`）にした。試験用ページの単純化で、本番の画面の作りを示さない。
- JS 無効の noscript の案内（`#js-required`）は、JS 無効で 1 件・有効で 0 件だった。JS を本当に切ったことの追加の対照。

### 11.6 限界

- 試験用ページの結果を、組込み先の画面・実機の結果に数えない。結果は〔仮想〕で、`UISF-35`・`UISF-8` の合格にも確定にも数えない（`ACPT-7`・`ACPT-8`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。
- noscript の観測は試験用ページの作りに依る。区切りの要求（`/barrier`）は順序の完全な保証ではない。

### 11.7 実行したコマンドと終了コード

| コマンド | 終了コード・結果 |
| --- | --- |
| `make lint` | 0 |
| `make test` | 0 |
| `make check` | 0 |
| `make secret-scan` | 0（合計 0 件） |
| `make e2e-chrome` | 0（11.8） |
| `make e2e-firefox` | 未検証（ドライバ・ブラウザ無し） |

### 11.8 `make e2e-chrome` の結果

新規に実行して終了コード 0。`--show-output` の `successes:` に `javascript_off_blocks_passkey_ops_and_forms_still_work_chrome` の完全な名前があり、`test result: ok. 1 passed`。出力した記録は `p1: true`・`p2: true`・`comparison_valid: true`・`completed: true`・`evidence: Virtual`・`counts_as_real_device: false`。

## 12. 8/8: 走査の検査への結線と全体の確認（#5802）

結線（`make check` への追加）は行っていない。走査が終了コード 0 にならないため。走査の規則・分類・期待・許可リストは変えていない（DPOL-30〜32）。

### 12.1 測った結果

測った commit は `cd4c9bb4`。コマンドは `scripts/check-safe-html.sh`。

| 条件 | 終了コード | 内容 |
| --- | --- | --- |
| 変更前 | 2 | `unreadable or unsafe member manifest`。`crates/secret/Cargo.toml` の自己 dev-dependency が `path = "."` で、`check_manifest_paths` が通す `"../<本番メンバー>"` の形でなかった |
| `path = "../secret"` に変更後（同じディレクトリを指す。依存は増えない） | 1 | `scanned: production files 558, test-only files 311; violations 136` |

規則ごとの件数: H1 が 30、H3 が 106、H0・H2・H4〜H11 は各 0。selftest は ok。

### 12.2 残りの内訳（直していない）

- H1（30 件）: `super::store::*`・`super::test_support::*`・`Why::*`・`fandhe_auth_core::db_contract::*` など、`super`・`self` 以外の glob の import。明示の import への書き換えで直せる見込み。`crates/core`（api_key・jws_issue・invitation・ports・auth_event_sink・host_authorizer・audit_writer・rp_config・tests）と `crates/client/tests/refresh_compare` に分布する
- H3（106 件）: `include_str!`・`env!("CARGO_MANIFEST_DIR")` を使う試験、局所変数の名前 `path`、他の走査の試験が持つ `path` を含む固定の文字列、本番のソースの `macro_rules!` の `$m:meta` の受け渡し。分布は `adapter-pg`・`core`・`e2e-harness`・`it-harness`・`load-harness`・`trial-deps`

### 12.3 要対応（決める人は利用者）

- 本番メンバーの `tests/`・`*_tests.rs` を合否に数えるか
- 試験の `include_str!`・`env!` の扱い
- 他の走査の固定の文字列の扱い
- 本番のマクロの `$m:meta` の扱い
- 上が決まって走査が 0 件になった後の別の PR で、`scripts/check.sh` 等への結線（#5802 は開いたまま）

発見的な走査で、人のレビュー（TASK-83）の代わりにならず、UISF-2・UISF-18 を確定にしない（CG-2・ACPT-7）。

判定: （人が記入する。）
