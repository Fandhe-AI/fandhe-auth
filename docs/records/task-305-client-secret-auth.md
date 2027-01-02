# TASK-305 client secret によるクライアント認証の記録

値・名前は仮称で、設計の判断は Claude の案（人が後で改められる）。どの行も満たした・確定にする記録ではない（`ACPT-7`・`CG-2`）。

## 1/6（#3563）登録の形と argon2id のハッシュの保存

### 済んでいる範囲

登録が argon2id の PHC 文字列の形のハッシュだけを持ち、平文の列を持たないこと（`SECR-8`）は `TASK-507`（`task-507-client-secret.md`）で実装済み。この段では保存の本番コードを足さず、項目が 19 欄になった後も同じ試験が通ることを確かめた。

### 足したもの

- 登録の項目 `allow_post`（`Flag`。`OCL-19`）。一覧の末尾で、19 項目になった。`ClientRegistration` の欄と読み取りも足した。
- 真の値の拒否。`convert_and_check` が、項目名 `allow_post` と種類 `RejectedValue` で全体を拒否する。

### 設計の判断（Claude の案）

- 任意で、省略は偽。偽は `client_secret_post` を許さない側で、必須にすると受理していた登録がすべて拒否に変わる。
- 真はプロファイルによらず拒否する（`OCL-19`・`OPRV-43`・`OPRV-73`）。「適合性テストの構成」を選ぶ口は無く、profile・feature・cfg・環境変数を新しく作って通さない。
- 公開の列挙子は足さない。認証方式の列挙（`TokenEndpointAuthMethod`）と 3 通りの受理は変えない。
- `argon2` の crate は足さない（この段にハッシュの計算・照合は無い）。

### 検証

- `ocl19_*` の 3 件（`load_tests`）と公開の入口の 1 件（`tests/client_registry_load.rs`）。拒否を足す前は `ocl19_allow_post_true_*` の 2 件が失敗した（`cargo test -p fandhe-auth-core --locked --lib client_registry`。終了コード 101）。
- `make lint`・`make check`・`make test` は終了コード 0。`cargo semver-checks`（`fandhe-auth-core`、`--release-type patch`）は 235 件合格。`cargo-public-api` が無い環境のため `make api-diff` は流せていない。
- 結果は〔モック〕の範囲。監査用のサブエージェントはこの作業では起動しておらず、実装者の OWASP 観点の自己確認だけ。

### 人の判断事項

1. 2/6（#3564）の着手前: argon2id の照合に使う crate を本体の新しい依存に足すか（`DPOL-4`・`DPOL-47`・`SECR-8`）。
2. 4/6（#3566）の着手前: 「適合性テストの構成」をどう選び、そこで `allow_post` の真をどう受けるか。今の 2 つのプロファイルはどちらも受けない。実行時に選べる口を足す場合は、`DPOL-32` の許可済みの例外（3 件で固定。`D-2026-12-12-16` の (3)(b)）に当たるかも合わせて伺う。同じ検査を #3575（`TASK-273` 6/8）も受け入れ条件に持つ。
3. 項目名 `allow_post`（仮称）と、任意・省略は偽の扱いの確定。

2/6 以降の認証・照合・`client_secret_post` の受け付け・discovery は未実装。

引き継ぎ: 2/6 の検証は、先に `AttemptGate` に聞き、拒否なら進まない（`D-2026-12-31-3` の (3)(b)）。4/6 で真を受ける形を足すときも、自社 RP（`OPRV-43`・`OCL-29`）・public・`private_key_jwt` の登録の真は拒否のままにする（後の 2 つは Claude の案）。

## 2/6（#3564）`client_secret_basic` の認証の規則

追記。上の 1/6 の文は記録した時点のもので、書き換えない。

### 条件の出所

- 先に `AttemptGate` に聞き、拒否なら進まない: issue #3564 の 2026-12-31 の追記（番号 230 の利用者の答え）。1 回の認証で聞くのを 1 回だけにするのは Claude の案。上の引き継ぎが引く `D-2026-12-31-3` の本文は確かめていない。
- 照合を口に頼む形・答えの 3 列挙・`argon2` を core に足さないことなど: 同じ issue の追記（番号 346。推奨で進めた分で、利用者が最後に確認する）。上の人の判断事項 1 は、この形で進めた。`LIB-15` の判定の記録ではない。

### 足したもの

- `client_registry/client_secret_auth`（crate 内）: 照合の口 `ClientSecretVerifyPort`、答え `ClientSecretVerdict`、`authenticate_client_secret_basic`。名前はすべて仮称。
- `AttemptKind::ClientAuthentication`（公開の `non_exhaustive` の列挙の末尾）。
- 自社 RP（`first_party_rp` が真）の登録は、`client_secret_basic` でも認証しない（`OCL-29`・`OCL-18`。push 前のレビュー指摘で追加。自社 RP をこの印で見分けるのは Claude の案）。secret を使わない登録と同じに扱う。読み込みは今もその構成を受理する（#3047）。
- 本番の呼び出し元は無い（トークンエンドポイントは未実装）。`Cargo.toml`・`Cargo.lock`・秘密値の取り出しの一覧は変えていない。
- `key_port_scan`（`SECR-9`）の固定の表に `ClientSecretVerifyPort` の 1 行を足した（見張る対象の追加で、走査の規則は変えていない）。この口に鍵は渡らない。渡すのは登録のハッシュと提示された secret で、返るのは 3 列挙だけ。

### 登録に無い `client_id` と secret を使わない登録の扱い（Claude の案）

- 読み込んだ登録のうち secret で認証できる（自社 RP でない）最初の 1 件のハッシュで口を 1 回呼び、答えは捨てる。本番のソースにハッシュのリテラルを置かず、計算の強さの値も決めずに済む。
- secret で認証できる登録が 0 件なら口を呼ばない。全ての要求が呼ばずに拒否されるので、`client_id` による違いは出ない。
- 残る差: 登録ごとの m・t・p の違いによる計算時間の差、登録の線形検索の時間差。口の実装が答えを使い回す・形で早く返すと差が出る（口の契約で禁じるが、型では縛れない）。時間は測っていない。

### 検証（〔モック〕）

- 正しい secret で認証と認可コードの交換が 100/100 成功。拒否と誤った secret では交換の呼び出しが 0 回（`exchange_tests`）。
- 誤った口・照合（常に一致・口を呼ばない・計算できないのに一致・代わりの答えを捨てない・対象が無いとき呼ばない）を検査で見つける（`tests`）。
- 入口を常に拒否にした骨組みでは 12 件中 10 件が失敗した（`cargo test -p fandhe-auth-core --locked --lib client_secret_auth`。終了コード 101。実装の後に差し替えて確かめた）。
- 本物の argon2 での確かめは未実施。
- `make lint`・`make check`・`make test-ci-1`・`make test-ci-2` は終了コード 0。`cargo semver-checks`（`fandhe-auth-core`、`--release-type patch`）は 235 件合格。`cargo-public-api` が無い環境のため `make api-diff` は流せていない。
- 監査用のサブエージェント（`security-auditor`）はこの作業では起動できず、実装者の OWASP 観点の自己確認だけ。
- 追記: その後の独立の監査（AI。対象 `782c827b3`）は、この差分の分が高 0・中 1・低 5。指摘を受けて直し、試験に確認を足した（前段に 1 回問うこと、近い綴りの `client_id` の拒否）。直した後は監査していない。

### 走査の表に足した行

`free_text_judgement_scan`（`HAPR-9`）の表に 2 行を足した。走査の規則は変えていない。

- `EXTERNAL`: `ClientSecretVerifyPort`（crate の中だけの port の trait）。
- `RAW_ARG_NAMES`: `authenticate_client_secret_basic` の `client_id`（分類 `ID`。登録との完全一致の検索にだけ使う）。

2 行を足すことは、利用者が 2027-01-01 に認めた（番号 358。緩める向き。所在は https://github.com/Fandhe-AI/fandhe-auth/issues/3564#issuecomment-8272971304 。判断は利用者で、書いたのは Claude）。

- 理由: 口の型は値を持たず、`client_id` は登録と完全に一致するかを調べるためだけに使う。
- 代償: 同じ名前が別の場所にできると見逃しうる。
- 範囲: この 2 行だけ。検査の規則は変えない。
- 見直しの契機（契機と日付は Claude の案）: 口か引数の名前・用途が変わったとき、`TASK-305` の 3/6 で本番へつなぐとき、または 2027-06-12 のどれか早いとき。

### 残り・引き継ぎ

- `Authorization: Basic` の復号と要求からの取り出し。core で行うと取り出しの箇所が増えるので、置き場を決める必要がある（受け手の候補は #3579・#3606）。
- 口は同期。argon2 の計算で非同期の実行器を塞がない呼び方は、結線の段で決める。
- 「計算できない」が続く障害は、1 種類の失敗からは見えない。監査・観測の段で扱う（`TASK-479`）。
- 口があること・前段に問うことは、前段の制限があることを示さない（`D-2026-12-03-20` の (4)(c)(i)）。
- `private_key_jwt` の認証も同じ `ClientAuthentication` を使うかと、名前の確定は未決。
- 401・`invalid_client`・`WWW-Authenticate`（#3606）、誤りの要求 100 件（#3565）、`client_secret_post`（#3566）、discovery（#3567）、接続点の確認（#3568）はこの段に無い。
- 口の実装に当てる契約テスト（空・長すぎる secret、読めないハッシュ、計算できないとき、答えの使い回し）は未作成。公開か結線の前に置く。長さの上限は、`client_id` によらず要求の取り出しの段で掛ける。
- 制限による拒否と認証の誤りは同じ失敗で返る。`THRT-21` の応答の形を本体が選ぶには見分けが要る。組込み先の口が持つ答えで見分けるか、crate 内だけで種類を分けるかを #3568 までに決める。
- 受け手が決めて試験する点: 複数の `Authorization`、本文の `client_secret`・assertion との併用の拒否、base64 の余り、最初の `:` での分割、分割の後のパーセント符号化の戻し、空の id・secret、長さの上限、本文の `client_id` との食い違い。認証の後は、提示された値でなく `AuthenticatedClient::registration()` の `client_id` を使う。
- 公開しない `minimal-host` の試験だけに `argon2` を足すことは、利用者が入れてよいと答えた（番号 347。所在は上と同じ）。この PR では入れず、別の PR で入れる。

## 3/6（#3565）認証の誤りの要求で発行 0 件

追記。上の文は記録した時点のもので、書き換えない。足したのは `client_secret_auth/exchange_tests.rs` の試験と、`client_secret_auth/tests.rs` の近い綴りの入力 1 つ（末尾を欠く `basic-`）だけで、本番コードは変えていない。

### 足した試験（〔モック〕）

| 試験 | 入力と期待 | 当たる ID |
|---|---|---|
| `ocl4_client_authentication_errors_issue_nothing_100` | 4 種類 × 25 件の 100 件で、拒否 100・交換の呼び出し 0・発行 0 | `OCL-4` |
| `ocl18_wrong_secret_issues_nothing_100_of_100` | 誤った secret の 100 件で、同じ | `OCL-18` の否定側 |
| `ocl4_counter_detects_issuance_with_always_matching_port` | 口が常に一致を返すと、種類順に発行が 25・0・0・13 件（数え方が発行を拾うことの確認） | 対照 |

- 「発行 0 件」は、認証が通った件数・`exchange_auth_code` の呼び出し回数・コードの消費の 3 つがすべて 0 であること。
- 各要求のコードは、認証を誤って通すと発行に届く相手に結び付ける。その後に持ち主として交換して 100 件が成功することを対照にし、0 件が空振りでないことを確かめる。
- 全件で、前段への問いが 1 回、照合の口の呼び出しが 1 回（拒否は前段によるものでない）。

### 4 種類の読み（Claude の読み）

| 種類 | 提示 |
|---|---|
| 誤った secret | 登録のある `client_id` に、別の値・1 文字追加・末尾 1 文字欠け・空・保存のハッシュそのもの |
| 存在しないクライアント | 一度も登録していない ID に、代わりのハッシュの持ち主の正しい secret |
| 登録に無い `client_id` | 登録の ID に近い綴り 9 形（大文字・空白・NUL・改行・パーセント符号化など）に、元の登録の正しい secret |
| 他のクライアントの資格情報 | A の `client_id` に B の secret。12 通りの組（basic どうし 6、public・`private_key_jwt` に basic の secret 6）を巡回して 25 件 |

- 2 番目と 3 番目は、core ではどちらも登録の検索で見つからない扱いになる。分け方は表のとおり。
- 本番の関数で通る経路は 2 つ。対象の登録があり口が不一致と答えるのが 38 件（誤った secret 25・basic どうし 13）、対象の登録が無く口の答えを捨てるのが 62 件（2 番目 25・3 番目 25・public と `private_key_jwt` 12）。
- 誤った secret の 5 形を不一致と決めるのは代わりの口で、本番の関数は値を見ない。空やハッシュそのものを実際の照合が拒否することは確かめていない。
- B の ID と B の secret を A のコードに使う要求は、認証が通って交換の口で拒否されるので含めない（コードとクライアントの結び付きの契約テストの担当）。
- `OCL-18` の否定側をこの段に置くことは Claude の案。

### 検証

- 検出力: 本番の `client_secret_auth.rs` を一時的に 1 つずつ壊し、`exchange_tests` が終了コード 101 になることを確かめて戻した（戻した後の差分は無い）。
  - 不一致も通す: 拒否 62・発行 38（100 件の試験）、誤った secret の試験は発行 100。
  - 対象が無いとき代わりの登録を対象にする: 100 件の試験が発行 34、常に一致の対照が `NoClient` 25・`NotInRegistry` 9。
  - 検索の前に `client_id` を `trim()` する: 100 件の試験が発行 9。
- `cargo test -p fandhe-auth-core --locked --lib client_secret_auth` は 15 件合格（追加前 12 件）。
- `make lint` と `cargo test -p fandhe-auth-core --locked --no-fail-fast`（4707 件合格・失敗 0）は終了コード 0。`make check` は計算機の負荷で 1 回では時間内に終わらず、`scripts/check.sh` の各検査を分けて流し、すべて終了コード 0。workspace 全体の `make test` は流していない。
- 監査用のサブエージェント（`security-auditor`）・`test-writer` はこの作業では起動できず、実装者の OWASP 観点の自己確認だけ。

### 残り

- この試験は認証の関数と保存の口を試験の中でつないだもので、`OCL-4` を満たした・確定にする記録ではない（`ACPT-7`）。
- HTTP の要求としての 100 件（受け手は #3568 のコメントに Claude の案として足した条件。決定ではなく、issue 本文の受け入れ条件には無い。#3579・#3606 には書かれていない）、401・`invalid_client`（#3606）、`Authorization` の復号、`client_secret_post`（#3566）、assertion の誤り（`TASK-304`・`TASK-306` 系。番号は計画から引き、原文は確かめていない）、本物の argon2 での確かめは未実施。試行の回数の計数は本体で試験しない（issue #3562 の追記）。
- 2/6 の「走査の表に足した行」の見直しの契機「3/6 で本番へつなぐとき」: この段は本番へつないでおらず、口と引数の名前・用途も変えていないので当たらないと読む（Claude の読み）。残る契機（名前・用途の変更、2027-06-12）と、本番へつなぐ段での見直しは引き継ぐ。つなぐ段の見直しは #3568 の同じコメントに条件の案として足してある（#3579・#3606 には書かれていない）。

## 4/6（#3566）`client_secret_post` は `allow_post` が真のクライアントだけ

追記。上の文は記録した時点のもので、書き換えない。本番の呼び出し元は無く、公開 API は変えていない。

### 進め方

issue #3566 の 2027-01-01 の追記（番号 376）による。「確認は推奨で進める」という利用者の指示を受けて Claude が書いた推奨で、個別の利用者の承認ではない。利用者が最後に確認する。

- `allow_post` の真の登録を作るのは試験のコードだけにする（`load` の `#[cfg(test)] mod unbound` の `with_allow_post`）。
- 公開の読み込みは、どのプロファイルでも真を拒否したまま。
- 実行時の口・設定・環境変数・cargo の feature は足していない。`DPOL-32` の例外は増やしていない。
- 適合性テストの構成を何で選ぶかは決めていない。実物で流す前に利用者へ伺う（受け手は #3675 のコメント）。
- 食い違いの確認: `D-2026-11-01-3` の (3)(イ) は `client_secret_basic`・`client_secret_post` を足さないとしている。PoC の直しの範囲の決定と読んだ（Claude の読みで、利用者の確認は未了）。後の `D-2026-12-31-3` の (3)(b) と `TASK-305` は、この作業を進める前提で書かれている。本番で post を許さない点は変わらない。

### 規則と形（Claude の案。名前は仮称）

- 提示の方式は module 内の列挙 `PresentedMethod`（basic・post）。登録の方式の列挙には足さない。
- basic は今までどおり。post はそれに加えて登録の `allow_post` が真のときだけ通る（`OCL-19`・`OPRV-43`）。自社 RP・public・`private_key_jwt` は真でも通らない（`OCL-29`）。
- 許していない方式は対象なしと同じ扱い。その方式で認証できる別の登録があれば照合を 1 回呼んで答えを捨て、無ければ呼ばない。公開の読み込みを通った登録への post は、照合を呼ばず失敗する。
- 失敗は今までと同じ 1 種類。前段への問いと照合の呼び出しは共通の関数の 1 か所ずつ。
- `authenticate_client_secret_post` は module 内だけにした。`free_text_judgement_scan` は `pub`・`pub(crate)` でないこの関数の引数を見ない。本番へつなぐ段（#3579・#3606・#3568）で可視性を広げるときは、表の行の追加と利用者の承認が要る。走査の表と規則は変えていない。

### 検証（〔モック〕）

- `post_tests`: 方式と `allow_post` の 4 通りを各 100 件（偽と post の組は拒否 100・交換の呼び出し 0・発行 0・対照 100、ほかの 3 通りは発行 100）。読み込みを通った登録・認証に secret を使わない登録への post の拒否、前段の拒否と応答なし、許可の使い回しが無いこと。
- 先に失敗を確かめた: post の入口が `allow_post` を見ない骨組みでは 24 件中 2 件が失敗した（`cargo test -p fandhe-auth-core --locked --lib client_secret_auth`。終了コード 101。失敗は 4 通りの試験と、読み込みを通った登録の試験）。
- 検出力: 本番コードを一時的に 1 つずつ壊し、同じコマンドが終了コード 101 になることを確かめて戻した。失敗の件数は、`allow_post` を見ない 2、対象が無いとき代わりの登録を対象にする 7、前段に問わない 17、自社 RP の除外を外す 2、basic にも `allow_post` を要求する 12。
- 直した後の同じコマンドは 24 件合格。走査 4 本（`free_text_judgement_scan`・`key_port_scan`・`attempt_gate_scan`・`no_config_reload_scan`）は表を変えずに合格。
- `make lint`・`make check`・`cargo test -p fandhe-auth-core --locked --no-fail-fast`（4727 件合格・失敗 0）は終了コード 0。workspace 全体の `make test` は流していない。`cargo semver-checks`（`fandhe-auth-core`、`--release-type patch`）は 235 件合格。`cargo-public-api` が無い環境のため `make api-diff` は流せていない。
- 監査用のサブエージェント（`security-auditor`）・`core-builder`・`test-writer` はこの作業では起動できず、実装者の OWASP 観点の自己確認だけ。

### 残り

- この段は `OCL-19`・`OPRV-43`・`OPRV-73` を満たした・確定にする記録ではない（`ACPT-7`・`CG-2`）。許したクライアントが成功する側は、試験用の登録と代わりの口による。
- 要求からの取り出しと `Authorization` との併用の拒否（#3579・#3606）、401・`invalid_client`（#3606）、discovery（#3567）、接続点の確認（#3568）、本番の設定の起動時の検査（#3575）、本物の argon2 での確かめは未実施。
- post を一部のクライアントにだけ許す構成と誰にも許さない構成では、post の応答時間が違いうる。時間は測っていない。

## 5/6（#3567）discovery に載せる認証方式を登録から導く

追記。上の文は記録した時点のもので、書き換えない。応答の型・経路は無く、本番の呼び出し元は無い。公開 API は変えていない。

### 規則と形（Claude の案。名前は仮称で、決定ではない）

- 置き場は `client_registry::auth_methods_metadata` の `token_endpoint_auth_methods_supported`。登録の集合から、重複の無い名前の集合を返す。
- secret の方式は、認証と同じ判定 `secret_method_usable` で決める（`client_secret_auth` から取り出した。認証の動きは変えていない）。自社 RP の secret は載せず（`OCL-29`）、`client_secret_post` は `allow_post` が真のときだけ（`OCL-19`）。公開の読み込みは真を拒否するので、読み込んだ登録からは出ない（`OPRV-73`）。
- `private_key_jwt` は自社 RP を含めて載せる。public は自社 RP でなければ `none`。読み込みが拒否する組み合わせと登録 0 件は何も載せない。
- 空集合のとき、呼び出し側は項目を省くことも空の配列を返すこともしない。省略は `client_secret_basic` の意味になり、要素 0 個の項目は応答に載せられない（RFC 8414 の 2・3.2）。呼び出し側の扱いは決めていない。
- 認証の判定と結び付くのは secret の方式だけ。`private_key_jwt` は検証の部品が未実装（#3028）なので、それより先に応答へつながない。`none` は public の登録があることを表し、認証を通ることを表さない。
- 自社 RP の public は載せないが、`check_public_code_exchange` は自社 RP の印を見ないので、読み込みが受理した登録は今の判定を通る。一覧の側を `OCL-29` の向きに合わせた（Claude の案）。読み込みでの拒否は #3047。

### 人の判断事項

public に `none` を載せること、自社 RP の public を載せないこと、post の名前を `allow_post` から導く形（代わりの案は「post の名前を一切持たない」）、空集合の扱い、名前。

### 検証（〔モック〕）

- 以下の件数は base の取り込み前（`cbd7cbbe4` の上）で流した結果で、取り込み後の版の件数ではない。取り込み後は CI で確かめる。
- 先に失敗を確かめた: 登録の方式の値を写すだけの骨組みでは、`cargo test -p fandhe-auth-core --locked --lib client_registry` が終了コード 101（309 件合格・6 件失敗）。実装後は 315 件合格。
- 検出力: 本番コードを一時的に 1 つずつ壊し、`--lib metadata_tests` が終了コード 101 になることを確かめて戻した。失敗は、自社 RP の除外を外す 3、`allow_post` を見ない 3、public の `none` を落とす 3、`uses_client_secret` を見ない 3。
- `cargo test -p fandhe-auth-core --locked --no-fail-fast`（4755 件合格・失敗 0）と `make lint` は終了コード 0。
- `make check` は 590 秒の打ち切りで 1 回では終わらず、打ち切りで残った 2 本（`check-console-iso.sh`・`check-principal-exits.sh`）を分けて流して終了コード 0。
- `make test` も同じ打ち切りで 1 回では終わらず、分けて流した（失敗 0）。core 以外をまとめた実行も `it-harness` の途中で打ち切られたので、`it-harness` と、後ろの `load-harness`・`minimal-host`・`plugin-oidc`・`rp-stub`・`secret`・`third-party-host`・`trial-deps` を流し直した。前の `adapter-pg`・`backend`・`client`・`console-stub`・`db-tests`・`e2e-harness` の lib と統合の試験が終わったことは `Running` の行の順からの推定で、この 6 つの doctest は別に流した。1 コマンドとしての `make test` の完走は未確認。
- `make api-diff` は `cargo-public-api` が無い環境のため未検証。
- 監査用のサブエージェント（`security-auditor`）・`core-builder`・`test-writer` はこの作業では起動できず、実装者の OWASP 観点の自己確認だけ。

### 残り

- この段は `OCL-19`・`OPRV-43` を満たした・確定にする記録ではない（`ACPT-7`・`CG-2`）。
- 応答への結線と空集合の扱い（#3654・#3576）、適合性テストの構成（#3675）、自社 RP の登録の拒否（#3047）、`private_key_jwt` の検証の部品（#3028）、接続点の確認（#3568）は未実施。

## 6/6（#3568）総当たり対策とエラーの形の接続点

追記。本番の動作・公開 API・依存・走査の表は変えていない。前段の拒否と認証の誤りは、失敗の型を分けず、要求ごとに作る口の実装の答えで見分ける案で試験した（Claude の案で、決定ではない）。
接続点の表・検証・引き継ぎは `task-305-connections.md`。
