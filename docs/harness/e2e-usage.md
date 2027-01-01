# passkey の E2E ハーネス: 使い方・ドライバの入手と CI

`./e2e.md` から原文のまま移した節（`.claude/rules/context-budget.md`）。本文の「この文書」と、このファイルに無い節（「起動と停止の契約」「実行の記録の形式（5/6）」「認証 1 件の定義（4/6）」）の参照は `./e2e.md` を指す。

## 使い方（6/6）

形式・名前・節立ては仮置きで、人が確認する。正本の見本は `crates/e2e-harness/tests/chrome_registration.rs`・`crates/e2e-harness/tests/chrome_authentication.rs`
（Firefox は `crates/e2e-harness/tests/firefox_registration.rs`・`crates/e2e-harness/tests/firefox_authentication.rs`）で、ここには手順の骨格だけを書く（値の詳細は見本を見る。ずれを防ぐため）。

### 前提

- unix（Linux・macOS 等）に限る。非 unix では対象の試験が 0 件になり、入口のスクリプトが失敗にする。
- Chrome は chromedriver と Chrome、Firefox は geckodriver と Firefox（仮想 authenticator の WebDriver のエンドポイントを使える組み合わせ。
  版の値はここに写さず、参照先を分ける）。
  - Firefox: 動作の記録のある組み合わせは `scripts/e2e-firefox.sh` と Makefile の `e2e-firefox` の説明を見る（スクリプトが書く範囲は、記録のある組み合わせと、それより古い版・pref が足りない版は未確認という点。記録は spec の `03-poc/` の PoC の記録（〔仮想〕）で、この repo の `make e2e-firefox` ではまだ実行していない）。
  - Chrome: 同じ文書の「起動・停止の契約（2/6）」にある ChromeDriver を含む確認環境を見る。書かれている確認は chromedriver と Chrome が同じプロセスグループに入ること（特定の環境・版で `ps` により確認。他は未確認）で、仮想 authenticator の動作の確認ではない。
- ドライバが無ければ黙って飛ばさず失敗する（`DPOL-30`〜`32`）。環境の有無で自動に飛ばす分岐は作らない。

### 試験の置き場

実ブラウザと実 WebDriver を起動する E2E の試験は `crates/e2e-harness/tests/*.rs` に置き、`#[ignore]` を付けて `cfg(unix)` に限る。`#[ignore]` を付けるのはこの E2E に限り、偽のドライバを使う試験は `make test` で流すため `#[ignore]` を付けない。共通の流れと記録は
`crates/e2e-harness/tests/support/passkey.rs`（`register`・`authentication_run_result`・`RecordSink`。crate の公開 API ではない）と `crates/e2e-harness/tests/support/`（試験用 origin の `TestOrigin`）にある。
ハーネスは試験専用で、どの crate からも依存しない（`LIB-2`・`LIB-4`）。他の crate からの辺を足すときは、許可表（`scripts/check-crate-deps.sh`）の人の確認が要る。

### 組み立ての手順（見本の流れと対応）

1. `TestOrigin::start()` で試験用 origin を起こす。
2. `ChromeDriverComponent::new(ChromeDriverConfig::new("chromedriver"))`（Firefox は `GeckoDriverComponent`・`GeckoDriverConfig`）を作り、`Box` に入れる前に `handle()` を取る。
3. `E2eHarness::start(E2eConfig::new(PasskeyOperation::.., Browser::..).with(Box::new(driver)))` で起動する。
    起動順・逆順の停止・`Drop` の停止は「起動と停止の契約」の節を見る。
4. `RecordSink::new(&handle, Browser::.., PasskeyOperation::..)` で記録を開く。
5. 登録と認証を呼び、記録する。検査の条件は手順 6 にまとめてあり、ここには書かない。
    - 登録は `support::passkey::register` を使う。仮想 authenticator を `VirtualAuthenticatorOptions` で足し、`register_once` を呼び、内部で `registration_run_result` により分類した結果を `sink.record(..)` に足す。
      戻り値は `(AuthenticatorId, CredentialRef)` だけで `check_ok` は返らない。呼び出し側は登録を記録しない（二重に数えない）。
    - ヘルパーを使わない登録は、`register_once` の前の準備も自分で行う（見本は `support::passkey::register`、`crates/e2e-harness/tests/support/passkey.rs`）。
      準備は 3 つ。(1) `add_virtual_authenticator(&VirtualAuthenticatorOptions)` で仮想 authenticator を足す、(2) `navigate(&origin.origin())` で試験用 origin へ移動する、
      (3) `set_script_timeout(..)` でスクリプトのタイムアウトを command timeout より短く設定する（時間切れを script timeout として観測するため）。
      そのあと `register_once` を呼び、`registration_run_result` で `(run, check_ok)` を得て、`run` を `sink.record(PasskeyOperation::Registration, run).expect("record")` で一度だけ記録する。
    - 認証は `authenticate_once(&handle, &origin.origin(), "localhost", &cred)` を呼び、`authentication_run_result(&handle, &aid, &result)` で
      後続の検査（credential がちょうど 1 件・RP ID が `localhost` と完全一致）を反映した `(run, check_ok)` を得て、`run` を `sink.record(PasskeyOperation::Authentication, run).expect("record")` で一度だけ記録する。
      `authenticate_once` の結果をそのまま記録しない（検査を反映できない）。
    - `RecordSink::record` は件数の上限を超えると `Err` を返すので、どの記録も `.expect("record")` で成功を確かめる。無視すると、記録が欠けたまま `finish()` で完了にできてしまう。
    - `check_ok` の出所は操作ごとに、その操作の関数が返した値（登録は `registration_run_result`、認証は `authentication_run_result`）。
    - options の値は PoC の値（`QP-1`）で要件の値ではない。
6. 操作ごとの合格条件を検査する。成否は `run` ではなく、記録の後に元の `result` へ `expect(..)` をして得た `outcome` から決める。
    直接使った操作それぞれに、下の該当する項を当てる（登録と認証の両方を直接使うときは両方）。
    登録をヘルパーで行った場合、登録の項はヘルパーが済ませている（成否・`evidence()` の 2 項目・`check_ok` を内部で検査する。`ACPT-7`・`ACPT-8`）。
    戻り値から登録結果の `evidence()` は取れないので、再検査はできない。
    - 登録の成功: `outcome.succeeded()`、`assert!(check_ok, ..)`、`evidence().counts_as_real_device()`・`counts_as_safari()` が `false`。
    - 登録の拒否: `!outcome.succeeded()` に加えて、`error_name()` が期待したブラウザの拒否の名前（対象の WebAuthn のエラー名）と一致し、`evidence()` の 2 項目が `false`。
      `check_ok` の検査は置かない。`registration_run_result` は、登録が成功しなかったとき（拒否）に `false` を返す一方、登録が予期せず成功して件数と RP ID が合えば拒否を期待する試験でも真になるので、`!check_ok` は拒否の根拠にならない。
    - 認証の成功: `outcome.succeeded()`、`assert!(check_ok, ..)`、`evidence()` の 2 項目が `false`。
    - 認証の拒否: `!outcome.succeeded()` と `error_name()` の一致、`assert!(check_ok, ..)`（後続の検査の結果で、認証の成否と無関係）、`evidence()` の 2 項目が `false`。
      `authentication_run_result` は操作の成否によらず credential を検査するので、`check_ok` が真でも認証が成功したり別の理由で拒否されたりし得る。成否は `outcome` で確かめる。
    - 共通の注意:
        - `error_name()` には `HarnessTimeout`・`HarnessScript`・`OriginMismatch` が入り得る。これらはブラウザの拒否ではないので、`!outcome.succeeded()` だけで拒否と見なさない。
          それぞれの記録の分類は「実行の記録の形式（5/6）」の節を見る。
        - `!check_ok` を拒否の根拠にしない。
        - `evidence()` は `AuthenticatorKind::WebDriverVirtual` から導く固定の値で、操作の成否・拒否の名前に依らない。拒否で終わった操作も `Ok(outcome)` を持つので、拒否の場合も 2 項目を検査できる（`ACPT-7`・`ACPT-8`）。
    - 拒否を期待する認証の例（成否の照合の直後に置く）:

      ```rust
      let outcome = result.expect("authenticate");
      assert!(!outcome.succeeded());
      assert_eq!(outcome.error_name(), Some(WebAuthnErrorName::NotAllowed));
      assert!(check_ok, "credential check failed");
      assert!(!outcome.evidence().counts_as_real_device());
      assert!(!outcome.evidence().counts_as_safari());
      ```

    - 失敗の場合（`set_user_verified` と対照の認証）の作り方は「認証 1 件の定義（4/6）」の節を見る。
7. `running.stop()` で停止し、その成功を確かめてから `sink.finish()` で記録を出し、`finish()` の戻り値も確かめる。停止に失敗した実行を完了扱いで記録しない。

### 実行の方法

- `make test`（`cargo test --workspace --locked`）: workspace 全体の試験を流す。ドライバ不要で、この crate では実ブラウザ・実ドライバを要さない試験だけが流れ（例えば、偽のドライバを使う試験、`crates/e2e-harness/tests/` の `scope.rs`・`test_origin.rs`・`lifecycle.rs`・`webdriver_client.rs`・`run_record.rs`〔記録形式・保存処理〕、`crates/e2e-harness/src/record.rs` 内の単体試験。一覧は `tests/` の実際の構成に従う）（`#[ignore]` のブラウザ E2E は対象外）、ブラウザ E2E の実行回数・合格に数えない（`ACPT-7`）。CI の build-test ジョブと同じ契約。
- `make e2e-chrome`（`scripts/e2e-chrome.sh`）・`make e2e-firefox`（`scripts/e2e-firefox.sh`）: `#[ignore]` の登録・認証の試験を target ごとに流す。
  引数を拒否するのは各スクリプトの `reject_args`（`scripts/lib.sh`）で、スクリプトを直接実行して位置引数を渡すと usage を出して終了コード 2 で止まる。
  Makefile のレシピは `make` に渡した引数をスクリプトへ転送しないので、登録・認証の対象やテストのオプションを入口（`make e2e-chrome`・`make e2e-firefox`）から引数で指定することはできない。環境変数は cargo・試験・ドライバに引き継がれる（出力先を分けるための `CARGO_TARGET_DIR` は下の「記録の読み方」の用途）。検査や実行の対象を変える目的では環境変数を使わない。それ以外の環境変数を既定から変えた実行を E2E の記録に数えてよいかは、この文書では定めておらず（記録は環境変数の値を持たない）、数える前に人に確かめる。
  target ごとに 1 件以上通らなければ失敗する。
  流す target は各スクリプトが固定で指定している（`scripts/e2e-chrome.sh` は `chrome_registration`・`chrome_authentication`、`scripts/e2e-firefox.sh` は `firefox_registration`・`firefox_authentication`。`scripts/lib.sh` の `run_e2e` が target ごとに `cargo test --test <target> -- --ignored` を流す）。
  そのため `tests/` に新しいファイルを作っても、スクリプトの target の一覧に足さない限り `make e2e-*` はその試験を流さず、成功し得る。
  試験を足す方法は 2 つある。どちらの場合も、対象の `make e2e-*` の出力に、足した試験の名前とその結果（`ok`）が出ていることを確かめる。
  (1) 既存の target のファイルに `#[test]` と `#[ignore]` を付けた関数を足す。スクリプトの変更は要らない。ただし target ごとの「1 件以上通る」検査は既存の試験が通るだけで満たされ、足した関数が流れたことは示さない。
  (2) 新しいファイルを使うときは、同じ変更でスクリプトの `run_e2e` の target の一覧にそのファイル名（拡張子なし）を足し、`make e2e-chrome`・`make e2e-firefox` で新しい target が実際に流れて通ることを確かめる。
  確かめる場所は、`run_e2e` が付ける `--show-output` の出力のうち、`successes:` の一覧の名前（`test result:` の件数だけでは、足した関数が含まれたかは分からない）。
  試験の名前と `ok` は同じ行に並ばないことがある。記録の出力が libtest の取り込みを通らず、名前の行の後ろに割り込むためである（`passkey.rs` の `emit` のコメントが根拠）。照合は完全な名前（モジュールのパスを含む）で行い、部分一致で済ませない。
  なお、実際の出力の形はこの文書の作成時に流して確かめておらず、`scripts/lib.sh` の `run_e2e` と上のコメントからの読みである。
  CI の外（runner のブラウザは前提にしない。`TASK-6`）。ターゲット名は暫定。

### 記録の読み方

形式は「実行の記録の形式（5/6）」の節を見る。出力は標準出力と `CARGO_TARGET_TMPDIR/e2e-records/`（`RecordSink` の出力先。`target/` の下になるのは Cargo の既定の設定の場合だけで、固定の `target/e2e-records/` ではない。`CARGO_TARGET_DIR` を変えた場合はビルド時の `CARGO_TARGET_TMPDIR` に従う）。
出力先は起動をまたいで追記されるので、集計はその起動の標準出力だけを正とするか、起動ごとに空の専用の出力先を使う。
出力先は `env!("CARGO_TARGET_TMPDIR")` でビルド時に取り込まれるため、実行時に環境変数を設定しても変わらない。
起動ごとに分けるには、`make e2e-chrome`・`make e2e-firefox` を呼ぶときに `CARGO_TARGET_DIR` を起動ごとに異なる空のディレクトリへ設定する
（例: `dir=$(mktemp -d) && CARGO_TARGET_DIR="$dir" make e2e-chrome`。`mktemp` が失敗したときは make を起動しない。cargo が環境変数を引き継ぐ。ビルドはその出力先で一からやり直しになる）。

### 守ること

- URL・ポート・セッション ID・authenticator ID・credential ID・署名・パスを記録・誤り・ログに出さない（`SECR-11`・`SECR-23`）。試験で値を出す行を足さない。
- 検証を外す意味の起動 flag・pref・feature を足さない（`DPOL-30`〜`32`）。Firefox で足りない場合も推測で足さず、人に確かめる。
- 通信はループバックのドライバと試験用 origin だけにする。RP ID の完全一致の検査を外さない（A10）。
- 期待と違う結果は期待を緩めず、記録して人に確かめる（`AUDB-6` の趣旨）。
- 記録は実行の事実で、合否の判定でも spec の「確定」でもない（`ACPT-7`）。

### この段で使えないもの

- RelyingParty の実体（サーバー側の登録・認証応答の検証）: `TASK-716` の完了待ち。このため `PKEY` の振る舞いを満たしたとは主張しない。
- 画面の E2E（組込み先）、適合性試験の実行環境（組込み先）、Safari（`Browser` に変種が無い）。

## ドライバの入手と CI（2/6 以降の案）

2/6 の入口は暫定の `make e2e-chrome`（`scripts/e2e-chrome.sh`。`#[ignore]` の `chrome_registration`・`chrome_authentication` を流す。CI 外）。
chromedriver が無ければ失敗する。Chrome の起動 flag は `--headless=new` だけで、`--disable-*`・`--no-sandbox` は足さない。
前提は unix（Linux・macOS 等）。非 unix では登録試験が 0 件になり、入口のスクリプトが失敗にする。

### Firefox（3/6）

- 入口は暫定の `make e2e-firefox`（`scripts/e2e-firefox.sh`。`#[ignore]` の `firefox_registration`・`firefox_authentication` を流す。CI 外）。geckodriver が無ければ失敗する。
- 起動・停止は Chrome と共通の `driver_process` に切り出した（振る舞いは 2/6 のまま）。geckodriver は `--port <n>` で起動する。
- セッションの要求は引数 `-headless` と pref 2 つだけ。Firefox の既定の設定では仮想 authenticator の作成が `ConstraintError` になるため
  softtoken を有効・usbtoken を無効にする（PoC-3 の値で要件の値ではない。人の確認待ち）。検証を外す意味の引数・pref は足さない（DPOL-30）。
- 要素の識別（`LGUI-35`。移管済み）: ハーネスが引く要素は 0 件。登録は `navigator.credentials.create()` をスクリプトで呼ぶだけで、
  試験用ページはスクリプトを持たず、WebDriver クライアントに要素を探す命令が無い。規則の値はここに写さない。
  将来要素を引く段を足すときは `LGUI-35`（移管済み）を ID で引いて従い、本番の画面に試験用の要素を持ち込まない。
- 受け入れた制限（Chrome と同じ）: 強制終了で geckodriver の一時プロファイルが残り得る。送信先は flag で制限しない。
- 2 台の authenticator を同時に有効にすると Firefox が拒否することがある（PoC-3）ため、1 台だけを使う。
- 動作の記録がある組み合わせ（spec の `03-poc/` の記録。〔仮想〕）: Firefox 156〜158、geckodriver 0.37.1、pref は上の 2 つだけ
  （capabilities の `moz:firefoxOptions.prefs` で渡す。geckodriver が起動する Firefox に届く）。この repo の `make e2e-firefox` では未実行。
  geckodriver 0.34.0 で対応が入ったが、0.36.0 の変更履歴は使用を避けるよう勧める（`02-poc-plan.md`）ため、上の組み合わせを試す。
  これより古い版・上の 2 つで足りない版の可否は未確認で、追加の設定を推測で足さない（足すなら人に確かめる）。

追記（2026-12-23。#7614）: Firefox 158.0.1 と geckodriver 0.37.1 で流した記録（〔仮想〕）は `docs/records/task-524-csrf-e2e.md` の「Firefox の実行」の節を見る。この節の上の文は記録した時点のもので、書き換えない。

### 起動・停止の契約（2/6）

- chromedriver は新しいプロセスグループ（グループ ID = 子の PID）で起動する。
- 起動待ち（`with_ready_timeout`）は probe と待機を含めた全体の期限で、期限後の ready は受理しない。
- WebDriver の 1 命令（`with_command_timeout`）は、接続・書き込み・読み取りを通した全体の期限で打ち切る。
  期限を表せない値は誤りにする（panic しない）。応答の `Content-Length` が上限を超えたら読む前に誤りにする。
- 停止・起動の失敗・`Drop` は同じ手順を通る: セッションの削除（最善）→ 子を回収する前にグループへ `kill -KILL -<pgid>` →
  子の終了を期限付き（5 秒。安全上の値で要件の値ではない）で待って回収する。セッションの削除に失敗しても、
  セッション ID が取れていなくても、配下の Chrome をグループごと止める。期限内に終わらなければ子を保持して `StopFailed` を返し、
  `stop()`・`Drop` で再試行する。セッションの削除に失敗したときは後片付けを最後まで続けたうえで `StopFailed` を返す。
- 起動待ちの間に子の終了を観測した（回収した）ときは、子を手放してからグループへは送らない（PID の再利用を宛先にしない）。
- Chrome が chromedriver と同じプロセスグループに入ることは、Linux・Chromium 157（snap）・ChromeDriver 157 で
  `ps -eo pid,pgid,ppid` により確かめた。他の環境・版では確かめていない。
- 受け入れた制限（人の確認待ち）:
  - 空きポートを取って手放してから子に渡すため、その間に別のプロセスが同じポートを取ると取り違え得る
    （試験の環境で許容する）。ポートの所有の照合はしない。
  - ブラウザの送信先は flag で制限しない。試験用ページは loopback の試験用 origin だけを開く。
  - 強制終了のため、Chrome の一時プロファイルが残り得る。
  - 登録結果を解釈できなかった後のセッションの再利用は API では止めていない。拒否された経路は 4/6 の失敗の試験で、解釈できない応答
    （`CommandFailed`）は単体の試験で確かめる。試験は誤りで panic し、`Drop` の後片付けでブラウザを止めるため再利用は起きない。

- chromedriver・geckodriver は外部の実行ファイル。`#[ignore]` と明示の make ターゲット（`it-db` と同じ形）で CI の外に置く案。
- 環境の有無で自動に飛ばす分岐は作らない（`DPOL-30`〜`32`）。ブラウザの起動 flag（`--disable-*` 等）は `DPOL-30` の走査語に掛かる。
- geckodriver の Virtual Authenticator の安定性は `02-poc-plan.md` の確認状況を 3/6 の懸念として引く。
- ドライバの起動は引数を配列で渡しシェルを通さない。通信はループバックのドライバと試験用 origin だけにする（A03・A10）。

## `state` の Cookie の `SameSite` の 2 構成の比較（TASK-538）

`make e2e-chrome`・`make e2e-firefox` が `*_state_cookie_same_site` を流す（構成ごとに 8 場面を 10 回ずつ。
ブラウザの起動は 1 target で 160 回）。記録は標準出力の `format: fandhe-auth-e2e-state-cookie-same-site-record/1` で、
ファイルには残さない。`cookie_present`・`removed`・`remaining` は観測の件数で、合否ではない。`not_arrived` は対象の
要求が決まった件数で届かなかった回（重複して届いた回を含む）で、`cookie_absent` と分ける。`completed: false` は
途中で止まった記録。`invalid_runs` は、測り方が壊れた回と足りない回の合計。0 でない記録は、`completed: true` でも
結果に使わない。`fetch_site_*`・`fetch_mode_*`・`fetch_dest_*`・`fetch_user_*` は戻りの要求の `Sec-Fetch-*` の分類の件数、`op_*` は認証側の役が
1 回だけ受けた・返した回の数。`Sec-Fetch-Site` のほかは `invalid_runs` に入らない。
形と限界は `docs/records/t538-same-site.md` の #1985 の節を見る。

## 2 つのタブの同時開始（TASK-538）

`make e2e-chrome`・`make e2e-firefox` が `*_state_cookie_two_tabs` を流す（戻す順 2 通りを 10 回ずつ。ブラウザの起動は
1 target で 20 回）。記録は標準出力の `format: fandhe-auth-e2e-state-cookie-two-tabs-record/1`。`driven` は操作を最後まで
流せた回、`both_complete` は 2 件とも成立して互いの Cookie を壊さなかった回。`failed_runs` が 0 でなければ失敗にする。
形と限界は `docs/records/t538-two-tabs.md` を見る。

## loopback の http の `__Host-` の Cookie（TASK-538）

`make e2e-chrome`・`make e2e-firefox` が `*_state_cookie_loopback` を流す（host の形 4 つを 10 回ずつ。ブラウザの起動は
1 target で 40 回）。形は `localhost`・`rp.localhost`・`127.0.0.1`・`[::1]` で、1 つだけ流すときは試験名で絞る。
記録は標準出力の `format: fandhe-auth-e2e-state-cookie-loopback-record/1`（形の名前は `host_kind`）。
`stored_and_sent`・`not_sent`・`cleared`・`remaining_after_clear` は観測の件数で、合否ではない。`control_sent` は
`Path` だけを変えた `__Host-` の対照が付いた回。`invalid_runs` が 0 でない記録は結果に使わない。
結果と限界は `docs/records/t538-loopback-host-prefix.md` を見る。
