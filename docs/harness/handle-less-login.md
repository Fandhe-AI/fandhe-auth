# handle なしログインの試験の手順（下書き）

`TASK-33`（`PKEY-30`）の 1/8（#390）の手順の下書き。文書の名前・置き場・節立て・操作 ID（`H0`〜`H5`）は仮置きで、人が確定する。
仕様は spec の ID で引く（本文は写さない）。この段は文書だけで、`crates/`・scripts・CI は変えない。手順の動作は未検証で、実行は 3/8 以降に回す。

| 子 | issue | 内容 |
| --- | --- | --- |
| 1/8 | #390 | この文書（手順の下書き） |
| 2/8 | #391 | 試験コード |
| 3/8・4/8 | #392・#393 | Chrome・Firefox での実行 |
| 5/8 | #394 | Safari・実機 |
| 6/8 | #395 | `REQ-18` との関係 |
| 7/8 | #396 | まとめ |
| 8/8 | #397 | `PKEY-30` の更新案と利用者の判定 |

2/8〜8/8 は別名のファイルを作らず、この文書に追記する。

## 1. 目的と範囲

- `PKEY-30`（handle なしのログイン。`conditional-ui` と resident key の登録）の持ち越しを、実装の前に確かめる手順（`D-2026-10-17-39` の (3)）。
  関係する行は `PKEY-1`・`PKEY-45`〜`PKEY-47`、`D-2026-12-03-6`。
- 結果の判定と、成立しないブラウザの扱いは人が行う。決まるまで `PKEY-30` は検討中のまま（`ACPT-7`）。この文書は判定も「確定」も書かない。

## 2. 「PoC-3 と同じ形」の読み（Claude の読み。人が確認する）

- (a) 判定を実行の前に固定する（9 節）。3/8 の実行の前に人が確かめ、実行後は書き換えず、変えたいことは「逸脱」に書く。
- (b) 操作に ID を振り、ブラウザごと・操作ごとに N/N で数える。
- (c) 診断は合否に数えない。
- (d) 構造の走査（PoC-3 の S5 に当たるもの。6 節）を行う。
- (e) 〔仮想〕と〔実機〕〔人の操作〕を分けて記録し、仮想の合格を実機・Safari に数えない（`ACPT-7`・`ACPT-8`）。
- (f) 逸脱を開示する。

## 3. 環境と値

- `crates/e2e-harness`（`TASK-11`）を使う。試験用 origin は `TestOrigin`（`http://localhost:<port>`）、`rp.id` は `localhost`。RP ID は完全一致で検査する。
- 値は PoC の値で、要件の値ではない。

| ケース | 前提 | 登録 |
| --- | --- | --- |
| A（resident 可） | `ctap2`・`internal`・`hasResidentKey: true`・`hasUserVerification: true`・`isUserVerified: true` | `residentKey: 'required'`（`PKEY-45` の既定）・`userVerification: 'required'` |
| B（resident でない既存の passkey。`PKEY-46` の前提） | A と同じ形か `hasResidentKey: false` | `residentKey: 'discouraged'` |

- B の作り方は 2 案ある（`hasResidentKey: false`、または `true` のまま `discouraged` で登録）。どちらでも、実行ごとに `isResidentCredential` が false であることを記録で確かめる。採る案は未決で、人が確かめる。
- ケースごとに別のブラウザのセッションで行う（Chrome は internal の authenticator を 1 環境に 1 台しか持てないことが PoC-3 で観測されている）。
- Firefox に pref・flag を足さない（`DPOL-30`〜`32`）。足りなければ人に確かめる。
- 今の `crates/e2e-harness` の登録は `residentKey: 'discouraged'`、認証は `allowCredentials` に ID を 1 つ入れ `mediation` を指定しない（ハンドル入力の経路）。A 用の登録と空の `allowCredentials` の認証は 2/8 が足す。

## 4. 操作と合格の条件

1 回 = 1 セッション。回数はブラウザごと・操作ごとに 10 回。

- **H0（診断。数えない）**: `isSecureContext` と `PublicKeyCredential.isConditionalMediationAvailable()` の値を記録する。
- **H1 resident key の登録（ケース A）**: `create()` が resolve する。credential がちょうど 1 件で、`isResidentCredential` が true、`rpId` が `localhost`。
- **H2 handle なしのログイン（モーダル）**: `allowCredentials` を空にし、`mediation` は指定しない。
  成功の条件は、`get()` が resolve し、`clientDataJSON` の `type`・`origin`・`challenge` が一致し、`userHandle` があって登録の `user.id` と一致すること。
  あわせて、既存の `authenticate_once` が検査する条件を緩めない: `userVerification: 'required'` を指定し、`authenticatorData` の RP ID ハッシュ・UP/UV フラグ・長さ、署名の長さを同じ基準で検査する。
  比べるのはページ内で、返すのは真偽だけ。
- **H3 handle なしのログイン（conditional）**: 試験用ページに `autocomplete="username webauthn"` の入力欄を置き、`mediation: 'conditional'`・`allowCredentials` 空で呼ぶ。成功の条件は H2 と同じ。
  WebDriver の仮想 authenticator で conditional が選択の UI なしに解決するかは未確認。結果は「成功」「拒否（`WebAuthnErrorName`）」「時間切れ（`HarnessTimeout`。拒否に数えない）」「実行できない」に分ける。期限は既存のハーネスの値（ページ内の `AbortController` で 10 秒）。
- **H4 resident でない passkey での handle なし（ケース B。否定の確かめ）**: H2 の形（H4-H2）と H3 の形（H4-H3）をそれぞれ別のセッションで 10 回ずつ試み、各々で成功 0 件を合格とする。
  成功しなかった理由（拒否の名前・時間切れ）は分けて記録する。`HarnessScript`・`OriginMismatch` が出た回は無効とし、数えない。
  対照として、同じ credential をハンドル入力の形で呼んで成功することを先に確かめる（PoC-3 の O7c と同じ考え方）。
- **H5 通常のログイン（ハンドル入力）の対照**: H2・H3 を行った同じセッションの後で、既存の `authenticate_once` と同じ形（`allowCredentials` に ID・`mediation` は指定しない）で、ケース A の credential で認証して成功する。
  ケース B の credential でも同じく成功する（`PKEY-1`・`PKEY-46`）。ケース A（H5-A）・ケース B（H5-B）を別のセッションで 10 回ずつ数える。handle なしの経路を足しても、ハンドル入力の経路が `conditional-ui` なしで完結することを数える。

## 5. 記録

- `docs/harness/e2e.md` の「実行の記録の形式」を使う。`Evidence::Virtual`、`counts_as_real_device` と `counts_as_safari` は false。
- 操作の種類（`PasskeyOperation`）を増やすかは 2/8 が決める（未定）。
- ブラウザごと・H ごとの N/10 の表（診断の欄は分ける）を 3/8・4/8 が埋める。

| ブラウザ | H1 | H2 | H3 | H4-H2（成功 0 件） | H4-H3（成功 0 件） | H5-A | H5-B | H0（診断） |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Chrome | /10 | /10 | /10 | /10 | /10 | /10 | /10 | 記録のみ |
| Firefox | /10 | /10 | /10 | /10 | /10 | /10 | /10 | 記録のみ |

- URL・ポート・セッション ID・authenticator ID・credential ID・`userHandle`・署名は出さない（`SECR-11`・`SECR-23`）。

## 6. 構造の走査（PoC-3 の S5 に当たるもの）

ハンドル入力の経路が `conditional-ui` なしで完結することの静的な側。

- `crates/e2e-harness/src/authentication.rs` の `mediation` の指定が 0 件: `grep -c mediation crates/e2e-harness/src/authentication.rs`
- workspace のルートと各 member の `Cargo.toml`、`Cargo.lock` の `conditional-ui` が 0 件: `grep -c conditional-ui Cargo.toml Cargo.lock crates/*/Cargo.toml`（`Cargo.lock` は feature 名を記録しないので、member 側の有効化は各 `Cargo.toml` で見る）
- 今は `webauthn-rs` が workspace に無いので 0 件になる見込みで、それも事実として記録する。
- 実装の経路ごとの走査は `PKEY-47`（`TASK-204` の成果物）が持つ。この走査を `PKEY-47` の合格に数えない。

## 7. 仮想と実機の境目

- Safari と実機の authenticator はこのハーネスでは扱わない。5/8 で `TASK-76`・`TASK-78` の手順に足す（spec 側の手順。spec を直す手順は利用者の指示を待つ）。
- 仮想の合格を実機・Safari の合格に数えない。

## 8. この手順で確かめられないこと・未決（人が決める。Claude は決めない）

- サーバー側の検証（`conditional-ui`・`resident-key-support`・discoverable な認証の開始・`userHandle` の照合〔`PKEY-47`〕）は確かめられない。
  RelyingParty の実体（`TASK-716`）が未実装で、`webauthn-rs` を workspace に足すのは本体の新しい依存になり伺いが要る。PoC-3 の「縦断」の部分は満たさない。扱いは人が決める。
- H3 が WebDriver で解決するか。
- `PKEY-30` の判定に H2 と H3 のどちらを当てるか。
- ケース B の作り方。
- `REQ-18` との関係（6/8 で記録する）。
- ファイル名・置き場・操作 ID の名前。

## 9. 実行の前に固定する判定

- 4 節の H1〜H5（H4・H5 の内訳を含む）の合格の条件、無効にする回（`HarnessScript`・`OriginMismatch`）、数える回数（各 10 回）をここに固定する。
- 3/8 の実行の前に人が確かめる。実行後は書き換えず、変えたいことは「逸脱」として開示する。

## 10. 守ること

- 期待と違う結果が出ても、期待を緩めず、別の案に黙って差し替えない。記録して人に確かめる（`AUDB-6` の趣旨）。
- 検証を外す方向に作らない（RP ID の完全一致・`userVerification: required` を保つ）。
- 記録は事実で、判定でも「確定」でもない（`ACPT-7`）。

## 11. 試験コード（2/8、#391。追記）

1〜10 節の文（特に 4 節・9 節の判定）は書き換えない。この節は 4 節の手順を流す試験コードの置き場と、2/8 で仮に置いた点を記す。
3/8（Chrome）・4/8（Firefox）で流すまで、5 節の N/10 は埋めていない（未実行）。

| 対象 | 置き場 |
| --- | --- |
| H0〜H3 の script・結果の型 | `crates/e2e-harness/src/handle_less.rs`（`mediation` はここだけ。`authentication.rs` は 0 件のまま） |
| H ごとの流れ・ケース A/B・10 回の数え方 | `crates/e2e-harness/tests/support/handle_less.rs` |
| Chrome の試験（`#[ignore]` 7 本） | `crates/e2e-harness/tests/chrome_handle_less.rs` |
| Firefox の試験（`#[ignore]` 7 本） | `crates/e2e-harness/tests/firefox_handle_less.rs` |

試験関数は H1・H2・H3・H4-H2・H4-H3・H5-A・H5-B の 7 本で、H0 の診断は各セッションの始めに 1 行（真偽か `unknown`）出す。

流し方（既存の `make e2e-chrome`・`make e2e-firefox` の列には足していない）:

```bash
cargo test -p fandhe-auth-e2e-harness --locked --test chrome_handle_less -- --ignored --test-threads=1 --show-output
cargo test -p fandhe-auth-e2e-harness --locked --test firefox_handle_less -- --ignored --test-threads=1 --show-output
```

- 入口を既存の列に足さない理由: H3 が WebDriver で解決するかは未確認で、失敗し得る。`run_e2e` は失敗した target で止まるため、既存の入口の合否の意味が変わる。make の入口を足すか、既存の列に足すかは 3/8・4/8 か人が決める（未決）。
- 操作の種類（`PasskeyOperation`）は増やさない（5 節への答え）。`scope.rs` と `tests/scope.rs` が 2 件に固定しており、増やすには spec の変更が先。H の区別は試験関数ごとの記録（`--show-output` の試験名の後ろ）で付ける。
- H3 の結果は既存の `RunResult` で分ける（成功は `succeeded`、拒否は `rejected:<名前>`、時間切れは `harness_timeout`、実行できないは `harness_error`・`check_failed`）。合格の条件は H2 と同じで緩めない。解決しなければ試験が失敗し、その事実が記録に残る。

2/8 で仮に置いたこと（Claude の読み・案。人が 3/8 の前に確かめる。決定ではない）:

- ケース B の作り方: 2 案とも実装済みで、`tests/support/handle_less.rs` の `CASE_B` で切り替える。仮置きは `hasResidentKey: false`。どちらでも毎回 `isResidentCredential` が false であることを確かめる。
- H5 の「同じセッションの後で」: 1 セッションの中で登録・H2 の形・H3 の形を順に試み、最後のハンドル入力の認証 1 件だけを数える。H2・H3 の形の結果は前提の操作で、数えず判定しない。
- H4: 対照（ハンドル入力）の記録は別の `RecordSink` に分ける。`HarnessScript`・`OriginMismatch` 等の無効の回（事前確認の失敗・検査の失敗・ドライバの誤りを含む。H1・H2/H3・H5 も同じ分類）は数えないが、1 件でもあれば試験を失敗にする（ハーネスの問題を隠さない）。拒否と時間切れは分けて記録する。
- `PKEY-30` に H2 と H3 のどちらを当てるかは決めていない。

守っていること: 認証（handle なし）は `userHandle`・署名・`authenticatorData`・credential ID を Rust へ返さない（比較はページ内で、返すのは真偽・長さ・失敗の名前だけ）。登録は credential ID を後続のハンドル入力の認証用に不透明な `CredentialRef` としてだけ渡し、`Debug` や記録へ出さない。RP ID は試験用 origin のホストとの完全一致に限る。結果は〔仮想〕で、実機・Safari に数えず、サーバー側の検証（`TASK-716` 待ち）は主張しない。

追記（2026-12-23。#7614）: Firefox 158.0.1 と geckodriver 0.37.1 で流した記録（〔仮想〕）は `docs/records/task-524-csrf-e2e.md` の「Firefox の実行」の節を見る。この節の上の文は記録した時点のもので、書き換えない。

## 12. Chrome での実行（3/8、#392。追記）

1〜11 節は書き換えていない。この節は 5 節の表の Chrome の行に当たる値を置く。結果は〔仮想〕（`Evidence::Virtual`。`counts_as_real_device`・`counts_as_safari` は false）で、実機・Safari に数えない（`ACPT-7`・`ACPT-8`）。サーバー側の検証は `TASK-716` 待ちで主張しない。判定・「確定」ではなく、`PKEY-30` は検討中のまま。

環境と流し方:

| 項目 | 値 |
| --- | --- |
| 実行日 | 2026-12-21 |
| source | `ac38e010`（main） |
| OS | Linux |
| ブラウザ | Chromium（snap）の主番号 159（記録の `browser_version_major: 159`） |
| ChromeDriver | 主番号 159 |
| `CASE_B` | 仮置きの `NoResidentCapability`（11 節） |
| 流し方 | 11 節の cargo の直接の起動を、`--exact` で 1 本ずつ（`--test-threads=1 --show-output`）。make の入口は使っていない |

表 1（5 節の形。N は各起動の `tally` の `pass`）:

| ブラウザ | H1 | H2 | H3 | H4-H2（成功 0 件） | H4-H3（成功 0 件） | H5-A | H5-B | H0（診断） |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Chrome | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 記録のみ（下） |

表 2（内訳。分類の件数は各起動の標準出力の `count` 行。試験の終了コードは 7 本とも ok）:

| H | pass / fail / invalid | 登録 | 認証 |
| --- | --- | --- | --- |
| H1 | 10 / 0 / 0 | succeeded 10 | なし |
| H2 | 10 / 0 / 0 | succeeded 10 | succeeded 10 |
| H3 | 10 / 0 / 0 | succeeded 10 | succeeded 10 |
| H4-H2 | 10 / 0 / 0 | succeeded 10 | rejected:NotAllowed 10（成功 0 件） |
| H4-H3 | 10 / 0 / 0 | succeeded 10 | rejected:NotAllowed 10（成功 0 件） |
| H5-A | 10 / 0 / 0 | succeeded 10 | succeeded 10（最後のハンドル入力の認証） |
| H5-B | 10 / 0 / 0 | succeeded 10 | succeeded 10（最後のハンドル入力の認証） |

- H4 の対照（ハンドル入力。別の記録）は H4-H2・H4-H3 とも認証 succeeded 10・登録 0 件で、handle なしの拒否は対照が成功する条件の下で起きている。
- 拒否・時間切れ（`harness_timeout`）・`check_failed`・`harness_error`・`preflight_failed` は、上の rejected 以外すべて 0 件。無効の回（`invalid`）は 0 件。
- H0（診断。合否に数えない）: 7 本の全セッション（各 10、計 70）で `isSecureContext` は true、`isConditionalMediationAvailable()` は true。`unknown` は 0 件。
- H3 は WebDriver の仮想 authenticator で、選択の UI なしに 10/10 解決した（8 節の未確認の点への、この環境での観測。他のブラウザ・実機には広げない）。

逸脱・開示:

- 9 節・11 節の「3/8 の前に人が確かめる」事項（ケース B の作り方・H5 の読み・H4 の対照の分け方・回数）の確認の記録が見当たらないまま、2/8 の仮置きで流した。確認があったとは書かない。
- 捨てた起動・流し直しは 0 回。7 本を 1 回ずつ流した結果をそのまま書いている。
- 試験コード・期待・合格の条件は変えていない。make の入口は足していない（未決のまま）。

未決（人が決める。Claude は決めない）: 結果の判定と成立しないブラウザの扱い、`PKEY-30` に H2 と H3 のどちらを当てるか、ケース B の作り方の確定、make の入口、`REQ-18` との関係（6/8）、Firefox（4/8）。

## 13. Firefox での実行（4/8、#393。追記）

1〜12 節は書き換えていない。この節は 5 節の表の Firefox の行に当たる値を置く場所で、12 節の Chrome の行とは別に残す。**今回は Firefox・geckodriver が PATH に無く、7 本とも流せていない（未検証）**。受け入れ条件の「結果を〔仮想〕の印つきで記録する」は未達で、実行は人の作業として残る。結果が出たときも〔仮想〕（`Evidence::Virtual`。`counts_as_real_device`・`counts_as_safari` は false）で、実機・Safari に数えない（`ACPT-7`・`ACPT-8`）。サーバー側の検証は `TASK-716` 待ちで主張しない。判定・「確定」ではなく、`PKEY-30` は検討中のまま。

環境と流し方:

| 項目 | 値 |
| --- | --- |
| 確認日 | 2026-12-21 |
| source | `b8bf4c1b`（main。`crates/e2e-harness` は 2/8 の `ac38e010` から変えていない） |
| OS | Linux |
| Firefox | PATH に無い（`command -v firefox` が非 0） |
| geckodriver | PATH に無い（`command -v geckodriver` が非 0） |
| `CASE_B` | 仮置きの `NoResidentCapability`（11 節） |
| 試みた起動 | 11 節の形で H1 の 1 本だけ（`--exact h1_resident_key_registration_firefox`） |

試みの結果: 試験は `StartFailed`（`BrowserDriver`）で終了コード 101 となり、`pass` の件数は得られていない。Firefox・geckodriver の導入と PATH の変更は共有環境の変更に当たり、`docs/harness/e2e.md` の「環境変数を既定から変えた実行を記録に数える前に人に確かめる」に触れるため行っていない。pref・flag も足していない（`DPOL-30`〜`32`）。

表 1（5 節の形。N/10 は 1 つも書かない）:

| ブラウザ | H1 | H2 | H3 | H4-H2（成功 0 件） | H4-H3（成功 0 件） | H5-A | H5-B | H0（診断） |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Firefox | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） |

人の作業として、記録のある組み合わせ（Firefox 156〜158・geckodriver 0.37.1。`scripts/e2e-firefox.sh` の冒頭）を用意し、11 節の形で 7 本を `--exact` で 1 本ずつ流し、この表と 12 節の表 2 と同じ形の内訳を埋める。

逸脱・開示:

- 捨てた起動・流し直しは 0 回。試験コード・期待・合格の条件・`CASE_B`・make の入口は変えていない。
- 9 節・11 節の「人が事前に確かめる」事項の確認の記録は、今回も見当たらない。

未決（人が決める。Claude は決めない）: Firefox の実行そのもの、結果の判定と成立しないブラウザの扱い、`PKEY-30` に H2 と H3 のどちらを当てるか、ケース B の作り方の確定、make の入口、`REQ-18` との関係（6/8）、Safari・実機（5/8）。

追記（2026-12-23。#7614）: Firefox 158.0.1 と geckodriver 0.37.1 で流した記録（〔仮想〕）は `docs/records/task-524-csrf-e2e.md` の「Firefox の実行」の節を見る。この節の上の文は記録した時点のもので、書き換えない。

## 14. Safari・実機の手順に足す版（5/8、#394。追記）

1〜13 節は書き換えていない。この節は `TASK-76`・`TASK-78` の手順に足す項目と、〔実機〕〔人の操作〕の記録欄を置く。実施・結果の記入・判定は人が行う。**この節は手順書へ未差し込み**で、手順書と記録票の様式（`TASK-75`）ができた後の残りとして、差し込みは人の作業に残る。ハーネスは Safari・実機を扱わない（7 節）。判定・「確定」は書かず、`PKEY-30` は検討中のまま（`ACPT-7`）。

足す項目（合格の条件は 4 節と同じで緩めない。RP ID の完全一致と `userVerification: required` を保つ）:

| 項目 | 読み替え |
| --- | --- |
| H0 | `isSecureContext` と `isConditionalMediationAvailable()` を記録する（数えない）。`http://localhost` で足りない組の TLS の前置は、`TASK-75` の準備を ID で引く |
| H1・H2・H5-A | 人が操作して数える。入口は仮想の script ではなく、`TASK-204`・`TASK-206` が持つ操作の準備に依る |
| H3 | 選択の UI を人が操作する。UI の扱いは未決 |
| H4・H5-B | ケース B を作れる組だけ数える。作れない組は「未実施」と書き、合格にも不成立にも数えない |

- 組は `ACPT-8`（Safari）・`ACPT-10`（実機のブラウザ）と `TASK-75` の機材の構成（`D-2026-10-28-3`）で引く。セキュリティキーは未所持で、使えない組は未実施として記録し、合格に数えない（`ACPT-8`）。

未決（人が決める。Claude は決めない）: 実機の回数（4 節の 10 回を当てるか）、H3 の UI の扱い、ケース B の作り方、記入済みの結果の置き場。

記録欄（〔実機〕〔人の操作〕。5・12・13 節の〔仮想〕の表とは別。全欄を空で置く）:

| ブラウザと版 | authenticator の種類 | H1 | H2 | H3 | H4-H2 | H4-H3 | H5-A | H5-B | H0（診断。数えない） | 日付 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Safari |  |  |  |  |  |  |  |  |  |  |
| 実機のブラウザ |  |  |  |  |  |  |  |  |  |  |

- この表に〔仮想〕の結果を入れない。5・12・13 節の〔仮想〕の結果を、実機・Safari の合格に数えない（`ACPT-7`・`ACPT-8`）。
- 実施者の名前・機材の識別子・URL・ポート・credential ID・`userHandle`・署名は、この public の文書に書かない（`SECR-11`・`SECR-23`）。記入済みの置き場は人が決める。
- サーバー側の検証は `TASK-716` 待ちで主張しない。期待と違う結果は期待を緩めず記録して人に確かめる（`AUDB-6` の趣旨）。

## 15. `REQ-18`（autocomplete の `webauthn`）の提供との関係（6/8、#395。追記）

1〜14 節は書き換えていない。この節は `TASK-33` の内容のうち、`Fandhe-AI/fandhe-frontend-spec` の `REQ-18`（#27 の回答。Could）の提供との関係の記録で、判定でも「確定」でもない。`PKEY-30` は検討中のまま（`ACPT-7`）。以下の `REQ-18` はすべてこの repo（`fandhe-frontend-spec`）の行を指し、`fandhe-backend-spec` の `REQ-17` 等とは別である。

- **spec 側の行**: `PKEY-30` の持ち越し・`TASK-33`・`TASK-204` は、`01-brainstorm.md` の「外部依存（相手側の提供を待つもの）」の該当の行を引く。その行は 2026-10-16 の状態（conditional UI を初期の要件にしない前提。`A-2026-10-15-3`・`D-2026-10-16-2` の (3)）のままで、「`fandhe-frontend-spec` の `REQ-18` の提供を前提にするか、auth 側で入力欄を作るか」の選択を残している。その後 `D-2026-10-17-39` の (2) で Should、`D-2026-12-03-6` の (3)(b) で handle なしのログインが通常の入口に加わったが、この選択への決定は spec の検索で見つからなかった。
- **このハーネスとの関係**: H3・H4-H3 の入力欄はハーネスが自分で作り（11 節）、`fandhe-frontend` に依存しない。12 節の〔仮想〕の結果は `REQ-18` の提供に依存せず、提供物を確かめたものでもない。H2・H4-H2・H5 は `REQ-18` に関係しない。`REQ-18` が `PKEY-30` の判定にどれだけ関わるかは、H2 と H3 のどちらを当てるか（8 節の未決）に従う。
- **提供の状況（2026-12-21 に読んだ事実）**: `Fandhe-AI/fandhe-frontend` の #3815・#3816・#3817・#3821 は CLOSED（2026-10-15）。これは Claude が読んだ状態で、所有者の新しい回答ではなく、「提供済み」の根拠にしない。公開の版（release）は取得できず、どの版に入ったかは未確認。
- **使う側**: autocomplete を付ける入力欄は画面の側で、画面は組込み先の担当（`D-2026-10-30-1`）。本体は `REQ-18` を直接使わない。段階 2 の `frontend`・`webauthn-wasm` は未作成で、作る前に利用者へ確かめる。passkey の置き場は `D-2026-12-03-20` の (5)(d) で未決。相手側の部品の版の固定は組込み先の担当（`DPOL-9`・`A-2026-10-16-5`）。
- **サーバー側**: `REQ-18` はブラウザ側の入力欄の話で、サーバー側の検証（`PKEY-47`・`TASK-716` 待ち）とは別。この節もサーバー側の成立を主張しない。

未決（人が決める。Claude は決めない）: 「外部依存」の行が残す選択（`D-2026-12-03-6` で通常の入口になったので決める時期に来ていると読めるが、Claude の読みで決定ではない）、その行の状態の更新（spec repo の変更。利用者の指示待ち）、使う版の固定と流し直し（組込み先・段階 2 の判断）、`PKEY-30` に H2 と H3 のどちらを当てるか（8/8 へ）。

## 16. ブラウザごとの成立の記録のまとめ（7/8、#396。追記）

1〜15 節は書き換えていない。この節は 12〜14 節の記録の転記で、新しい実行はしていない。判定でも「確定」でもなく、`PKEY-30` は検討中のまま（`ACPT-7`）。一覧の形は揃ったが、値があるのは Chrome〔仮想〕だけである。

表 A〔仮想〕（`Evidence::Virtual`。実機・Safari に数えない。N/10 は 9 節で固定した条件に照らした件数）:

| ブラウザ | H1 | H2 | H3 | H4-H2（成功 0 件） | H4-H3（成功 0 件） | H5-A | H5-B | H0（診断） | 出典 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Chrome | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 記録のみ（70 セッションで `isSecureContext`・`isConditionalMediationAvailable()` とも true） | 12 節 |
| Firefox | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 未実行（未検証） | 13 節 |

表 B〔実機〕〔人の操作〕（値の記入は人。手順と空の記録欄は 14 節）:

| ブラウザ | H1〜H5-B と H0 |
| --- | --- |
| Safari | 未実施 |
| 実機のブラウザ | 未実施 |

- 表 A の値を表 B に数えない（`ACPT-7`・`ACPT-8`）。セキュリティキー未所持で使えない組やケース B を作れない組（H4・H5-B）は「未実施」で、合格にも不成立にも数えない（14 節）。
- ブラウザを 1 つの ○/× にまとめない。`PKEY-30` に H2 と H3 のどちらを当てるかが未決（8 節）だからである。H4 は否定の確かめで、「10/10」は成功 0 件の意味。
- 「成立」「不成立」の判定と、成立しないブラウザの扱いは人が行う。

引き継ぐ開示: 9 節・11 節の事前確認の記録が見当たらないまま流した（12・13 節）。サーバー側の検証は `TASK-716` 待ちで主張しない（8 節）。`REQ-18` との関係は 15 節。

8/8（#397）へ渡す未決（人が決める。Claude は決めない）: `PKEY-30` に H2 と H3 のどちらを当てるか、ケース B の作り方の確定、make の入口、Firefox の実行、Safari・実機の実施と記入済みの結果の置き場、実機の回数、15 節の「外部依存」の行の選択。

追記（2026-12-23。#7614）: Firefox 158.0.1 と geckodriver 0.37.1 で流した記録（〔仮想〕）は `docs/records/task-524-csrf-e2e.md` の「Firefox の実行」の節を見る。この節の上の文は記録した時点のもので、書き換えない。
