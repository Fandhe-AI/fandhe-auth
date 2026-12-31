# TASK-538 `state` の Cookie の `SameSite` の 2 構成をブラウザに流した結果（#1986。2026-12-31）

`CSRF-49`・`OCL-49`（どちらも検討中）の比較の記録。結果は〔仮想〕（http の loopback、試験用の受付）で、https・実機・Safari には言えない。
`client` の開始・照合のコードはブラウザで動いていない。採否・値の確定・判定は人が行う（`ACPT-7`・`D-2026-12-31-1` の (3)(a)）。
試験があることを、満たしたことと読まない（`CG-2`）。

## 先に読むこと

- Chrome は 2 構成 × 8 場面を 3 回流し、3 回とも `invalid_runs: 0` で、件数は 3 回で同じだった。
- **Firefox は、結果に使える実行が無い。** 戻りの要求の `Sec-Fetch-Site` が `none` で、試験の有効の条件（`cross-site`）を満たさない。
  受け入れ条件の「両ブラウザ 10 回ずつ」は Firefox の分が満たせていない。
- `none` は受付の応答の `Referrer-Policy: no-referrer` に従って出ることを実験で確かめた。仕様上の正しい値とは確かめられないため、
  有効の条件も受付の `Referrer-Policy` も変えていない。Firefox の残りは #8323 で追う（利用者の 2026-12-31 の「推奨で進める」指示で
  推奨を採ったもので、この点への個別の答えではない。利用者の確認待ち）。

## 版と照合

| 対象 | 版 | 照合 |
| --- | --- | --- |
| Chrome | Chromium 159.0.8154.112（snap）・ChromeDriver 159.0.8154.112 | ホストに入っているもの（配布物の照合はしていない） |
| Firefox | 158.0.1（linux-x86_64） | Mozilla の release の `SHA256SUMS` の値と一致（`sha256:dce45470139242cf294eb6ada3d192a9bb334696842b02b71ade448a139eb41a`）。`SHA256SUMS.asc` の署名は確かめていない |
| geckodriver | 0.37.1（linux64） | GitHub の release の配布物。`task-524-csrf-e2e.md` の前例の digest と一致（`sha256:e815130ea95983e162ae91843b48d3a3ce991735635fce83a647afde21e09f7e`） |
| Rust のイメージ | `rust:1.100.0` | `sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254`（前例と同じ） |
| Rust | rustc 1.100.0（ホスト・コンテナとも） | — |

## コード・コマンド・環境

コミット `867626c0cc6ad8e07291fef4d0e563cf717fed8a` に、記録の出力を足す未コミットの差分を当てて流した（`tests/same_site_host.rs`・
`tests/support/same_site_host.rs`・`tests/support/same_site_record.rs`）。足したのは、戻りの要求の `Sec-Fetch-*` の分類の件数と、
認証側の役が受けた要求の回数の出力、その試験。**有効の条件（`is_valid`）は変えていない。** 製品のコード・CSP・Gate も変えていない。

流したコードと、この記録と一緒にコミットしたコードの照合:

- Chrome の 3 回: 3 ファイルの最後の更新が 1 回目の開始より前で、その内容のままコミットした（`b15d3b958`。blob は
  `same_site_host.rs`（受付）`7496dd14e`、`same_site_record.rs` `60033205b`、`same_site_host.rs`（試験）`2db7afb0c`）。
- Firefox の値の測定: それより前に流した。コミットしたものとの差は、分類の列挙子の改名（`SameSite` → `SameSiteOnly`）、整形、
  受付の試験の追加で、測定の後のコードでは流し直していない。
- 流した後に、受付の試験（`tests/same_site_host.rs`）だけをさらに足した。受付と記録の 2 ファイルは変えていない。

Chrome（ホスト）。同じコマンドを 3 回。

```bash
env -u CARGO_PROFILE_DEV_DEBUG -u CARGO_PROFILE_TEST_DEBUG -u CARGO_INCREMENTAL \
  cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test chrome_state_cookie_same_site -- --ignored --test-threads=1 --show-output
```

Firefox の値の測定（使い捨てのコンテナの中）。構成ごとに、末尾に `state_cookie_same_site_lax`・`state_cookie_same_site_strict` を付けて 1 回ずつ。

```bash
cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test firefox_state_cookie_same_site -- --ignored --test-threads=1 --show-output
```

- 環境変数: `CARGO_TARGET_DIR` のほかは既定（`CARGO_` で始まる変数はほかに未設定）。`--jobs 2` はコマンドの引数。
- `CARGO_TARGET_DIR` は出力先を分けるためだけに変えた（`docs/harness/e2e-usage.md` の用途）。この実行は、前例
  （`task-524-csrf-e2e.md` の「人に伺ったこと」。答えそのものは #7614 の実行についてのもの）と同じ扱いで記録に数える。この扱いは、
  利用者の 2026-12-31 の「推奨で進める」指示で推奨を採ったもので、この点への個別の答えではない（利用者の確認待ち）。
- ホスト: Linux 7.0.0-48-generic、10 コア。ほかの作業のビルドと PostgreSQL の試験が同時に動いていた（load average は約 12〜22）。
- コンテナ: `--init --rm`、CPU 3、メモリ 8 GiB、共有メモリ 2 GiB、root でない利用者、ポートの公開なし、`--privileged`・追加の権限・
  `--security-opt` なし。作業ツリーは読み取り専用。足した環境変数は `CARGO_TARGET_DIR` だけ（ほかはイメージの値）。
  ビルドの出力先は `/tmp` の外。ブラウザと geckodriver は `PATH` の通る場所に置いた。
- コンテナの中では `firefox --version` で `Sandbox: CanCreateUserNamespace() clone() failure: EPERM` が出た（前例と同じ）。
  検証を外す引数・pref・feature は足していない。

## 場面の読み方

- 戻り: 認可の開始の後、認証側の役（`127.0.0.1`）から RP の役（`localhost`）の `/callback` へ戻る。
  - 画面あり: 認証側がページを出し、リンクの操作の後に 303 で戻る。
  - 303 が続く: 認証側が画面を出さず、開始から戻りまで 303 が続く。
  - 成功／後の拒否: `/callback` の応答が 200／403。どちらも Cookie が付いて `state` が合えば消去の行を付ける。
- 開始: Cookie を 1 つ保存した状態で、次の開始の要求に Cookie が付くかを見る。開始の側は同一 origin／別サイト × `GET`／`POST`。
  別サイトの `POST` は Gate が拒む（403）場面で、Cookie が送られたかはその要求で数える。

## Chrome の結果（3 回とも同じ。`invalid_runs: 0`・`completed: true`・終了コード 0）

数は「Cookie が付いた回数／10」。

| 場面 | Lax: 付いた | Lax: 応答の後 | Strict: 付いた | Strict: 応答の後 |
| --- | --- | --- | --- | --- |
| 戻り・画面あり・成功 | 10/10 | 消えた 10、残った 0 | 0/10 | 消去を送らず、残った |
| 戻り・画面あり・後の拒否 | 10/10 | 消えた 10、残った 0 | 0/10 | 消去を送らず、残った |
| 戻り・303 が続く・成功 | 10/10 | 消えた 10、残った 0 | 10/10 | 消えた 10、残った 0 |
| 戻り・303 が続く・後の拒否 | 10/10 | 消えた 10、残った 0 | 10/10 | 消えた 10、残った 0 |
| 開始・同一 origin・`GET` | 10/10 | 保存あり 10 | 10/10 | 保存あり 10 |
| 開始・同一 origin・`POST`（Gate 通過 10） | 10/10 | 保存あり 10 | 10/10 | 保存あり 10 |
| 開始・別サイト・`GET` | 10/10 | 保存あり 10 | 0/10 | 保存あり 10 |
| 開始・別サイト・`POST`（Gate 拒否 10） | 0/10 | 保存あり 10 | 0/10 | 保存あり 10 |

「消去を送らず、残った」は、記録の行では `clear_sent=0`・`removal_not_applicable=10`。残ったことは、件数の欄ではなく、
`invalid_runs: 0` の条件（消去を送っていない回は、後の確認の要求に Cookie が付くこと）から読んだ。

戻りの要求は、2 構成の 4 場面すべてで `Sec-Fetch-Site: cross-site` 10、`Mode: navigate` 10、`Dest: document` 10、`User: ?1` 10。
認証側の役は、各回 `/authorize` を 1 回受けて戻りを 1 回返した（画面ありは `/continue` も 1 回）。

## Firefox で測った戻りの要求の値

2 構成の 4 場面（計 8 行）がすべて同じだった（各 10 回）。終了コード 101、`completed: true`、`invalid_runs: 40`（戻りの 4 場面が各 10）。

| ヘッダ | `cross-site` 等の分類ごとの件数 |
| --- | --- |
| `Sec-Fetch-Site` | `none` 10（`cross-site`・`same-site`・`same-origin`・無し・不明は 0） |
| `Sec-Fetch-Mode` | `navigate` 10（無し・ほかは 0） |
| `Sec-Fetch-Dest` | `document` 10（無し・ほかは 0） |
| `Sec-Fetch-User` | `?1` 10（無し・ほかは 0） |
| 認証側の役 | `/authorize` 1 回 10、戻りを返した 1 回 10（画面ありは `/continue` 1 回も 10） |

## `none` になる原因

### 仕様

[Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/)（W3C Working Draft、2026-09-21）の 2.3 節では、`none` は利用者が
アドレス欄やブックマークのように直接起こした移動の値で、それ以外は URL の列をたどって決める。リンクから始まった移動は、途中に
`127.0.0.1` を含むため `cross-site` になる（4.1 節は 303 の連鎖の扱い、4.3 節はリンクを利用者の直接の操作に数えない扱い）。
`Referrer-Policy` で値を変える記述は、読んだ 2.3・4.1・4.3 節には無い。
[MDN の Sec-Fetch-Site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site) も `none` を利用者が起こした操作と説明する。

### Firefox の実装（読み）

[Firefox 158.0.1 の `dom/security/SecFetch.cpp`](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_158_0_1_RELEASE/dom/security/SecFetch.cpp)
の `IsUserTriggeredForSecFetchSite` は、利用者の操作がある文書の移動で、元の Referrer（`OriginalReferrer`）が無いと `none` にする。
同じ関数の `window.open()` と `noreferrer` の形は [Bug 1984940](https://bugzilla.mozilla.org/show_bug.cgi?id=1984940) で直されている。
303 と `no-referrer` で `OriginalReferrer` が無くなる経路は、コードを追って確かめていない。件名の検索では、この形の不具合の報告は見つけていない。

### 実験（原因の切り分け。各 2 回の診断で、結果には使わない）

作業ツリーの写しで、受付の `Referrer-Policy` と回数だけを変えて流した（作業ツリーは変えていない）。2 構成とも同じ分類になった。

| 受付の `no-referrer` | 戻り・画面あり | 戻り・303 が続く | `invalid_runs` |
| --- | --- | --- | --- |
| 全ての役に付ける（今の受付。10 回の測定） | `none` | `none` | 40 |
| 認証側の役だけ外す | `cross-site` | `none` | 構成ごとに 4 |
| 全ての役で外す | `cross-site` | `cross-site` | 0 |

303 が続く形では、開始のリンクを持つ RP の役のページの `no-referrer` も効く。

## 直し方（この差分では変えない。#8323 で追う）

- 受付の `Referrer-Policy` を変える: 有効の条件は変えずに `cross-site` になる。ただし、認証側や RP のページが `no-referrer` を付ける場合の
  Firefox の挙動は測らなくなる。試験用のページの安全のヘッダを変える判断も要る。
- Firefox の `none` を想定に足す: 仕様で正しい値と確かめられていないため、行っていない。
- 認証側の役が 1 回だけ受けて戻りを返したことを有効の条件に足す案と、壊した形が無効になる試験は、条件を変えないため入れていない
  （回数の出力と、その数え方の試験だけを足した）。

## 参考: 結果に使わない実行

### Firefox の件数（`invalid_runs` が 0 でないため使わない）

| 場面 | Lax: 付いた | Strict: 付いた |
| --- | --- | --- |
| 戻り 4 場面 | 各 10/10（消えた 10） | 各 0/10（消去を送らず） |
| 開始・同一 origin・`GET`／`POST` | 各 10/10 | 各 10/10 |
| 開始・別サイト・`GET` | 10/10 | 0/10 |
| 開始・別サイト・`POST` | 0/10 | 0/10 |

303 が続く戻りの `Strict` の件数は、上の Chrome の件数（10/10）と違う。全ての役で `no-referrer` を外した診断でも 0/2 だった。
どちらも結果に使わない実行なので、ブラウザの差の結論にはしない（#8323 の有効な実行で確かめる）。

### 先に流した実行（記録の出力を足す前のコミットのまま）

- Chrome 3 回: 上の 3 つの `CARGO_` の環境変数が既定と違う環境の実行。件数は上の Chrome の表と同じだった。
- Firefox: 次のとおり（コンテナの中。`--jobs` なし）。

| 実行 | 終了コード | `completed` | `invalid_runs` | 出た種類 |
| --- | --- | --- | --- | --- |
| 1 回目 Lax・Strict（1 コマンド） | 101 | true | 各 40 | 戻りの 4 場面が各 10 |
| 2 回目 Lax | 101 | false | 80 | ドライバの停止の失敗（`StopFailed`）1 件。戻りの 4 場面目の途中で止まり、開始の 4 場面は未実施 |
| 2 回目 Strict、3 回目 Lax・Strict | 101 | true | 各 40 | 戻りの 4 場面が各 10 |

`StopFailed` は Firefox の構成ごとの実行 8 回（測定の 2 回を含む）で 1 件。原因は未確認。ドライバの起動の失敗は出力に現れなかったが、
試験は起動を合わせて 3 回まで黙って試し直すので、起きたかは分からない。

## `CSRF-49` の (b) の採り方に並べると

(b) の期待は、要約すると、コールバックの `GET` で Cookie が付く `SameSite` の値だけを採る（付かなければ `Lax`）というものである。
次は Chrome の〔仮想〕の事実だけで、値の確定は人が行う。

| 戻りの形（Chrome） | Lax | Strict |
| --- | --- | --- |
| 認証側が画面を出してから 303 | 付いた（20/20 が 3 回） | 付かなかった（0/20 が 3 回） |
| 303 が続く | 付いた（20/20 が 3 回） | 付いた（20/20 が 3 回） |

Firefox の分は、使える実行が無いため並べない（未確定）。

この採り方を Chrome の分だけに当てると、2 つの戻りの形の両方で付いたのは `Lax` だけで、案は `Lax` になる（Claude の案で、決定ではない）。
Firefox の分が無いため、値の確定にも、`Strict` を公開の設定に出すかの判断にも使わない。

## 残る形と未実施

| 項目 | 状態 |
| --- | --- |
| Firefox の有効な結果（2 構成 × 8 場面 × 各 10 回） | 流したが、有効な実行が無い（#8323） |
| 認証側の form の `POST` から直接 303 で戻る | 未実施（試験に場面が無い） |
| 戻りの応答が 303 のときの消去 | 未実施（受付の戻りの応答は 200 と 403 だけ） |
| 開始で古い Cookie を複数消去しながら発行する応答 | 未実施（受付は `client` のコードを通らず、場面が無い） |
| 7 個の上限・1 回の開始で消す上限 | 未実施（受付は模さない） |
| `client` の開始・照合のコードをブラウザで動かす | 未実施 |
| https・実機・Safari | 未実施 |
