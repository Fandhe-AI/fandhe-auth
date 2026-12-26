# TASK-321 `state` を開始したブラウザの Cookie に結び付ける記録

RP 向け crate（`fandhe-auth-client`）の `TASK-321` の段ごとの記録。段ごとの節を各 issue が追記する。
判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。文書と試験があることを、満たしたことと読まない（`CG-2`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定の記録にも当たらない。
spec の本文は写さず ID で引く。型・module・関数の名前は仮称で、公開 API ではない。

## 1/6 名前と値の規則（#1175）

根拠の ID: `OCL-49`・`CSRF-49`（どちらも検討中）、`D-2026-10-17-44` の (1)、`SECR-11`、`DPOL-4`・`DPOL-47`。
置き場は `crates/client/src/authorization_start/state_cookie.rs`。

### 読み（Claude の読み・案。決定ではない）

- 名前は `__Host-fandhe-state-` に、`state` の SHA-256 の先頭 9 バイトの base64url（12 文字）を付ける。
  同じ `state` からは同じ名前になり、コールバックで提示された未検証の値からも同じ関数で求める。
- 名前が偶然重なっても、値の照合で拒む側に倒れる前提。安全性は名前の長さに置かない（照合は後の段）。
- 値は `state` から導かず、乱数の口から 16 バイトを新しく引いて小文字の 16 進にする。
- 名前は `state` のダイジェストを含むので、`Debug` は固定の文字列にする。

### この段で行っていないこと

- `CSRF-49` の属性（受け入れ条件の後半）は未達。この段で属性に効くのは `__Host-` の接頭辞だけで、
  `Set-Cookie` の組み立て・有効時間・開始の処理への結線は #1176 で行う。
  組み立てを入れる変更では、`scripts/check-set-cookie.sh` の境界の表の直しと人のレビューが要る。
- `CSRF-49` の発行・消去・属性は、spec では `TASK-538` も持つ。
- 照合と期限（#1177）、再使用の拒否（#1178）、`SameSite` のブラウザの比較（`TASK-538`）。
- この段だけでは、別のブラウザからのコールバックを拒めない。

### 試験〔モック〕

`state_cookie/tests.rs`。名前の形・決定性・`state` ごとの違い、名前と値に `state` が入らないこと、
任意の提示値で形が変わらないこと、値の形と乱数の失敗、`Debug` を偽の口で確かめる。ブラウザは通さない。
SHA-256 と乱数の本番の実装はまだ無い。

### 走査と一覧の変更

- `scripts/secret-expose-list.txt` に `state_tag` の `expose` を 1 行足した。一覧の変更は人の承認が要る。
- `derivation_scan.rs` の D6・D10 の対象ファイル数を 4 から 5 にし、D9 の doc に対象外の 1 行を足した。判定の規則は変えていない。

### 人が確かめる点

| 点 | 判定 |
| --- | --- |
| 接頭辞の文字列（仮の値） | |
| 短い値の長さ 9 バイト（仮の値） | |
| 結び付けの乱数の量 16 バイト（仮の値） | |
| 属性を #1176 に送ったこと | |
| `expose` の一覧の追加 | |

## 2/6 発行と使用後の消去（#1176）

根拠の ID: `OCL-49`・`CSRF-49`（どちらも検討中）、`D-2026-10-17-44` の (1)(2)、`D-2026-12-05-4`、`SECR-11`。
置き場は `state_cookie/set_cookie.rs`、開始の処理（`authorization_start.rs`）、コールバック（`callback.rs`）。

### 読み（Claude の読み・案。決定ではない）

- crate は `Set-Cookie` の値だけを返し、応答に付ける実行は利用側とする。
- 属性は `__Host-` の名前に `Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=<有効時間>`。`Domain` は付けない。`Lax` は仮の値。
- 有効時間は `AuthorizationSettings` の設定値で、既定は 600 秒、受けるのは 1〜600 秒（範囲の外は `StateCookieMaxAge` で拒む）。
  `CSRF-49`・`OCL-49` の 10 分は初期値で短く保つ、という書き方から、600 秒を上限にもするのは厳しい側の読み。
- 開始した値の期限の検査（#1177）は、この設定の値を読み、別の値を置かない。
- 消去値は同じ名前と属性で、値が空、`Max-Age=0`。
- `state` が一致したコールバックは、成否によらず消去値を返す。欠落・不一致では返さない。
- 乱数は `state`・`nonce`・`code_verifier`・結び付けの値の順に引き、1 つでも失敗したら何も返さない。

### 未達

- 受けた Cookie の値の照合と期限の検査（#1177）、同じ `state` の再使用の拒否（#1178）、2 タブの試験（#1179）。
- 開始した値の保存と `SameSite` の 2 構成のブラウザの比較（`TASK-538`）。
- この段だけでは、別のブラウザからのコールバックを拒めない。
- `authorization_start` は、#1177（Cookie の値の照合と期限）と #1178（保存を含む一度だけの使用）が入るまで公開 API にしない。

### 残る危険

- 開始のたびに別名の Cookie が増え、この crate に上限は無い（要求ヘッダの膨らみ・ほかの Cookie の追い出し）。
  開始の経路の回数か、同時に持つ数の扱いは伺う。追跡先は #1982（`TASK-538` の 2/8）。
- `state` の欠落・不一致では消去値を返さない。交換の待ちの途中で `complete` が捨てられたときも消去値は届かない。
  どちらも Cookie が最大 600 秒残る。
- `into_secret` は取り出しの一覧の対象外（名前が `expose`・`reveal` で始まらない）。戻り値は `SecretString` で、広がりはソースの差分で見る。

### 試験〔モック〕

`state_cookie/tests.rs`・`authorization_start/tests.rs`・`callback/tests.rs`。属性の完全一致、開始ごとの違い、
URL と `Debug` に値が出ないこと、消去値を返す区分と返さない区分を偽の口で確かめる。ブラウザは通さない。

### 走査と一覧の変更

- `check-set-cookie.sh` の境界に `set_cookie.rs` を足し、`test-hooks-34.sh` に対照を足した。
- `secret-expose-list.txt` のデータ行は次の 2 行が変わる。一覧の変更は人の承認が要る（様式は `task-515-expose-paths.md` の 4/4）。承認は #7984 の利用者のコメント（`issuecomment-8083690464`。対象のコミット `673616ff`）を正とし、ここには書き写さない。

| 区分 | ファイル・囲む項目（`expose`） | 件数 | 用途と行き先 |
| --- | --- | --- | --- |
| 改名 | `callback.rs` の `fn complete` → `fn complete_matched` | 3 → 3 | `iss` の照合、認可コードの非空の確認、`at_hash` の照合。値は外へ出さない |
| 追加 | `state_cookie/set_cookie.rs` の `StateSetCookieValue` の `fn issue` | 0 → 1 | 外への送信。`Set-Cookie` の値に入れ、秘密値の型のまま利用側へ返す |

- `derivation_scan.rs` の D6・D10 の対象ファイル数を 5 から 6 にし、D7 の型の名前を 3 つ足した。
- 自由文の判定の走査（`crates/core/tests/free_text_judgement_scan.rs`）の型の表に `StateCookieName`（分類 `ID`）を足した。

### 人が確かめる点

一覧の承認と走査の境界の確認は、上のコメント（`issuecomment-8083690464`）を正とする。`TASK-83` の人のレビューには当たらない。

| 点 | 判定 |
| --- | --- |
| `SameSite=Lax`（仮の値） | |
| 有効時間の既定値 600 秒と、受ける範囲 1〜600 秒（600 秒を上限にするのは厳しい側の Claude の読み） | |
| `state` の一致後の拒否でも消去値を返すこと | |
| `state` の欠落・不一致で、Cookie が最大 600 秒残ること | |
| 交換の待ちの途中で捨てられたときに、Cookie が最大 600 秒残ること | |
| 開始のたびに増える Cookie に上限が無いことと、その追跡先 | |
| 走査の境界の表の変更 | |
| `expose` の一覧の変更 | |
| `StateCookieName` の分類 `ID` | |
| 置き場（`crate-web` か `crate-client` か。`D-2026-12-05-5` の (5)(b) で未決） | |

## 3/6 別のブラウザと未開始の `state` の拒否（#1177）

根拠の ID: `OCL-49`・`CSRF-49`（どちらも検討中）、`OCL-55`、`OCL-59` の (a)、`SECR-11`、`DPOL-4`・`DPOL-47`、`HOST-23`。
置き場は `authorization_start.rs`、`authorization_start/callback.rs`、`state_cookie.rs`。
1/6・2/6 の「未達」にある #1177 の項は記録した時点のもので、書き換えない。

### 読み（Claude の読み・案。決定ではない）

- 照合の順は `state` → ブラウザの結び付け → 期限 → `iss` 以降。前の 3 つで落ちたら、交換と ID トークンの検証の口を呼ばない。
- Cookie の値は利用側が解析して `CallbackParams` に必須の引数で渡す。同じ名前の Cookie が 2 つ以上あれば `None` を渡すのは利用側の義務で、型では保証できない。
- 比較は `state`・`nonce` と同じ `digest_eq` を使う。定数時間比較は自作せず、時間差は測っていない。
- 期限は開始の時刻にその設定の Cookie の有効時間を足した UNIX 秒で、`now < 期限` だけを受ける。許容幅は置かない。
- 時計は検証の口の `VerificationClock` の `unix_seconds` を使う。時刻が分からなければ、開始は失敗し、コールバックは拒否する。
- 拒否の区分は `browser_binding_missing`・`browser_binding_mismatch`・`request_expired`。記録にだけ使い、応答・画面に出さない。
- 結び付けが合わないときは消去値を返さない（開始したブラウザと言えないため）。期限切れでは返す。

### 未達

- 同じ `state` の再使用の拒否と、開始した値の保存の口（#1178）。保存に無い `state` の拒否は本番のコードに無く、#1178 で入れる。
- 2 タブの試験（#1179）。保存、`SameSite` の 2 構成のブラウザの比較、Cookie の数の上限（`TASK-538`・#1982）。
- `authorization_start` は #1178 が入るまで公開 API にせず、`PartiallyMatched` をセッションの発行の根拠にしない。

### 残る危険

- `complete` は開始の値を消費する。#1178 で保存を足すときに `state` で引いた時点で消すと、別のブラウザの偽のコールバックで本人の要求が使えなくなる。結び付けを確かめてから原子的に消費する順が要る。
- 期限は壁時計の時刻なので、時計が大きく戻ると、その分だけ延びる。

### 試験〔モック〕

`callback/tests/browser_binding.rs` と、`authorization_start/tests.rs`・`state_cookie/tests.rs`・`callback/tests.rs` の追加。
別のブラウザ、未開始の `state`、`state` で引く形、期限の境界、時刻が分からない場合、照合の順を偽の口で確かめる。
ブラウザは通さない。通っても `OCL-49` を満たしたことにならない（`ACPT-7`・`CG-2`）。
`derivation_scan.rs` の D8 の表に `.browser_binding.matches(` を足した。`secret-expose-list.txt` は変えていない。
自由文の判定の走査（`free_text_judgement_scan.rs`）の型の表に `VerificationClock`（文字列を運ばない port）を足した。走査の規則は変えていない。

### 人が確かめる点

| 点 | 判定 |
| --- | --- |
| 拒否の区分の名前と、結び付けを欠落と不一致の 2 つに分けたこと | |
| 期限ちょうどを拒否し、許容幅を置かないこと | |
| 時計が大きく戻ると期限がその分延びること | |
| 結び付けの欠落・不一致で Cookie を消さないこと | |
| `VerificationClock` を走査で port（文字列を運ばない）に分類したこと | |

## 4/6 同じ `state` の再使用の拒否（#1178）

根拠の ID: `OCL-49`・`CSRF-49`（どちらも検討中）、`OCL-59` の (a)、`OCL-55`、`SECR-10`・`SECR-11`・`SECR-29`・`SECR-30`、`HOST-23`、`LIB-16`、`DPOL-4`・`DPOL-47`。
置き場は `authorization_start/pending_store.rs`、`authorization_start.rs`、`authorization_start/callback.rs`。
3/6 の「未達」にある #1178 の項は記録した時点のもので、書き換えない。

### 読み（Claude の読み・案。決定ではない）

- 入口 `complete_callback` の順は、`state` の有無 → 保存を読む（状態は変えない） → 結び付けの照合 → 時刻の検査 → 原子的に 1 回の消費 → 照合（`iss` 以降）。
- 結び付けが合わないコールバックは消費しない。時刻の外も消費しない。一度だけの使用は消費の段だけで決まる。
- 保存の鍵は `state` の SHA-256 の全体の base64url で、`state` そのものは鍵にしない。
- 開始の入口は `begin`。保存できたときだけ URL と Cookie を返し、鍵が重なるか保存に失敗したら何も返さない。`start` と `complete` は非公開にした。
- 開始の時刻も保存し、`now < 開始の時刻` を拒む。許容幅は置かない。
- 拒否の区分に `state_not_found`・`state_already_used`・`state_store_unavailable`・`request_not_yet_started` を足した。記録にだけ使う。
- 消去値は、結び付けが一致した後の拒否（時刻の外・消費の負け・消費の失敗）で返し、それより前の拒否では返さない。
- 消費の口の失敗は、成否が分からないので成功と読まず、再試行も交換もしない。開始からやり直す。

### 未達

- 保存の本番の実装と永続化の形。開始した値は外から直列化できず、プロセスをまたぐ保存はまだ作れない。`code_verifier` などの保存時の扱いも決めていない（`TASK-538`。公開の口は #7877）。
- 2 タブの試験（#1179）、`SameSite` の 2 構成の比較と Cookie の数の上限（`TASK-538`・#1982）、公開 API と記録の受け手への結線（#7877）。
- `authorization_start` は公開しないままで、`PartiallyMatched` をセッションの発行の根拠にしない。`OCL-49` を満たしたとは書かない。

### 残る危険

- `state` を知る第三者が本人のブラウザを偽のコールバックへ遷移させると、Cookie が付くので消費されうる。
- 消費の後の `iss` の不一致・交換の失敗・途中の取り消しでも、開始からやり直しになる。
- 原子性は口の契約で、型では保証できない。試験のプロセス内のロックは、プロセスをまたぐ原子性の証拠にならない。
- 複数台で時計がずれると、開始直後の正しいコールバックを拒むことがある。時計が開始より後の範囲で戻った分だけ、期限は延びる。
- 保存の行の数に、この crate は上限を置かない。

### 試験〔モック〕

`callback/tests/state_reuse.rs`・`pending_store/tests.rs`・`authorization_start/tests.rs`。2 回目の拒否、保存に無い `state`、
別のブラウザでは消費しないこと、時刻の境界、同時の 2 件と 8 件、消費の後の失敗、口の失敗、別の行を返す保存を偽の口で確かめる。
手元の変異（コミットしない）で、結び付けより先に消費する形と、消費済みでも値を返す形のそれぞれで試験が落ちることを確かめた。

### 走査と一覧の変更

- `scripts/secret-expose-list.txt` に `request_values.rs` の `fn state_store_key` の `expose`（1 件。鍵の導出のハッシュの入力で、値は外へ出さない）を足した。`fn start` は件数は同じで中身が変わる。一覧の変更は人の承認が要り、この記録の時点で承認は得ていない。
- `derivation_scan.rs` の D6・D10 の対象ファイル数を 6 から 7 にし、D7 の型の名前を 3 つ、D8 の呼び出しに `.consume_once(` を足した。
- 自由文の判定の走査の表に `PendingAuthorizationStore`（port の trait）を足した。走査の規則は変えていない。

### 人が確かめる点

| 点 | 判定 |
| --- | --- |
| 照合と消費の順、拒否の区分の名前 | |
| 許容幅なしで `now < 開始の時刻` を拒むこと | |
| 複数台の時計のずれの許容 | |
| 結び付けの一致の後の拒否で消去値を返すこと | |
| 消費の口の失敗で開始からやり直しになること | |
| `CallbackGuard`・`BrowserBindingValue` に `Clone` を足したこと | |
| `expose` の一覧の変更 | |
| `PendingAuthorizationStore` を走査で port に分類したこと | |

