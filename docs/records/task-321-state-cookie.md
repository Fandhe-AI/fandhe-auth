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
- 属性は `__Host-` の名前に `Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`。`Domain` は付けない。`Lax` は仮の値。
- 消去値は同じ名前と属性で、値が空、`Max-Age=0`。
- `state` が一致したコールバックは、成否によらず消去値を返す。欠落・不一致では返さない。
- 乱数は `state`・`nonce`・`code_verifier`・結び付けの値の順に引き、1 つでも失敗したら何も返さない。

### 未達

- 受けた Cookie の値の照合と期限の検査（#1177）、同じ `state` の再使用の拒否（#1178）、2 タブの試験（#1179）。
- 開始した値の保存と `SameSite` の 2 構成のブラウザの比較（`TASK-538`）。
- この段だけでは、別のブラウザからのコールバックを拒めない。

### 試験〔モック〕

`state_cookie/tests.rs`・`authorization_start/tests.rs`・`callback/tests.rs`。属性の完全一致、開始ごとの違い、
URL と `Debug` に値が出ないこと、消去値を返す区分と返さない区分を偽の口で確かめる。ブラウザは通さない。

### 走査と一覧の変更

- `check-set-cookie.sh` の境界に `set_cookie.rs` を足し、`test-hooks-34.sh` に対照を足した。
- `secret-expose-list.txt` のデータ行は次の 2 行が変わる。一覧の変更は人の承認が要り、この変更は未承認（承認の様式は `task-515-expose-paths.md` の 4/4）。

| 区分 | ファイル・囲む項目（`expose`） | 件数 | 用途と行き先 |
| --- | --- | --- | --- |
| 改名 | `callback.rs` の `fn complete` → `fn complete_matched` | 3 → 3 | `iss` の照合、認可コードの非空の確認、`at_hash` の照合。値は外へ出さない |
| 追加 | `state_cookie/set_cookie.rs` の `StateSetCookieValue` の `fn issue` | 0 → 1 | 外への送信。`Set-Cookie` の値に入れ、秘密値の型のまま利用側へ返す |

- `derivation_scan.rs` の D6・D10 の対象ファイル数を 5 から 6 にし、D7 の型の名前を 3 つ足した。
- 自由文の判定の走査（`crates/core/tests/free_text_judgement_scan.rs`）の型の表に `StateCookieName`（分類 `ID`）を足した。

### 人が確かめる点

| 点 | 判定 |
| --- | --- |
| `SameSite=Lax`（仮の値） | |
| 有効時間 600 秒を固定にしたこと（設定の口は置かない） | |
| `state` の一致後の拒否でも消去値を返すこと | |
| 走査の境界の表の変更 | |
| `expose` の一覧の変更 | |
| `StateCookieName` の分類 `ID` | |
| 置き場（`crate-web` か `crate-client` か。`D-2026-12-05-5` の (5)(b) で未決） | |
