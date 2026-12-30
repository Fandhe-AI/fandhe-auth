# TASK-739 の記録（認可要求の URL の照合。#7788 の最初の部分）

判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。この記録は行の要求値・ステータスを変えない。spec の本文は写さず ID で引く。
下の照合の規則と上限の値は、2026-12-28 の利用者の一括の答えで決まった（spec への記録は未了）。名前と口の形は人の確認待ち。決定に無い細部（完全一致を見る順序、拒否の理由の分類など）は Claude の案。`PLG-5`〜`PLG-7` を満たしたとは扱わない。

## 足したもの

根拠は `D-2026-12-27-1` の (3)(g)(c)（Plugin が作った URL は本体が照合し、合わなければ開始を拒否する）と `D-2026-12-24-7` の (3)(d)（URL は秘密値の型で持ち、ログや `Debug` に出さない）。

`crates/core/src/external_login/authorization_url.rs`（crate 内だけ。公開 API は足していない）:

- `check_authorization_url(url: &SecretString, expected: &ExpectedAuthorizationRequest<'_>) -> Result<VerifiedAuthorizationUrl, AuthorizationUrlRejected>`
- `ExpectedAuthorizationRequest::new(authorization_endpoint, client_id, redirect_uri, outcome: &BeginOutcome)`: 欄は非公開で、作る関数はこれ 1 つ。`state`（`StateToken`）・`nonce`（`IssuedNonce`）・`code_challenge` は同じ開始の結果から取るので、取り違えはコンパイルで止まる。方式による `nonce` の有無も開始の結果に従う。
- `VerifiedAuthorizationUrl`: 作れるのは照合の関数だけ。渡された URL を `SecretString` のまま複製して持ち、`into_secret` で取り出す。`Debug` は固定の文字列で、`Clone`・`Display` は無い。
- `AuthorizationUrlRejected`: 誤りは 1 種類。理由は crate 内の列挙 `AuthorizationUrlRejectReason` で、値を運ばない。

結線（#7788）では、`new` の呼び出し元を `ValidConnection` と `BeginOutcome` から組む 1 箇所に限る。組む関数は今回作っていない。`ValidConnection` が `redirect_uri` を持たず、OIDC の接続の設定は認可の宛先も持たないためである。

秘密値の取り出しは、既存の口（`SecretString`・`StateToken`・`IssuedNonce` の `expose()`）を各場所で直接呼ぶ。平文を返すこの module の関数（`Component::expose`・`expose_value`）も `expose` で始まる名前にし、呼び出しが全部 `scripts/secret-expose-list.txt` に数えられるようにした（承認は利用者本人が PR のコメントで行う）。呼び出しを足す・用途を変えるときは、利用者本人の承認を取り直す。まとめ役の関数を 1 つ置く形は、呼び出しが増えても一覧に出ないのでやめた。

用途はどれも照合（比較と形の検査）。行き先はこの module の中と、`external_login/pkce.rs` の照合（`check_authorization_pkce`。渡すのは `code_challenge` と `code_challenge_method` の組だけ）で、誤り・`Debug`・`check_authorization_url` の戻り値へは平文で出ない。

| 一覧の行（項目・名前・件数） | 通す値 | 行き先 |
| --- | --- | --- |
| `fn check_authorization_url`・`expose`・5 | `state`（`StateToken::expose`）、`nonce`（`IssuedNonce::expose`。新しい用途）、URL 全体（`SecretString::expose`）、PKCE へ渡す名前と値（`Component::expose` 2 回） | 値の比較、URL の形の検査と分解、`pkce.rs` の照合 |
| `fn check_authorization_url`・`expose_value`・4 | 必須の 4 項目以外も含む引数の値（完全一致の繰り返し・`nonce` の 2 経路・`response_mode`） | 値の比較 |
| `fn decode_component`・`expose`・1 | 復号した写し | 制御文字の検査 |
| `fn parse_query`・`expose`・1 | 引数の名前 | 名前の形・重複・似せた名前・拒否の表の検査 |
| `fn parse_query`・`expose_value`・1 | 同じ名前の既出の値 | 有無を見るだけ |
| `fn expose_value`・`expose`・2 | 引数の名前と値 | 名前の比較と、値の借用の返却（呼び出し元は上の行） |
| `impl Component<'_> / fn expose`・`expose`・1 | 復号した写し（`SecretString::expose`） | 借用を呼び出し元へ返す |

件数はソースの呼び出しの数で、繰り返しの中の実行回数ではない。`IssuedNonce::as_secret` と `StateToken` の欄の直接の読みは使わない。

## 照合の規則

- 期待値: 登録の宛先の形が悪い、または `client_id`・`redirect_uri`・`state`・`nonce` が空なら拒否する。
- URL 全体: 8192 バイトまで。ASCII の可視文字のうち URL に使える文字だけ（`url_syntax::char_ok`。空白・制御文字・`\`・非 ASCII・`"<>^{|}` とバッククォートを拒否）。`#` は空でも拒否。
- 宛先: 最初の `?` より前が登録値とバイト列で完全一致。登録値は `https://` で、ホストとポートが `url_syntax` の `host_ok`・`port_ok` を通り、クエリ・フラグメントが無く、`%` の形が正しい。userinfo・空のホストは `host_ok`・`port_ok` で落ちる。IPv6 リテラルと末尾のドットのホストは受けない。
- クエリ: 生の `;` は拒否（`%3B` は値の文字として通す）。要素は 64 個まで。`+` は空白。壊れた `%`・UTF-8 でない・制御文字は拒否。
- 名前: 復号後に `[A-Za-z0-9_.-]` の 1 文字以上だけ（空の名前は `&&`・末尾の `&` を含めて拒否）。同じ名前の 2 回目は知らない項目でも拒否。`.`・`-` を `_` にして小文字にした形が照合・拒否の名前になるのに、その名前そのものでないものは拒否。
- 値の完全一致（ちょうど 1 つ）: `response_type`=`code`・`client_id`・`redirect_uri`・`state`・`code_challenge`・`code_challenge_method`=`S256`。後の 2 つは `pkce::check_authorization_pkce` を使う。
- `nonce`: 開始の結果に `nonce` があれば（OIDC）必須で完全一致、無ければ（OAuth 2.0）あれば拒否。
- 拒否する名前（定数の表 1 つ）: `request`・`request_uri`・`code_verifier`・`client_secret`・`login_hint`・`id_token_hint`・`client_assertion`・`client_assertion_type`・`access_token`・`refresh_token`・`id_token`・`code`・`registration`・`authorization_details`。
- `response_mode` は無いか `query`・`form_post`。ほかの知らない項目（`scope` を含む）は通す。
- 値の比較は `subtle` の `ct_eq`。`code_challenge` は公開して送る値で、既存の部品の `==` のまま。
- 緩める引数・設定・feature は置かない。

追記（2026-12-30。上の文は記録した時点のもの）: `scope` は通さず照らす。無いもの・接続の `allowed_scopes` に無い値を含むもの・OIDC で `openid` の無いものは拒否する（`t743-sealed-flow.md`）。

OAuth 2.0 の `nonce` を拒否にした理由: 本体は OAuth で `nonce` を発行せず、入っていても照合する相手が無い。通す形に緩めるのは後から追加で足せる。

上限の値の根拠: 8192 は web サーバーの要求行の既定の上限として一般に使われる大きさ、64 は標準の引数（十数個）に提供元固有の引数を足しても届かない数。どちらも spec に値は無く、この作業で外部の資料は開いていない。

## 走査の表に足した行（分類は Claude の案で、人の確認待ち）

`crates/core/tests/free_text_judgement_scan.rs`: `CARRIER_CLASSES` に `ExpectedAuthorizationRequest`（`SECRET`）の 1 行。検査の規則は変えていない。

秘密値を持つ型の一覧は `docs/rules/secret-values/type-list-authz-url.md` に置いた（`type-list.md` を 30 KB 以内に保つため）。

## 変異の結果

検査を 1 つずつ外し（または緩め）、`authorization_url_tests` が落ちることを確かめた。53 個すべてで 1 件以上の試験が落ち、何も外さないときは 21 件が通った。元に戻した後、`cmp` でファイルの一致を確かめた。
流したのは、PKCE の照合に渡す組を 2 つに絞る前で、取り出しを場所ごとの呼び出しに直す前の版。その後の版では流し直していない。

- 手順: 各検査を環境変数で切り替える一時的な版を 1 回だけビルドし、53 個を順に流した（一時的な版は残していない）。
- 対象: `;`、名前の文字（検査全体・空・字種）、正規化（`.`・`-`・小文字・照合全体）、足した拒否の名前 8 個、ホスト・ポート・角括弧、期待値の 4 条件、宛先の形の 3 条件、長さの上限（両側）、要素数の上限、使える文字、`#`、宛先の完全一致、`+`、制御文字、重複、拒否の表、元の拒否の名前 6 個、値の照合 4 項目、値の比較、`nonce` の 2 経路、`response_mode`、PKCE の照合、2 つの `Debug`。
- 確かめていないこと: 復号の失敗（壊れた `%`・UTF-8 でない）の分岐は `?` による戻りなので、外す変異を作っていない（試験はある）。

## 受け手の読み違いへの扱い

| 読み違い | 扱い |
| --- | --- |
| `;` を区切りにする | 生の `;` を拒否する。復号後の値の `;` は通すので、復号してから区切る受け手には当たらない |
| 名前の前後の空白を除く | 復号後の名前に空白を許さないので通らない |
| 非 ASCII の大文字小文字をそろえる | 名前を ASCII の 4 種の文字に限るので通らない |
| `.`・`-`・`[]` を読み替える | `[]` は使えない文字で拒否し、`.`・`-` は照合・拒否の名前に似る形を拒否する |

残るもの: 値の側の読み違い（値の前後の空白を除く・値を二重に復号する等）と、上の表に無い名前の読み替えは防いでいない。

## 残り・限界

- 開始の処理への結線は無い（`dead_code` の `expect` に #7788）。
- 結線での残り: `scope` を接続の設定と照らすこと、再認証の要求の検査（`prompt`・`max_age`・`acr_values`）を必ず通すこと（#7171）。
- `new` の宛先・`client_id`・`redirect_uri` は同じ `&str` で、取り違えは型で止まらない（取り違えた値は URL との照合で食い違えば拒否になる）。
- 消去: 復号した写しは `SecretString` で持ち、破棄のときに消える（`SECR-22` の最善努力）。復号の途中で失敗した要素（壊れた `%`・UTF-8 でない）の作業領域は消去しない。URL の形の検査が借りる値は写しを作らない。
- 空の `nonce` は型が 16 バイトから作るので試験で作れず、空の拒否は `state` の側だけを試験で確かめた。
- 接続の登録の検査（`oauth_connection_check` など）の宛先の規則と、この関数の宛先の形の規則はそろえていない。登録を通った宛先がここで拒否されうる。
- 2026-12-28 の追記（#7788）: 宛先の形の自前の検査は、条件が同じ `url_syntax::https_endpoint_ok` に寄せ、接続の登録の検査と 1 本にした。
- 2026-12-28 追記（#7788。上の「開始の処理への結線は無い」は記録した時点のもの）: crate 内の開始の処理への結線は `t739-start-wiring.md`。
