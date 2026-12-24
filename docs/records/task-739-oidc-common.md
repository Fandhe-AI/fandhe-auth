# TASK-739 の記録（OIDC の共通部品）

判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。この記録は行の要求値・ステータスを変えない。spec の本文は写さず ID で引く。
名前・置き場は全て〔提案〕。

## 6/10（#5716）: `code_challenge` の計算と、ID トークンの検証の入口

### 足したもの

| ファイル（`crates/plugin-oidc/src/`） | 内容 |
|---|---|
| `pkce.rs` | `code_verifier` から `S256` の `code_challenge` を計算する。SHA-256 は口 `Sha256Port` で受け、本番の実装は置かない。方式は S256 だけで、`plain` を表す型・引数・feature は置かない（`PLG-6`・`PLG-26`） |
| `id_token_verify.rs` | 鍵の保持（`jwks/cache.rs`）・署名・`iss`・`aud`・`azp`・`exp`・`iat`/`nbf` を順に呼ぶ 1 本の非同期関数 |

どちらも crate 内だけで、呼ぶ本番コードはまだ無い。公開 API は足していない。

### 呼び出しの順と時刻

1. `issuer`・`client_id` の接続 ID を、鍵の保持の接続 ID と照合する
2. `requested_kid`（`alg` の不一致・壊れた形はここで拒否）
3. 鍵の取得（保持があれば送信しない）
4. 署名 → `iss` → `aud` → `azp`
5. 時刻を 1 回読み、同じ値を `exp` と `iat`/`nbf` に渡す

- 1・2 の拒否では鍵を取得しない。
- 時刻は `Fn() -> i64`（UTC ミリ秒）で受ける。core の `Clock` の公開の形は #5234 で人の判断待ち。
- 使える鍵の一覧が無い間の取得の扱いは 5/10 のまま変えていない（`D-2026-12-24-2` の (3)）。

### `HAPR-9` の走査の表に足した行（分類は Claude の案で、人の確認待ち）

`crates/core/tests/free_text_judgement_scan.rs` は、`verify_id_token` の引数から届く型が表に無いと失敗する。次の 4 行を足した。走査の規則は変えていない。

| 表 | 型 | 分類 |
|---|---|---|
| `EXTERNAL` | `JwksFetch` | 文字列を運ばない（port の trait） |
| `EXTERNAL` | `AtomicU64`・`Waker` | 文字列を運ばない（std の型） |
| `CARRIER_CLASSES` | `HeldKeys` | `PUBLIC`（取得した公開鍵の `kid` の一覧） |

### 保持の 10 分・間隔の 30 秒（案。決定ではない）

- Claude の案: 定数のままにする。値は `D-2026-12-23-3` の (3)(b)。
- 将来設定で受けるなら、厳しくする向き（保持を短く、間隔を長く）だけを許す型にする。緩められる形は利用者に伺う。

コードの値と挙動は変えていない。

### 限界と残り

- 試験の範囲は〔モック〕・ES256 だけ（試験専用の `ring`）。`PLG-6`・`PLG-8`〜`PLG-10`・`PLG-21`・`PLG-26` は検討中のまま。
- 署名の検証の本番の実装は無い（#7561）。入口の公開と開始・完了への結線は `TASK-714` と #7561 の後。
- `code_challenge` を本体と Plugin のどちらが計算するかは未決（`task-730-pkce-nonce.md` の 7 章の 1）。
- 認可要求の URL の組み立て・コード交換・ID トークンからの `nonce`・`sub` の取り出しは未実装。
- 本体の `alg`・`azp` の照合は `TASK-743`。

### 実行した確認

| コマンド | 終了コード |
|---|---|
| `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 |
| `cargo test -p fandhe-auth-core --test plugin_stateless --locked` | 0 |
| `make lint` | 0 |
| `make build` | 0 |
| `make test` | 0 |
| `cargo test -p fandhe-auth-core --test free_text_judgement_scan --locked` | 0 |
| `make check` | 0 |
| `make secret-scan` | 0 |

手元で `id_token_verify.rs` を一時的に変え、試験が失敗することを確かめて戻した（コミットしていない）。

| 変更 | 失敗した試験 |
|---|---|
| 時刻の読み取りを鍵の取得の前へ移す | `plg_10_a_token_that_expires_during_the_key_fetch_is_rejected` |
| 接続 ID の照合を外す | `plg_21_expected_values_of_another_connection_do_not_fetch` |
| `aud` の照合を飛ばす | `plg_9_and_10_each_claim_check_is_in_the_chain` |

## 7/10（#5717）: Google の設定を共通部品の設定として置く

### 足したもの

- module `google`: `ISSUER`・`JWKS_URI`・`SIGNING_ALG`・`REQUIRED_SCOPE`・`OUTBOUND_DESTINATIONS`。既存の設定の型へそのまま渡す（名前・置き場は〔提案〕）。
- `tests/google_settings.rs`（〔モック〕。公開 discovery の一部の写しを応答にする）。依存の追加は無い。

### 値と出どころ

- `issuer`・`jwks_uri`・署名方式（`RS256` だけ）は `https://accounts.google.com/.well-known/openid-configuration`（2026-12-24 取得）。
- scope と `iss` の表記の説明は `https://developers.google.com/identity/openid-connect/openid-connect`（同日取得）。

### 形を選んだ理由と、安全側の扱い（Claude の案で、人の確認待ち）

- 接続の設定の束の型は作らない（本体が持つ型で、`TASK-743`）。Google 用の分岐・処理も作らない。
- issuer は `https` の表記 1 つだけ。Google の文書はスキーム無しの表記もあるとするが、受けない（`PLG-9`。実物の確認は `PLG-45`・`TASK-747`）。
- `REQUIRED_SCOPE` は `openid` だけ（本人の識別は `sub`）。Google の文書は `openid` に続けて `profile`・`email` の一方か両方を含めるとする。足すかは組込み先が決める。
- 許可する宛先は discovery と JWKS の 2 件。認可・トークンのエンドポイントは、使う処理を足す段で加える。
- `iss` の固定値の禁止（`DPOL-48`）は本体が発行者になる場合の行で、外部 IdP の接続の設定は別と読む。

### 限界と残り

- `PLG-27` は検討中のまま。模擬 IdP の通しの正常系（#5719）、SDK に依存しないことの自動の検査（#5718）、実物の Google（`TASK-747`）は未実施。
- RS256 の本番の署名の検証は無い（#7561）。認可要求の組み立てとコード交換は未実装で、`REQUIRED_SCOPE` を使う本番コードはまだ無い。
- 公開 API の互換を保つ追加として、破壊的変更の印は付けない（人の確認待ち）。

### 実行した確認

| コマンド | 終了コード |
|---|---|
| `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan` | 0 |
| `cargo tree -p fandhe-auth-plugin-oidc -e normal,build --target all --locked`（Google の SDK の行は 0 件） | 0 |
| `cargo semver-checks check-release -p fandhe-auth-plugin-oidc --release-type patch`（基準は `af5a1cd4`） | 0 |

- `plugin-oidc` は `make api-diff` の比較対象（`scripts/check-api-diff.sh` の `TARGET_PKGS`）に含まれず、CI でも比較されない（手元の `make api-diff` は `cargo-public-api` が無く終了コード 2）。公開 API の互換の確認の根拠は、上の表の `cargo semver-checks`。
- 定数 5 つを 1 つずつ一時的に壊し（`OUTBOUND_DESTINATIONS` は追加と削除の 2 通りで、中身を discovery と JWKS の 2 件と比べる `plg_27_allowlist_is_exactly_discovery_and_jwks` が失敗する）、`tests/google_settings.rs` が失敗することを確かめて戻した。


## 8/10（#5718）: SDK に依存しないことの検査

### 足したもの

- `scripts/check-plugin-sdk.sh`（`make plugin-sdk`。`make lint` の末尾からも呼ぶ）と回帰テスト `scripts/hooks/test-hooks-38.sh`。
- 対象・表・走査・限界は `docs/rules/makefile/plugin-sdk-contract.md`。

### 人の確認待ち（名前・表・区分は Claude の案）

- 名前 `plugin-sdk`・`check-plugin-sdk.sh`。
- 補いの行（`gcloud-`・`google_`・`firestore`）をこのスクリプトに持つか、共有の `FORBIDDEN` に移すか。
- dev の依存と全 feature を合否に入れること。
- 本体の 4 crate にも同じ表・同じ範囲（全 feature と dev）を当てること。`lib-deps` と重なり、区分 `sdk` の名前は `lib-deps` より厳しくなる（`lib-deps` と共有の `FORBIDDEN` は変えていない）。

### 限界と残り

- 合格は「表の名前が 0 件」という証拠で、`PLG-27` は検討中のまま。人のレビュー（`TASK-83`）の代わりにならない。
- 模擬 IdP の通しの正常系（#5719）、使い方の文書（#5720）、実物の Google（`TASK-747`）、RS256 の本番の署名の検証（#7561）は未実施。

### 実行した確認

| コマンド | 終了コード |
|---|---|
| `make plugin-sdk`（自己試験 S1〜S10 合格、本体の 4 crate と `plugin-oidc` は各 0 件） | 0 |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan` | 0 |
| `make test-hooks`（passed 4324・failed 0） | 0 |

- `scripts/lint.sh` の呼び出しの行を一時的に消すと、part 12 と part 38 が失敗することを確かめて戻した。

## 追記（#7757）: コード交換と認可要求の引数

### 足したもの

- `token_exchange`（公開）: client secret の送り方の型、接続ごとの設定、`exchange_code`、応答の検証、`ExchangedIdToken`。
- `authorization_request`（crate 内）: 認可要求の引数の組と、それを URL にする段（URL は秘密値の型で持つ。認可エンドポイントはクエリの無い `https` だけを受ける）。`id_token_verify::verify_exchanged_id_token`（crate 内）: 交換で得た ID トークンを検証へ渡す口。
- `google::AUTHORIZATION_ENDPOINT`・`TOKEN_ENDPOINT`（公開 discovery を 2026-12-24 に取得して照らした）。`OUTBOUND_DESTINATIONS` は変えない。

### 形の理由（Claude の案で、人の確認待ち）

- 送り方の「必ず指定・既定なし・自動選択なし」は `D-2026-12-24-6` の (3)(a) と `PLG-42` の追記（この repo の submodule の pin `09d2bfa` より後の spec。pin は変えていない）。
- 名前・置き場、誤りの対応付け（送らない拒否は `IdpUnavailable`、受けられない応答は `InvalidResponse`）、本文の上限を呼び出し元が渡すこと。
- `redirect_uri`・トークンエンドポイントは、クエリの無い `https` だけを受ける。
- 走査の表（`free_text_judgement_scan`）に `TokenEndpoint` を `PUBLIC` で足した。`RedirectUri` は別の crate の同じ名前の行で通っているので、行の分類がこの型にも合うかは人が確かめる。
- 秘密値の取り出しの一覧（`scripts/secret-expose-list.txt`）を追随させた。承認は人が行う。

### 残り

- 実装の依頼にあった「`state`・`nonce` を呼び出し側から文字列で受けず、要求ごとに作った core の型から受ける」形は未達。core の `nonce` の型（`IssuedNonce`）と `BeginOutcome::nonce` は crate 内限定（公開は #7788）で、`StateToken` は公開だが作れる公開の口が無い。URL の段は crate 内の `&SecretString` で受け、要求ごとに新しい値であることは型で縛れず、値を作って渡す側で照合する。#7788 で要求ごとに新しい値であることを型で縛るまで、本番の経路からこの組み立てを使わない。
- 外部の提供元への認可要求の URL に `state`・`nonce` を載せる例外は、利用者が 2026-12-24 に認めた（`D-2026-12-24-7`）。`authz-request-url-state-nonce-exception.md` と規約の範囲への反映は #7787 で反映済み。`state` の一度だけの使用とブラウザへの結び付けは、この入口には結線していない。
- `make check` の `test-paths` の規則 E4 に、`crates/plugin-oidc/src/outbound.rs` の `content-type`・`accept`・`authorization` だけの例外を足した（利用者の決定。2026-12-24。`D-2026-12-24-7`）。当たった件数を出力に出し、どれかが実体に無ければ検査不能にする。数えないのは通常の文字列リテラル（接頭辞・エスケープの無いもの）だけ。このファイルで同じ 3 語を受け取る側に使っても、この走査では気づけない。規約と `task-676-scan-stages.md` への記録は #7787 が持つ。`makefile.md` と `README.md` の行はこの変更で直した。
- 結線（#7788・#7168）、接続の登録時の検査（`TASK-743`）、署名の検証の本番の実装（#7561）、通しの試験（#5719）、実物の Google（`TASK-747`）。`PLG-6`・`PLG-27`・`PLG-42` は検討中のまま。
- ID トークンの無い応答は必ず拒否するので、ID トークンを使わない OAuth だけの接続のコード交換は未実装（送り方の決まりは同じものを当てる）。

### 限界

- 受信中の上限と打ち切り時間は `OutboundHttp` の実装が持つ。組み立ての途中の `String` の消去は最善努力にとどまる。
- アクセストークンを残さないので `at_hash` は照合しない。
- 応答の `Content-Type` は見ず、本文の形だけで判定する。

### 実行した確認

測った版は、`bc44a094` に、レビューの指摘への直しを足した木。下の結果を書いた後の変更は、この節だけ。semver の基準は `origin/main` の `fa42b78f`。

| コマンド | 終了コード | 件数 |
|---|---|---|
| `make lint`・`make build` | 0 | |
| `make test` | 0 | 成功 5952・失敗 0・ignored 269 |
| `make check` | 0 | `test-paths` の E4 は 0 件、例外 3 件、検査不能 0 件 |
| `make test-hooks` | 0 | passed 4332・failed 0 |
| `make secret-scan` | 0 | 0 件（追跡ファイル 4110） |
| `cargo semver-checks check-release -p fandhe-auth-plugin-oidc --release-type patch --baseline-rev fa42b78f` | 0 | 235 pass・44 skip |
| `scripts/check-plugin-args.sh` | 1 | 違反 13 件と検査不能 1 件。13 件の P3 はこの変更で触れていない試験の 2 ファイルで、本番コードは 0 件。合格ではない |
