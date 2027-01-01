# TASK-779 本番の設定の拒否の条件の一覧（#5765）

## 位置づけ

- 後続の #5766（https 検査の実装）・#5767（`redirect_uri` の検査の実装）・#5768（負の試験）が同じ条件を引くための一覧。文書だけで、検査も試験も足していない。
- 引いた spec は `docs/spec` の pin `4f27db3`、コードは `ad9858075`。`OPRV-73`・`OPRV-4`・`OPRV-8`・`OCL-13`・`OCL-16`・`OCL-31`・`OCL-42`・`DPOL-32` の行と `05-tasks.md` の `TASK-779` の項は、spec repo の main の `53444cc8` でも同じ。
- `OPRV-73`・`OPRV-4`・`OPRV-8`・`OPRV-10`・`OPRV-43` は検討中。一覧があることは行を満たしたことを意味しない。判定と「確定」への変更は人が行う（`ACPT-7`）。
- `OCL-13`・`OCL-16`・`OCL-19`・`OCL-31`・`OCL-42`・`DPOL-32`・`HOST-17` も検討中。「実装あり」は、行を満たしたことを意味しない。
- spec の本文は逐語で写さず、ID と自分の言葉で書く。条件の id（P・D）はこの記録の仮称。
- 根拠の区別:
  - **行**: `OPRV-73` の元の文などの spec の行。
  - **決定**: 利用者の一括の答え（`D-2026-12-12-14` の (3)(c)、`-15` の (3)(b)、`-16` の (3)(b)、`-17` の (3)(c)）。範囲は各問いの文まで。
  - **読み**: spec の記録者の読み。**案**: Claude の案（spec の追記かこの記録のもの）。決定ではない。

## 共通の規則

- 開発プロファイルを明示しない設定は、全て本番として扱う。
- 「解釈できない値」は、先頭が `http:`・`https:` でも URL として解釈できないもの（ホストが無い、port が範囲外、使えない文字を含むなど）を含み、本番でも開発でも拒否する（案）。
- 拒否は項目名つきで、入力の値と秘密値を理由に出さない（`HOST-17`・`SECR-11`・`SECR-23`）。
- 本体は検査関数の拒否まで。拒否されたら受付を始めないことは組込み先が持つ。
- 検査関数は仮称 `AuthConfig::validate`。今の登録の検査は別の入口 `load_registrations` にあり、起動時に両方を呼ぶと読む扱いがある（`task-726-reg-loader.md` の 11 章の (7)）。
- localhost の名前の判定は `provider_profile::is_localhost_host` の 1 つを使い回す（案）。`localhost` か `.localhost` で終わる完全なラベルで、ASCII の大文字小文字は区別せず、末尾のドット・IP リテラル・名前の一部の一致は拒否する。
  - 自社 RP 向けの crate の薄い検証部（`thin_verifier`）は、`LIB-16` により写しを別に持つ。
- scheme は ASCII の大文字小文字を区別せずに判定する（案）。`HTTP://` は http として扱う。
- 本番では、https の URL のホストが loopback の IP・localhost・末尾のドット付きでも、位置づけの 8 行に拒否の条件は無い。開発で発行者のホストが localhost の名前なら、`https://localhost` も受け入れる。

## 表 1: 本番のプロファイルで拒否する

「今の結果」は `ad9858075` のコードを読んだもの。

| id | 拒否する条件（項目と例） | 根拠 | 今の結果 | 実装の受け持ち |
| --- | --- | --- | --- | --- |
| P1 | `iss` が https でない（`http://auth.example.com`、`http://localhost`） | `OPRV-73` (a)・`OPRV-4`（行） | `validate` に検査なし。`AuthConfig` に発行者と URL の欄が無い。発行者を受ける個別の型には形の検査がある（下の「発行者の形」） | #5766・#3570 |
| P2 | discovery の URL が https でない | 同上 | 検査なし。URL の欄が無い | #5766・#3570 |
| P3 | 各エンドポイントの URL が https でない（範囲は未決 3） | 同上 | 検査なし。URL の欄が無い | #5766・#3570 |
| P4 | `redirect_uri` が P5 の loopback 以外の任意のホストの http。名前でも IP リテラルでも（`http://app.example.com/cb`・`http://192.168.1.10/cb`・`http://203.0.113.5/cb`・`http://[fd00::1]/cb`・`http://0.0.0.0/cb`）。P4 と P5 で `redirect_uri` の http の全て | `OPRV-73` (b)・`OPRV-8`（行） | 検査なし。`load_registrations` は `redirect_uris` の中身を見ない | #5767・#3571 |
| P5 | `redirect_uri` が loopback の http（`127.0.0.1`・`[::1]`・`localhost`・`a.localhost`。ポート付きも） | 同上 | 同上 | #5767・#3571 |
| P6 | `redirect_uri` が http でも https でもない（独自の scheme、scheme 無し、解釈できない値） | (b) の「https 以外」に含める（案） | 同上 | #5767・#3571 |
| P7 | PKCE を任意にした登録 | `OPRV-73` (c)・`OPRV-10`（行） | 項目が無く、書けば `UnknownItem` | #3573 |
| P8 | `client_secret_post` を許した登録 | `OPRV-73` (d)・`OPRV-43`・`OCL-19`（行） | 認証方式の値なら `InvalidItem`、項目名なら `UnknownItem` | #3575（方式の扱いは #3562） |
| P9 | `backchannel_logout_uri` が https でない（localhost の http を含む）か、ユーザー情報を含む | `OCL-13`（行）。開発の構成の範囲は `-17`（決定と読み） | 拒否する（`client_registry/backchannel_logout.rs`。公開の入口は本番固定） | 実装あり（TASK-302） |
| P10 | `jwks_uri` が https でない（localhost の http を含む） | `OCL-31`・`OCL-16`（行）・`-17`（決定と読み） | 項目が無く、書けば `UnknownItem`。https の検査は無い | #3054・#3394 |
| P11 | 自社 RP の受け口が https でない（localhost の http を含む）か、ユーザー情報を含む | `OCL-42`（行）・`-17`（決定と読み） | 登録の型も欄も無い | #2152〜#2155 |

- P1〜P8 の負の試験は #5768 と `TASK-273` の各 issue。通知先・公開鍵の取得先・自社 RP の受け口（P9〜P11）が localhost の `http` でも拒否する試験は、`05-tasks.md` の `TASK-779` の `D-2026-12-12-17` の扱いが足すとしている（案）。#5768 が持つと読む。
- P6 は、独自の scheme を使うネイティブアプリの `redirect_uri` も拒否することになる。
- 発行者の形: `CLM-17`・`CLM-21` は、`iss` を末尾にスラッシュを付けない形で固定している（`D-2026-10-21-15` の (1)）。`OPRV-73` の (a)〜(d) には無いが、起動時に末尾の `/` を拒否する（案）。
  - 今の `core` では、`VerifyIssuer::new`（`jws_verify.rs`）と `DeviceIssuer::new`（`device_authorization/verification_uri.rs`）が、https でないもの、末尾の `/`、`?`・`#`・ユーザー情報を拒否する。`access_claims.rs`・`session_acr.rs`・`notice_names.rs` は末尾の `/` を拒否する。どれも設定の検査には結ばれていない。
  - #5766・#3570 の検査は、この 2 つの型より緩くしない（案）。2 つの型は https だけを受けるので、開発プロファイルの `http://localhost` の発行者をどう通すかは #3570 で合わせる。
- `UnknownItem` は位置だけを返し、項目名を持たない。P7・P8・P10 の今の拒否は「項目名つき」を満たさず、条件を見た拒否でもない。#5768 の負の試験は、項目を足した後に項目名と理由まで確かめる。

## 表 2: 開発プロファイルを明示しても拒否する

開発プロファイルが許すのは、発行者のホストが localhost の名前のときに、同じ判定を通る URL の scheme を `http` にすることだけ。選べる条件は `D-2026-12-12-14` の (3)(c) の決定で、判定の細目と許す範囲の書き方は案。

| id | 拒否する条件 | 根拠 |
| --- | --- | --- |
| D1a | 発行者のホストが公開の名前（`auth.example.com`。https でも拒否） | `-14`（決定） |
| D1b | 発行者のホストが `localhost.example.com` | `-14`（案） |
| D1c | 発行者のホストが `examplelocalhost` | `-14`（案） |
| D1d | 発行者のホストが `127.0.0.1` | `-14`（案） |
| D1e | 発行者のホストが `[::1]` | `-14`（案） |
| D1f | 発行者のホストが末尾のドット付き（`localhost.`・`a.localhost.`） | `-14`（案） |
| D1g | 発行者の URL のユーザー情報の部分に localhost を書いたもの | `-14`（案） |
| D1h | 発行者のホストが D1a〜D1f のほかの localhost でないもの（内部の名前、loopback でない IP の `192.168.1.10`・`0.0.0.0` など。https でも拒否） | `-14`（読みと案） |
| D2 | 発行者は localhost だが、discovery かエンドポイントに localhost でない http がある | `-14`（読みと案） |
| D3 | 発行者は localhost だが、`redirect_uri` に localhost でない http がある（`127.0.0.1`・`[::1]` を含む） | `-14`（読みと案）・`OPRV-8` の追記 |
| D4 | 発行者は localhost だが、`backchannel_logout_uri`・`jwks_uri`・自社 RP の受け口に localhost でない http がある | `-17`（決定と読み）・`OCL-13`・`OCL-31`・`OCL-42` の追記 |
| D5 | PKCE を任意にした登録か、`client_secret_post` を許した登録がある | 案（`OPRV-73` の `-14` の追記。元の行に開発での (c)(d) の扱いは無い） |
| D6 | `backchannel_logout_uri` か自社 RP の受け口がユーザー情報を含む（localhost の `http` の URL でも拒否） | `OCL-13`・`OCL-42`（行） |
| D7 | `redirect_uri` が http でも https でもない（P6 と同じ。独自の scheme、scheme 無し、解釈できない値） | 案（P6 は開発でも掛かる。開発が許すのは scheme を `http` にすることだけ） |
| D8 | `redirect_uri` 以外の URL（`iss`・discovery・各エンドポイント・`backchannel_logout_uri`・`jwks_uri`・自社 RP の受け口）が http でも https でもない（独自の scheme、scheme 無し、解釈できない値。ホストが localhost でも拒否） | 案（D7 と同じ理由） |

今の結果:

- D1: `ProviderProfile::development_for_issuer` は localhost でない発行者に `None` を返す。ただし `cfg(test)` で、公開の入口は本番固定。開発を選ぶ結線は #3570（`TASK-273`）。発行者のユーザー情報は、ホストが localhost でも拒否する（`http://u@localhost`）。後の段はこの拒否を外さない。
- D2・D3: URL と `redirect_uri` の検査が無い。
- D4: `backchannel_logout_uri` は拒否する（開発の構成は試験でだけ作れる）。`jwks_uri` と受け口は欄が無い。
- D5: P7・P8 と同じ。
- D6: `backchannel_logout_uri` は、localhost の http でもユーザー情報を拒否する（`judge_dev_http`）。受け口は欄が無い。
- D7: 検査が無い。
- D8: 項目ごとに次のとおり。
  - `iss`: `development_for_issuer` は開発を選ばせない（`None`。`cfg(test)`）。`validate` に本番の検査は無い（個別の型の検査は表 1 の後の「発行者の形」）。受け持ちは #5766・#3570。
  - discovery・各エンドポイント: 欄も検査も無い。受け持ちは #5766・#3570。
  - `backchannel_logout_uri`: 本番でも開発の構成でも拒否する（独自の scheme は `NotHttps`、scheme 無し・解釈できない値は `Malformed` か `NotHttps`。実装あり。TASK-302）。
  - `jwks_uri`: 項目が無く、値によらず `UnknownItem`。受け持ちは #3054・#3394。
  - 自社 RP の受け口: 登録の型も欄も無い。受け持ちは #2152〜#2155。

実装の受け持ちは、表 1 の同じ項目の issue と #3570・#3571。`05-tasks.md` の `TASK-779` の `D-2026-12-12-14` の扱いは、D1 と D2・D3 の形を拒否の試験に足すとしている。D4〜D8 の開発の構成の拒否の試験を足すという扱いの文は無い（`-17` の扱いが足すのは本番の試験）。#5768 の負の試験に含める（案）。

## 表 3: 受け入れる対照（拒否しすぎの検出に使う）

- 本番: 発行者・discovery・エンドポイント・`redirect_uri`・`backchannel_logout_uri`・`jwks_uri`・受け口が全て https の設定。
- 開発: 発行者とほかの URL が `http://localhost`・`http://a.localhost`・`http://LOCALHOST`・ポート付き（`http://localhost:8080`）。
- 開発: 発行者が localhost の名前で、ほかの URL が localhost でない https（`https://app.example.com/cb`）。

## 表 4: 経路が 0 件であること（値でなく構造の条件）

| 条件 | 根拠 |
| --- | --- |
| `validate` を通らずに `ValidConfig` を作る公開の経路 | `HOST-17` |
| 検査を通らずに開発プロファイルを有効にする経路 | `OPRV-73` の `-14` の追記（案） |
| 環境変数・設定ファイル・引数・要求のヘッダから検証を無効にする経路 | `DPOL-30`〜`DPOL-32` |

- 開発プロファイルは、`DPOL-32` の許可済みの例外 3 件のうちの 1 件（`-15`・`-16` の決定）。残り 2 件（passkey の開発の区分、自社 RP 向けの crate の開発の構成）は、この一覧の対象外。
- CSRF の検査は開発プロファイルでも外れない（`CSRF-7`）。

## 範囲外と関連

- 送出の時点の拒否（`RVPG-26`・`RVPG-27`）は設定の検査の外で、送出の側の TASK が持つ。
- `jwks_uri` の取得の時点の条件（リダイレクトを追わない、登録に無い URL を取らない。`OCL-31`・`OCL-16`）と、受け口のリダイレクトを追わないこと（`OCL-42`）は、URL の値の検査でないので一覧にしない。
- 自社 RP の受け口の数（0 個・2 個以上の拒否）と、`backchannel_logout_uri` に受け口を重ねて書いた設定の拒否（`OCL-42`）は、URL の値の条件でないので一覧にしない。重ね書きは #2155 が持つ。
- フラグメントつきの URL の拒否と、`backchannel_logout_uri`・受け口のほかの項目のユーザー情報の拒否（D1g と、ホストの判定で拒否になるものを除く）は、位置づけに挙げた 8 行に条件が無いので一覧にしない。今の `backchannel_logout_uri` の検査は、フラグメントつきの https を拒否しない。発行者のユーザー情報とフラグメントは、表 1 の後の「発行者の形」と D1 の今の結果に書いた。`04-behavior/` のほかの行にも、`redirect_uri`・`backchannel_logout_uri` の登録値のフラグメントの拒否は見つからない（持ち主が無い）。フラグメントの拒否は #8340（2026-12-31 に起票）が扱い、ほかの項目のユーザー情報は未決 5。
- `post_logout_redirect_uri` は、`OPRV-63` が登録値との完全一致だけを求め、https の条件は行に無いので一覧にしない（完全一致は #2990）。https を求めるかは人が決める。`verification_uri` は発行者から組み立てる（`DGRT-1`）ので、P1 の検査に従う。
- `redirect_uri` の登録値のワイルドカードの拒否（`OPRV-7`）は #3571 が持つ。`OPRV-8` の `http://*.localhost` はホスト名の範囲の書き方で、`*` を含む登録を許す意味ではない。
- `OPRV-58` は spec の対応表で `TASK-779` にも結ばれているが、中身はメタデータの値と署名鍵の構成で、`OPRV-73` の (a)〜(d) に無い。一覧の条件にはせず、`TASK-292`・`TASK-802`（#5778）・`TASK-807` の関連の行とする（案）。
- `backchannel_logout_uri` の許すネットワーク（#6327）と `OPRV-74`（#5769 以降）は対象外。
- #3573 の受け入れ条件は PKCE に `OPRV-8` を、#3575 は `client_secret_post` に `OPRV-10` を引いている。spec の ID は `OPRV-10` と `OPRV-43`。

## 未決（この記録では決めない。決めるのは人）

1. 実装の持ち主の重なり: #5766・#5767 と `TASK-273` の #3570・#3571 が、同じ検査の実装を受け入れ条件にしている。案は、先に着手した側が実装し、もう一方は試験と差分だけにする。
2. P1〜P3 の値の受け方: `AuthConfig` に欄を足すか、別の引数か型で受けるか。欄を足すと Provider を使わない組込み先にも掛かり、破壊的変更になりうる。置き場の予定（`crate-provider`）と `LIB-15` の判定も未決。
3. 「各エンドポイント」の範囲: `OPRV-73` に列挙が無い。候補は、`OPRV-57` が https を挙げる認可・トークン・内省（`OPRV-54`）・失効（`OPRV-53`）の口、`OPRV-57` が持つことだけを挙げる `jwks_uri`、UserInfo（`OPRV-48`）、`end_session_endpoint`（`OPRV-63`）、デバイス認可（`DGRT-25`）。
4. issue の文と spec の差: #5767 は本番のプロファイルだけで効くことを条件にするが、`OPRV-73` の追記では開発でも localhost でない http を拒否する（D3）。一覧は spec に合わせた。
5. `redirect_uri`・`jwks_uri`・discovery・エンドポイントのユーザー情報を、登録・設定の時点で拒否するか。行に条件が無い。

## 受け入れ条件との対応

| 条件（要約） | 対応 |
| --- | --- |
| 条件の一覧がある | 表 1〜4 |
| `OPRV-73` に沿う | (a)=P1〜P3、(b)=P4〜P6、(c)=P7、(d)=P8、2026-12-12 の追記=D1〜D5・P9〜P11（開発でも同じ拒否は D6〜D8 にも書いた） |
| https でないものと loopback を含む | P1〜P6・P9〜P11・D7・D8。loopback は P5・D1d・D1e・D3 |

## 確かめた手順

- spec の行と決定は、worktree の `docs/spec`（pin `4f27db3`）を読んだ。
- コードは `url_syntax.rs`・`provider_profile.rs`・`client_registry/load.rs`・`client_registry/backchannel_logout.rs`・`auth_config.rs`（`core` の crate）を読んだ。試験は流していない。
- issue の状態は 2026-12-31 に読んだ。引いた issue は全て open。
- 監査の agent（`security-auditor`）の一次監査を受け、指摘を反映した。反映の後は監査していない。安全の確定ではない（`CG-2`）。

2026-12-31 追記（#3563。上の文は `ad9858075` を読んだ時点のもので、書き換えない）: P8・D5 の `client_secret_post` の項目は `allow_post` として足した。真は、本番でも開発でも、項目名つきの `RejectedValue` で拒否する。行を満たした記録ではない（`ACPT-7`）。

2027-01-01 追記（#8340。上の文は記録した時点のもので、書き換えない）:

- `backchannel_logout_uri` の登録の検査は、フラグメント（`#` 以降。空の `#` だけも）つきの URL を、本番でも開発でも `Fragment`（`must not contain a fragment`）で拒否する。`%23` はこの理由では拒否しない。他の理由で拒否する値の理由は変えない。根拠は OpenID Connect Back-Channel Logout 1.0 の 2.2（https://openid.net/specs/openid-connect-backchannel-1_0.html ）の「The back-channel logout URI MUST NOT include a fragment component.」。
- 試験を直した理由: `https://rp.example/#a@b` は、authority の外の `@` をユーザー情報と読まない確かめとして受け入れを期待していた。今はフラグメントつきを拒否するので、受け入れの一覧から外し、`Fragment` の拒否の一覧へ移した。
- `redirect_uris` は、中身を登録で検査する段がまだ無い（`load_registrations` は見ない）ので、ここでは足していない。RFC 6749 の 3.1.2（https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1.2 ）は「The endpoint URI MUST NOT include a fragment component.」とする。受け先は、`redirect_uri` の形の検査を持つ #3571（ワイルドカードの拒否も同じ issue）で、受け入れ条件に足した。
- ユーザー情報を持つ `redirect_uri`（未決 5）も、登録で拒否する向きを推奨で進め、#3571 の受け入れ条件に足した（番号 363。厳しくする向き。行に条件は無い）。Google も、リダイレクト先のユーザー情報とフラグメントを認めていない（https://developers.google.com/identity/protocols/oauth2/web-server ）。この追記の時点では、まだ拒否しない。
- 厳しくする向き。利用者の指示「今後の確認は推奨で進めてください」により推奨で進めた（番号 318・363）。個別の答えではなく、最後に利用者が確認する。どの行も満たした・確定にする記録ではない（`ACPT-7`）。

追記（`TASK-780` 1/6。上の文は書き換えない）: `DeviceIssuer` は `issuer::Issuer` に置き換わった。`validate` は、`provider_issuer` に値があるときに形を検査して拒否する（未設定は通る）。開発の区分で緩める結線は、引き続き無い。

2027-01-01 追記（#5766。上の文は記録した時点のもので、書き換えない。コードは `20088aa35`、spec は pin `30fab29` を読んだ）:

- P1 と D8 の `iss` の分: `validate` は、`provider_issuer` の値が https でなければ（localhost の http と IP リテラルを含む）、項目名つきの `NotAllowed` で拒否する。実装と形の試験は #5317、`validate` を通した scheme・localhost・IP リテラルの拒否の試験は #5766（`issuer/tests.rs`）。案: 未決 1 の重なりは、#3570 の本番の発行者の検査の分を試験と差分だけにする（決定ではない。決めるのは人）。
- 緩める設定が無いことの根拠: `validate` は引数が無く、発行者の検査に設定による分岐が無い。`development_for_issuer` は `cfg(test)` で `validate` と結ばれていない。`validate` は欄を全て列挙して分解し、欄を足すとコンパイルが通らず、`every_field_has_a_rejected_setting` も表に行を足すまで失敗する（見直しを促すだけで、緩める欄かは判定しない）。`make test-paths` は違反なし（設定の口の一覧 `I4` は合否に入らない）。
- 限界: 走査と試験は発見的で、欄の意味までは判定しない。人のレビューの代わりにならない。
- 残り: P2・P3・D2 と、D8 の discovery・各エンドポイントの分は、値を受ける口が無いので検査も無い。口が入る段（#3654・#3655）と #3570 で検査を通す。開発プロファイルの結線は #3570。発行者の未設定は `validate` を通り、使う側の拒否の結線は #5316（固定値の走査は #5321）。
- `OPRV-73`・`OPRV-4` を満たした・確定にする記録ではない（`ACPT-7`）。

2027-01-01 追記（#5767。上の文は記録した時点のもので、書き換えない）:

- P4〜P6 と D3・D7: `load_registrations` は `redirect_uris` を検査する（`client_registry/redirect_uri.rs`）。どの区分でも https だけを受ける。開発の区分の localhost の名前の `http`（D2・`OPRV-8`・`OPRV-73` の許す分）は、受け入れの記録とそろえて #3571 で入れる（`DPOL-32` の例外 (i) の記録は `OCL-13` の分だけ）。1 件でも不合格なら全体を、項目名 `redirect_uris` の `RejectedValue` で拒否する。開発の区分は試験でだけ作れる（結線は #3570）。
- ホストに `*` を含む値（`https://*.example/cb`）は、ホストの文字として不正なので拒否になる（厳しくする向き）。
- #3571 に残る分: フラグメント・ユーザー情報つきの https と、ホスト以外のワイルドカードの拒否。空の一覧は通る。
- `task-726-reg-loader.md` の表 1 の `OPRV-7`・`OPRV-8`・`OPRV-73` の行が「中身を見ない」としていた点は、ここの記述に置き換わる（`OPRV-7` のうち、ユーザー情報・フラグメント・ホスト以外のワイルドカードが通る点は今も残る。同ファイルは容量の上限が近いので追記しない）。
- 独自 scheme のネイティブアプリの登録も拒否になる。本番での拒否は `OPRV-8`・`OPRV-73` の (b) の字句どおり（どちらも検討中）。案なのは、scheme の無い値・解釈できない値を (b) に数えることと、開発プロファイルでも拒否すること（D7）。そのようなアプリを登録する予定が無いかは、利用者の確認が要る。
- `OPRV-73`・`OPRV-8` を満たした・確定にする記録ではない（`ACPT-7`）。

2027-01-01 追記（#5768。上の文は記録した時点のもので、書き換えない）: 負の試験と、条件の id との対応。

- 公開の入口（`crates/core/tests/client_registry_load.rs`。本番固定）:
  - P1: `oprv73_non_https_issuer_never_yields_a_config_to_load_with`
  - P4: `oprv73_non_loopback_http_redirect_uri_is_rejected_in_production`
  - P5: `oprv73_loopback_http_redirect_uri_is_rejected_in_production`
  - P6: `oprv73_redirect_uri_that_is_not_an_https_url_is_rejected_in_production`
  - P8: `oprv73_allow_post_is_rejected_in_production_regardless_of_the_first_party_mark`
  - P9: `ocl13_non_https_or_userinfo_backchannel_logout_uri_is_rejected_in_production`
- P4〜P6・P8・P9 の上の試験は、発行者が `https://issuer.example.test` と `https://localhost` の両方の設定で読む。開発を明示しない設定は、発行者が localhost でも本番として拒否する。
- crate 内（開発の区分）:
  - D1: `dpol32_development_not_created_for_non_localhost_issuer`（開発を作れないことまで）
  - D3・D4（`backchannel_logout_uri` の分）: `oprv73_dev_profile_rejects_http_to_a_non_localhost_host`
  - D7・D8（`backchannel_logout_uri` の分）: `oprv73_dev_profile_rejects_urls_that_are_neither_http_nor_https`
  - D5（`allow_post` の分）: `ocl19_allow_post_true_is_rejected_in_every_profile`。D6: `ocl13_dev_profile_rejects_userinfo_for_the_whole_load`
  - D8 の `iss` の分: D1 の試験（`ftp://localhost`・scheme の無い値で開発を作れない）と `oprv73_non_https_issuer_is_rejected_by_validate`
- 開発で localhost の http の `redirect_uris` を受け入れるかは、新しい試験では固定していない（#3571）。今の拒否は、既存の `oprv73_dev_profile_also_rejects_localhost_http_redirect_uri` が固定している。#3571 で受け入れるときは、その期待も変える。

負の試験を置いていない条件と担当:

| 条件 | 置けない理由 | 担当 |
| --- | --- | --- |
| P2・P3・D2、D8 の discovery・各エンドポイントの分 | URL を受ける口が無い | #3654・#3655・#3570 |
| P7・D5 の PKCE の分 | 登録の項目が無い | #3573 |
| P10、D4・D8 の `jwks_uri` の分 | 項目が無い | #3054・#3394 |
| P11、D4・D6・D8 の受け口の分 | 登録の型も欄も無い | #2152〜#2155 |
| 開発を明示した設定を公開の入口から拒否すること | 結線が無い | #3570 |

- `jwks_uri` や PKCE の項目を書いた登録が `UnknownItem` になることは、値を見た拒否でも項目名つきの拒否でもないので、負の試験に数えない。
- `OPRV-73`・`OPRV-4`・`OPRV-8`・`OPRV-43`・`OCL-13`・`OCL-19` を満たした・確定にする記録ではない（`ACPT-7`）。

## 人の判定

未記入。
