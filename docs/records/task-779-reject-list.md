# TASK-779 本番の設定の拒否の条件の一覧（#5765）

## 位置づけ

- 後続の #5766（https 検査の実装）・#5767（`redirect_uri` の検査の実装）・#5768（負の試験）が同じ条件を引くための一覧。文書だけで、検査も試験も足していない。
- 引いた spec は `docs/spec` の pin `4f27db3`、コードは `ad9858075`。
- `OPRV-73`・`OPRV-4`・`OPRV-8`・`OPRV-10`・`OPRV-43` は検討中。一覧があることは行を満たしたことを意味しない。判定と「確定」への変更は人が行う（`ACPT-7`）。
- spec の本文は写さず、ID と自分の言葉で書く。条件の id（P・D）はこの記録の仮称。
- 根拠の区別:
  - **行**: `OPRV-73` の元の文などの spec の行。
  - **決定**: 利用者の一括の答え（`D-2026-12-12-14` の (3)(c)、`-15` の (3)(b)、`-16` の (3)(b)、`-17` の (3)(c)）。範囲は各問いの文まで。
  - **読み**: spec の記録者の読み。**案**: Claude の案（spec の追記かこの記録のもの）。決定ではない。

## 共通の規則

- 開発プロファイルを明示しない設定は、全て本番として扱う。
- 拒否は項目名つきで、入力の値と秘密値を理由に出さない（`HOST-17`・`SECR-11`・`SECR-23`）。
- 本体は検査関数の拒否まで。拒否されたら受付を始めないことは組込み先が持つ。
- 検査関数は仮称 `AuthConfig::validate`。今の登録の検査は別の入口 `load_registrations` にあり、起動時に両方を呼ぶと読む扱いがある（`task-726-reg-loader.md` の 11 章の (7)）。
- localhost の名前の判定は `provider_profile::is_localhost_host` の 1 つを使い回す（案）。`localhost` か `.localhost` で終わる完全なラベルで、ASCII の大文字小文字は区別せず、末尾のドット・IP リテラル・名前の一部の一致は拒否する。
  - 自社 RP 向けの crate の薄い検証部（`thin_verifier`）は、`LIB-16` により写しを別に持つ。

## 表 1: 本番のプロファイルで拒否する

「今の結果」は `ad9858075` のコードを読んだもの。

| id | 拒否する条件（項目と例） | 根拠 | 今の結果 | 実装の受け持ち |
| --- | --- | --- | --- | --- |
| P1 | `iss` が https でない（`http://auth.example.com`、`http://localhost`） | `OPRV-73` (a)・`OPRV-4`（行） | 検査なし。`AuthConfig` に発行者と URL の欄が無い | #5766・#3570 |
| P2 | discovery の URL が https でない | 同上 | 同上 | #5766・#3570 |
| P3 | 各エンドポイントの URL が https でない（範囲は未決 3） | 同上 | 同上 | #5766・#3570 |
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
| D2 | 発行者は localhost だが、discovery かエンドポイントに localhost でない http がある | `-14`（読みと案） |
| D3 | 発行者は localhost だが、`redirect_uri` に localhost でない http がある（`127.0.0.1`・`[::1]` を含む） | `-14`（読みと案）・`OPRV-8` の追記 |
| D4 | 発行者は localhost だが、`backchannel_logout_uri`・`jwks_uri`・自社 RP の受け口に localhost でない http がある | `-17`（決定と読み）・`OCL-13`・`OCL-31`・`OCL-42` の追記 |
| D5 | PKCE を任意にした登録か、`client_secret_post` を許した登録がある | 案（`OPRV-73` の `-14` の追記。元の行に開発での (c)(d) の扱いは無い） |
| D6 | `backchannel_logout_uri` か自社 RP の受け口がユーザー情報を含む（localhost の `http` の URL でも拒否） | `OCL-13`・`OCL-42`（行） |
| D7 | `redirect_uri` が http でも https でもない（P6 と同じ。独自の scheme、scheme 無し、解釈できない値） | 案（P6 は開発でも掛かる。開発が許すのは scheme を `http` にすることだけ） |

今の結果:

- D1: `ProviderProfile::development_for_issuer` は localhost でない発行者に `None` を返す。ただし `cfg(test)` で、公開の入口は本番固定。開発を選ぶ結線は #3570（`TASK-273`）。
- D2・D3: URL と `redirect_uri` の検査が無い。
- D4: `backchannel_logout_uri` は拒否する（開発の構成は試験でだけ作れる）。`jwks_uri` と受け口は欄が無い。
- D5: P7・P8 と同じ。
- D6: `backchannel_logout_uri` は、localhost の http でもユーザー情報を拒否する（`judge_dev_http`）。受け口は欄が無い。
- D7: 検査が無い。

実装の受け持ちは、表 1 の同じ項目の issue と #3570・#3571。`05-tasks.md` の `TASK-779` の `D-2026-12-12-14` の扱いは、D1 と D2・D3 の形を拒否の試験に足すとしている。D4〜D7 の開発の構成の拒否の試験を足すという扱いの文は無い（`-17` の扱いが足すのは本番の試験）。#5768 の負の試験に含める（案）。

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
- `redirect_uri` の登録値のワイルドカードの拒否（`OPRV-7`）は #3571 が持つ。`OPRV-8` の `http://*.localhost` はホスト名の範囲の書き方で、`*` を含む登録を許す意味ではない。
- `OPRV-58` は spec の対応表で `TASK-779` にも結ばれているが、中身はメタデータの値と署名鍵の構成で、`OPRV-73` の (a)〜(d) に無い。一覧の条件にはせず、`TASK-292`・`TASK-802`（#5778）・`TASK-807` の関連の行とする（案）。
- `backchannel_logout_uri` の許すネットワーク（#6327）と `OPRV-74`（#5769 以降）は対象外。
- #3573 の受け入れ条件は PKCE に `OPRV-8` を、#3575 は `client_secret_post` に `OPRV-10` を引いている。spec の ID は `OPRV-10` と `OPRV-43`。

## 未決（この記録では決めない。決めるのは人）

1. 実装の持ち主の重なり: #5766・#5767 と `TASK-273` の #3570・#3571 が、同じ検査の実装を受け入れ条件にしている。案は、先に着手した側が実装し、もう一方は試験と差分だけにする。
2. P1〜P3 の値の受け方: `AuthConfig` に欄を足すか、別の引数か型で受けるか。欄を足すと Provider を使わない組込み先にも掛かり、破壊的変更になりうる。置き場の予定（`crate-provider`）と `LIB-15` の判定も未決。
3. 「各エンドポイント」の範囲: `OPRV-73` に列挙が無い。候補は、`OPRV-57` が https を挙げる認可・トークン・内省（`OPRV-54`）・失効（`OPRV-53`）の口、`OPRV-57` が持つことだけを挙げる `jwks_uri`、UserInfo（`OPRV-48`）、`end_session_endpoint`（`OPRV-63`）、デバイス認可（`DGRT-25`）。
4. issue の文と spec の差: #5767 は本番のプロファイルだけで効くことを条件にするが、`OPRV-73` の追記では開発でも localhost でない http を拒否する（D3）。一覧は spec に合わせた。

## 受け入れ条件との対応

| 条件（要約） | 対応 |
| --- | --- |
| 条件の一覧がある | 表 1〜4 |
| `OPRV-73` に沿う | (a)=P1〜P3、(b)=P4〜P6、(c)=P7、(d)=P8、2026-12-12 の追記=D1〜D5・P9〜P11（開発でも同じ拒否は D6・D7 にも書いた） |
| https でないものと loopback を含む | P1〜P6・P9〜P11。loopback は P5・D1d・D1e・D3 |

## 確かめた手順

- spec の行と決定は、worktree の `docs/spec`（pin `4f27db3`）を読んだ。
- コードは `provider_profile.rs`・`client_registry/load.rs`・`client_registry/backchannel_logout.rs`・`auth_config.rs`（`core` の crate）を読んだ。試験は流していない。
- issue の状態は 2026-12-31 に読んだ。引いた issue は全て open。
- 専用の監査の agent は使っていない（自己確認のみ）。

## 人の判定

未記入。
