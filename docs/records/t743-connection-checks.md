# TASK-743: 接続の登録の検査の追加（#8201 の 1 本目。crate の中だけ）

公開の口・版は変えていない。本番の経路にもつないでいない。どの行も満たした・確定したとは扱わない（`ACPT-7`・`CG-2`）。
根拠の行は `PLG-42`・`IDLK-1`・`HOST-17`。

## 1. 利用者の答えで決まったこと

#8201 の本文の「決定事項」による。2026-12-29 03:07 UTC と 08:11 UTC の一括の答え「推奨で」（個々の問いへの答えではなく、
範囲は示した案の文まで）。spec では `D-2026-12-29-1` の (3)(k)(r)(t)〜(w)。

- 接続に許す scope の範囲を登録する。項目名は `allowed_scopes` で 1 要素に 1 つずつ書く。空と重複は拒否し、
  大文字と小文字は区別する。全部つないだ長さは 8,192 バイトまで。
- 複数の接続が同じ戻り先の URL を使うことは、登録で拒否する。方式の違いや、有効・無効をまたいで見る。
- OIDC の `issuer` と、方式の変更も拒否する（`identity_namespace` は以前の答えで拒否）。
- 接続の検査は登録簿（`ConnectionRegistry`）にまとめ、検査を通らないと登録簿に載らない形にする。
- 読み直したとき、検査に落ちた接続が 1 件でもあれば全体を拒否する。
- OIDC の接続の `allowed_scopes` は `openid` を必須にする（`D-2026-12-29-1` の (3)(k)）。

## 2. この PR で置いた形（Claude の案）

- `allowed_scopes` の文字は RFC 6749 3.3 の scope-token。`openid` は接続の登録の時点でも求める。検査表の登録の行は
  `AllowedScopes`。8,192 は認可要求の URL の上限の定数（`MAX_URL_BYTES`）を使う。
- 戻り先は専用の形にそろえて比べる（自社の発行者との比較とは別の関数。発行者の側は変えていない）。scheme と
  authority の大文字小文字・既定の port・末尾の `/` に加え、経路にそのまま書ける文字（RFC 3986 の pchar。非予約文字と
  `: @ ! $ & ' ( ) * + , ; =`）の percent-encoding の復号（1 回）、残る 16 進の大文字化、ドットセグメント
  （`%2e` を含む）の除去をする。`/`・`%`・`?`・`#`・空白・制御文字・非 ASCII は復号しない。登録する値は変えない。
  比べ方は未決で
  （`D-2026-12-29-1` の (5)(e)）、登録の口を公開する PR のマージの前に伺う。
- 登録簿の口: `load`（全件から作る）・`load_next`（前の登録簿からの変更も見る）・`validate`（1 件の確認。変えず、
  合否だけを返す）。接続を載せるのは `load`・`load_next` だけで、1 件ずつ足す口は試験の中にだけある。
- 変更の検査は、変更前を検査済みの接続（`ValidConnection`）で受け、登録簿の中から呼ぶ。接続 ID の違いも拒否する。
- 誤りは項目と種類。種類に `Duplicate` と `Changed` を足した。`load`・`load_next` の誤りは、落ちた接続が入力の
  何件目か（0 始まり。型の名前は仮称）も持つ。設定の値と接続 ID は持たない。

## 3. 限界

- 戻り先の次の違いはそろえないので通る（`D-2026-12-29-1` の (5)(e) の伺いの材料）: `%2F` と `/`、連続する `/`、経路の
  大文字小文字、`;x` のような引数、数値の host の別の表記（`127.1` など）、二重の符号化（`%2566`）、`[` `]` の生の形と符号化した形。
- 無効な接続を呼び出し側が渡さなければ、その戻り先との重複も変更も見つからない。
- 起動の直後・空の登録簿・接続を消して同じ ID で作り直した場合は、変更が見つからない。
- 保存先に書ける人が整合した設定に書き換えれば、再検査は通る。
- 宛先（`token_endpoint`・`userinfo_endpoint`・`jwks_uri`）・Plugin の ID・`client_id` の変更は通る。
  **以前からの不足（重大度 中）。#8201 の条件に足し、保存の形を変える PR のマージの前に伺う。** 同じ名前空間の
  まま別の提供元へ変えると、別の提供元の同じ識別子が元の利用者に当たりうる。OIDC の `client_id` の変更は、
  pairwise の `sub` で同じ人が別人になりうる。
- `load_next` に渡さなかった接続は、次の登録簿から消える。消えた接続 ID は知らせない。
- 開始の要求の scope は、まだ `allowed_scopes` と照らさない（#8216）。

追記（2026-12-30。上の文は記録した時点のもの）: 開始の URL の `scope` は `allowed_scopes` と照らすようになった（`t743-sealed-flow.md`）。

## 4. 流したもの（2026-12-29。`CARGO_BUILD_JOBS=4`）

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --check` | 0 |
| `cargo clippy --locked -p fandhe-auth-core --all-targets -- -D warnings` | 0 |
| `cargo test --locked -p fandhe-auth-core`（107 スイート、4409 成功、0 失敗、1 ignored） | 0 |

上の件数は監査の指摘を直した後のもの。`cargo check --locked --workspace --tests` と `make secret-scan` も
終了コード 0。

検査を 1 つずつ外す変異で、試験が落ちることを確かめた。

- 直す前の 15 通り: scope の空・空の要素・文字・重複・長さ・区切りの数え・`openid`、戻り先の登録時・確認時・
  比較の形、変更の検査の呼び出し・接続 ID・`issuer`・名前空間・方式。
- 直した後の 12 通り: 戻り先の比較の形を発行者と同じ形に戻す、復号しない、全てを復号する、大文字化しない、
  ドットセグメントを除かない、除いてから復号する、`load_next` の接続 ID の重複・戻り先の重複・変更の検査・
  添字、`validate` の戻り先の重複・変更の検査。
- 再監査の直しの後の 4 通り: 予約文字を復号しない、数字を復号しない、`-`・`_`・`~` を復号しない、`%2F` も復号する。

## 5. 残り

- `load_next` で消えた接続 ID を知らせる口を置くか（2 本目の論点）。
- #8201 の 2 本目（設定の型・検査済みの型・登録簿・誤りの公開）、3 本目（保存の型の置き換え）、
  4 本目（`RegisteredConnection`・`ConnectionLookup` の撤去）。`TODO(TASK-743)` の付け替えもそこで行う。（→ 2026-12-29: 4 本目で、番号の無かった 4 か所に #8018・#8217 を付けた）
- #8216（開始の scope の照合）・#8217（完了の公開と発行者名の照合）・#8202。

## 6. 追記（2026-12-29。#8201 の 2 本目。上の文は記録した時点のもので、書き換えない）

接続の登録を `fandhe_auth_core::external_login` の公開 API にした。追加だけで、既存の公開の名前は変えていない。
版は上げていない。開始と完了の入口、Plugin の口は公開していない（#8216・#8217）。

公開した名前:

- `ConnectionConfig`: `oidc`・`oauth`
- `OidcConnectionConfig`: `new`・`with_issuer`・`with_client_id`・`with_id_token_signing_alg`・`with_jwks_uri`・
  `with_token_endpoint`・`with_code_challenge_methods`・`with_client_secret_method`・`with_authorization_endpoint`・
  `with_redirect_uri`・`with_allowed_scopes`
- `OAuthConnectionConfig`: `new`・`with_client_id`・`with_authorization_endpoint`・`with_token_endpoint`・
  `with_userinfo_endpoint`・`with_code_challenge_methods`・`with_subject_source`・`with_client_secret_method`・
  `with_redirect_uri`・`with_identity_namespace`・`with_allowed_scopes`
- `ValidConnection`: `connection_id`・`plugin_id`・`method`
- `ConnectionRegistry`: `load`・`load_next`・`validate`・`connection`・`connection_ids`（既にある公開の
  `ConnectionLookup` の実装も、外から見えるようになる）
- `ConnectionConfigError`: `item`・`kind`／`ConnectionLoadError`: `index`・`error`
- `ConnectionConfigErrorKind`: `Unset`・`NotAllowed`・`NotImplemented`・`MethodNotRegistrable`・`Duplicate`・`Changed`

決定と案の別:

- 利用者の決定（`D-2026-12-29-1` の (3)(r)(t)〜(w)）: 名前は仕様の仮称、検査は登録簿にまとめて通らないと載らない、
  有効化だけの関数は置かない、1 件でも落ちれば全体を拒否する。
- Claude の案: `new` と `with_*` の形（`Default` は実装しない）、方式ごとの関数で設定を作る（SAML を作る口は無い）、
  読む口の範囲、項目名の文字列、誤りの型の形と表示の文。

限界（3 章に加えて）:

- `ValidConnection` から読めるのは ID と方式だけ。Plugin が使う値の読む口は #8202 で足す。
- `ConnectionRegistry` の `ConnectionLookup` の実装が返す `RegisteredConnection` は、公開の `new` でも作れる
  （#8201 の 4 本目まで）。
- `make lib-api` は、道具（`cargo-public-api`）が無いので流していない。

残り:

- #8201 の 3 本目（保存の型の置き換え）・4 本目（`RegisteredConnection`・`ConnectionLookup` の撤去）。
- #8202（`plugin-oidc` の値を検査済みの接続から作る。公開の口を使う別 crate の試験）・#8216・#8217。

追加の残りと判断（独立の監査の指摘を直した時点）:

- 残り: 戻り先の比べ方の伺い（`D-2026-12-29-1` の (5)(e)）。この PR のマージの前に伺う。
- `load_next` に渡されなかった接続を知らせる口は置かない（Claude の案）。組込み先は `connection_ids` で前後を
  比べられる。知らせる形（戻り値の型か誤りか）を先に公開すると、後から変えるのは破壊的変更になる。
- 宛先の欠けと形の誤りは、その欄の項目名で返す。拒否か合格かは変えていない。
- 検査を通さない作り方が増えないことは `tests/connection_registry_surface_scan.rs` で固定した。`use` の別名と
  マクロで作る項目は見えない。
- 監査: AI による一次監査で高 0・中 0・低 6。6 件とも直した。以前からの中 2 件（#8201・#8216）は悪化していない。
  人のレビューではない。

## 7. 追記（2026-12-29。戻り先の書き方の制限。上の文は記録した時点のもので、書き換えない）

戻り先の比べ方の伺い（2・3・6 章の (5)(e)）に答えが出た（`D-2026-12-29-2` の (3)(a)）。
紛らわしい書き方の URL は登録で拒否する。2 章の「戻り先は専用の形にそろえて比べる」と、3 章の戻り先の限界は、
次に置き換わる。

- 拒否する: 経路の `%`、`.` か `..` だけの区切り、続けた `/`。`redirect_uri`・`not allowed` で返し、値は出さない。
  非 ASCII・空白・制御文字・`\`・`?`・`#` は、前からの URL の検査が拒否する。
- 比べる: host の大文字小文字・既定の port・末尾の `/` だけをそろえる。percent-encoding の復号とドットセグメントの
  除去は外した。
- 限界（示した代償）: 日本語などを含む経路は登録できない。経路の大文字小文字の違い、`;x`、`127.1` のような host の
  書き方は、別の URL として通る。`..;` のようにドットに `;` が付く区切りも `;x` と同じ残りで通る。`;` 以降を落として
  からドットを畳む受け口では別の経路になる（監査の気付き。拒否は決定の 3 つの対象に無いので足していない）。

ほかの仮置き（名前など）は変わらない。

## 8. 追記（2026-12-29。#8201 の 3 本目。上の文は記録した時点のもので、書き換えない）

3 章・6 章・7 章の次の点が変わった。

- Plugin の ID の変更は拒否する（`D-2026-12-29-2` の (3)(b)。`plugin_id`・`changed`）。`validate` と `load_next` の
  両方で効く。3 章の「Plugin の ID の変更は通る」は当てはまらない。
- 宛先と `client_id` の変更は受ける（同じ決定）。公開の説明に「別の提供元へ変えるときは新しい接続にする」と書いた。
  **以前からの不足（重大度 中）を、説明に書くだけで受け入れる利用者の決定で、解けたのではない。** 代償: 設定を
  変える人が宛先を別の提供元に変えると、同じ識別子を持つ別人が元の利用者としてログインできることがあり、本体は
  気付けない。OIDC の `client_id` の変更は、pairwise の `sub` で同じ人が別人になりうる。
- 6 章の「SAML を作る口は無い」は、`ConnectionConfig::saml` と `SamlConnectionConfig` を公開したので当てはまらない。
  登録簿が SAML を拒否するのは変わらない（`D-2026-12-19-12`）。保存の形を組み立てるためだけの口である。
- 7 章の「保存の型の置き換え」は済んだ。名前と形は `TASK-800` の接続の登録の記録の追記（2026-12-29）。
- 4 本目（`RegisteredConnection`・`ConnectionLookup` の撤去）は残る。
- 長い ID の契約テストの扱い: 接続 ID と Plugin の ID の長さに上限を置くかは未決（#8247。人の判断）。答えを先取りしない
  よう、`similar-ids` の長い組（約 210 文字・約 1,000 文字）と `replace-field` の Plugin の ID の長い組は、`put` が
  `Retryable` と「登録済み」以外の誤りを返し、一覧が直前と変わらなければ合格にする。`Ok` なら完全一致を求める。一度受け付けた内容と
  同じ ID の置き換えは拒否できない。255 文字・128 文字を超える ID を拒否する偽の実装は 11 件に合格し、拒否と返しながら
  行を書く・別の行を消す形は `replace-field` と `similar-ids` で落ちる（どちらも、許す前の表では「put 失敗」で落ちて
  いた）。URL・`client_id`・scope の長い値は、登録の検査が 8,192 バイトまで通すので保存を求める。

版（2026-12-29。`task-717-version-bump.md`）: 意図した破壊的変更で、版を 0.0.20 から 0.0.21 へ上げた。版を上げる前（base と同じ
0.0.20）の `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` の結果は次のとおり。base
`b6430adb7bf1658ef6051c0f7197c65a7ebcfaf8`・head `bd03ecf388c90d18fd422ee0578a3dafb1788ac5`。head は版を上げた後のコミットなので、
版の数字と対応表だけを base の値に戻した一時のコミットで流した。この sha を書いたコミットは記録だけを変える。

- `fandhe-auth-core`: `inherent_method_missing` の 1 種類だけ（`ExternalRegistration::new`・`authn_context_map`。`db_contract` と
  `external_login` の 2 つの経路で 2 件ずつ）。保存の型の置き換え（`D-2026-12-29-1` の (3)(s)）で意図した削除。
- `secret`・`db-tests`・`client`・`plugin-oidc`: 0 件。`put` の契約と契約ケースの追加は差分検査が数えないので、
  `CHANGELOG.md` に書いた。

## 9. 追記（2026-12-29。#8201 の 4 本目。上の文は記録した時点のもので、書き換えない）

検査なしで「登録済み」を表せた公開の型と口を削除した（`D-2026-12-29-1` の (3)(r)）。3 章・5 章・6 章・8 章の
`RegisteredConnection`・`ConnectionLookup` の文は当てはまらない。

公開の変更（破壊的）:

- 削除: `external_login::RegisteredConnection`・`external_login::ConnectionLookup`、`ConnectionRegistry` の
  `ConnectionLookup` の実装（`lookup`）。
- `fandhe-auth-db-tests`: `PluginFlow::connection()` を `connection_id()`・`plugin_id()` に替えた（名前は仮称）。
- `minimal-host`: `MockPlugin::begin`・`complete` の引数を ID に替えた。`third-party-host` の `HostFlow` も同じ。
- crate の中にも残していない。開始は `ConnectionRegistry` を受け、検査済みの接続の値で `PinnedConnection` を作る。

拒否の種類と順は変えていない。接続 ID の不一致（`LookupMismatch`）の確かめは `require_exact_id` に移して残した。
登録簿の引きは完全一致なので、入口からはこの拒否を起こせない（Claude の案）。そのため次の試験が消えた・弱まった。

- `plg6_rejections_consume_neither_rng_nor_digest`: 不一致の 1 件を外した。
- `plg_23_existing_classifications_come_first`: 不一致の分は `require_exact_id` を直接呼ぶ形にした（入口での分類の
  順は見ない）。
- `secr_13_binding_value_is_not_in_rejection_output`: 拒否の種類が `LookupMismatch` から `ConnectionUnknown` に変わった。
- 直接の呼び出しに変えたもの: `external_login.rs` の試験の `mismatch_of` を使うもの、`begin_tests` の
  `plg_1_a_result_with_another_id_is_rejected_by_exact_match_check`・
  `plg_32_rejections_look_the_same_and_do_not_echo_the_requested_id`、`plg_1_another_connection_never_yields_a_flow_state`、
  `output_secrecy_tests` の不一致の分。

代わりに `connection_registry_surface_scan.rs` が、`require_exact_id` の呼び出しが `plugins.descriptor`・
`generate_state`・各 port より前にあることを固定する（接続の引き・確かめ・Plugin の確かめが、空行とコメントの
ほかは何も挟まずに並ぶことを文字列で見る）。不一致の経路で乱数と SHA-256 を使わないこと、
Plugin の確かめより先に拒否することは、この位置の走査で守る（動きの試験ではない）。同じ走査は
`PinnedConnection` を作る関数・`Self { .. }`・`From`・`Default`・derive の追加も落とす。あわせて、登録簿の欄
`connections` に触れる行、登録簿を `mut` で受ける関数、`ValidConnection {` を作る式、`register_for_test` の
`#[cfg(test)]` を、今ある形に固定する。

`scripts/check-plugin-args.sh` は `ConnectionLookup` の語と `ConnectionRegistry` の禁止を残し（後者は今回足した）、
`ValidConnection` は要素に持つ集まりだけを禁じる（`PLG-20`。Claude の案）。当該の接続 1 件は `PLG-20` が渡すことを
認めていて #8202・#8216 が使うので許す（`main` に無い禁止なので緩和ではない）。別名（`as`）と複数行にまたがる
集まりは、`ConnectionConfig` と同じく見えない。

残り:

- 読み直しの契機と複数インスタンスへの反映（`Q-2026-11-02-13`）: #8255 で追う。
- 開始と完了の入口は未公開（#8216・#8217）。

限界: 走査は文字列で、`use` の別名・マクロが作る項目・型の別名を返す関数は見えない（`ACPT-7`。人のレビューの
代わりにならない）。並びの走査は、`match` の腕やクロージャの引数で `found` を覆う形と、`begin_external_login` の
外で関数全体を差し替える形を見ない。登録簿の走査は、`mut` と型の
名前の間に path や lifetime を挟む受け取り（`&mut super::ConnectionRegistry`）を拾わない。

版（2026-12-30。`task-717-version-bump.md`）: 意図した破壊的変更で、版を 0.0.21 から 0.0.22 へ上げた。版を上げる前（base と同じ
0.0.21）の `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` の結果は次のとおり。base
`5ff22987ba9d45f3157cd151fb96217574cd84dd`・head `edc58b1773ab98fe200b4f61deec8e2acb65b60a`。この項を足したコミットは記録と
版の数字だけを変える。

- `fandhe-auth-core`: `struct_missing`（`RegisteredConnection`）と `trait_missing`（`ConnectionLookup`）の 1 件ずつ。
  `D-2026-12-29-1` の (3)(r) で意図した削除。
- `fandhe-auth-db-tests`: `inherent_method_missing` の 1 件（`PluginFlow::connection`）。上の削除に合わせた置き換え。
- `secret`・`client`・`plugin-oidc`: 0 件。`ConnectionRegistry` の `ConnectionLookup` の実装の削除は差分検査に出ないので、
  `CHANGELOG.md` に書いた。
