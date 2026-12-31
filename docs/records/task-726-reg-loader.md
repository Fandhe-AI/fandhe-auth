# TASK-726 登録の読み込みを公開の口に結ぶ形の案（#7914）

- 名前・形は全て仮称で Claude の案。決めるのは人。問いは #7976、実装は #7977。この記録はコードの公開 API と実行時の動作を変えない。
- この記録は `HOST-17`・`SESS-25`・`OCL-7`・`OPRV-39` を満たしたことを意味しない（`ACPT-7`）。根拠の行は ID で引き、本文は写さない。
- 根拠は #7894 の答えの 5（利用者の一括の答え「全て推奨で」。範囲は推奨の案の文まで）。spec の決定 ID は未確認。

## 1. 現状

`crates/core/src/client_registry/load.rs`（module は `lib.rs` で非公開。2026-12-01 の利用者の決定で crate 内にとどめている）。

| 入口 | 内容 |
| --- | --- |
| `load_registrations(entries, profile, common_max, first_party_max, stateless_max)` | 変換と登録ごとの検査。`SESS-25` は見ない |
| `load_registrations_checked(..., config: &ValidConfig)` | 上の後に、全件へ `check_session_bound_lifetime`（`SESS-25`）を当てる。本番の呼び出し元は無い |

- 組込み先から呼べる口が無いため、`SESS-25`・`OCL-7`（`OPRV-39`）の起動時の拒否は公開 API からは働かない。
- `ValidConfig` は欄が非公開で、本体の中の構築は `AuthConfig::validate` だけ（公開済み）。
- `ProviderProfile` は crate 内。`Development` を作る口は `cfg(test)` で、#3570（`TASK-273`）を待つ。
- 寿命の上限の 3 型（`CommonLifetimeMax`・`FirstPartyRpLifetimeMax`・`StatelessExceptionLifetimeMax`）の `new(u64)` は値を検査せず、`u64::MAX` も受ける。このとき `OCL-7` の (イ)・`OCL-9`・`OCL-10` の検査は実質効かない（(ア) と `SESS-25` は効く）。
- `load_registrations_checked` は設定の側の失敗を `index: 0` の `InvalidItem("session_absolute_lifetime")` で返し、0 件目の登録の誤りに見える。
- `LoadedRegistrations` を本番のコードで受けるのは crate 内の `device_authorization.rs` だけ。
- `token_lifetime_secs` は 0 も受理する（拒否するのは負だけ）。
- 置き場の予定は、`OCL-7`・`OCL-8` が任意の別 crate（仮の呼び名 `crate-provider`。名前・段階・`LIB-15` の判定は未決）、`SESS-25` の関係式が `core`。

### まだ無い登録の検査

spec の `oidc-clients.md`（spec repo の `cdce86e`）で、分担が `AuthConfig::validate`（仮称）を名指す行は 16 行ある（`OCL-3`・`OCL-5`・`OCL-7`〜`OCL-10`・`OCL-13`・`OCL-15`・`OCL-19`・`OCL-31`・`OCL-40`〜`OCL-42`・`OCL-58`・`OCL-61`・`OCL-63`）。
2026-12-26 に main（`d8542c1a`）を取り込んだコードと突き合わせた（コードを読んだだけで、試験は足していない）。照合と分類は Claude の読みで、人は確かめていない。
ほかのファイルの行のうち、クライアントの登録の検査で `validate` を名指すもの（`OPRV-8`・`OPRV-10`・`OPRV-43`・`OPRV-73`・`AGCR-6`）と、名指しは無いが登録に掛かる行も、見つけた範囲で下の表に入れた。漏れが無いとは言えないので、#7977 の着手の時点で行とコードを数え直す。issue はどれも同日に open。

表 1: 今の読み込みが `Ok` を返してしまう形（検査が無い）。

| 行 | 足りない検査 | 後で変わりうる形 | 追跡先 |
| --- | --- | --- | --- |
| `OCL-58` の (b) | public クライアントが `introspect_audiences` を持つ登録の拒否。今は集合に変換するだけ | なし | #3062（起動時の検査は #3067） |
| `OCL-58` の (c) | `introspect_audiences` に、登録済みのどのクライアントの宛先にも当たらない値を含む登録の拒否 | 照合する相手（クライアントごとの `aud`）の項目が登録に無い。項目か引数が増えうる | 同上 |
| `OCL-13` の (d) | 宛先ごとの許すネットワーク（CIDR）の検査。項目が無いので、範囲の無い `backchannel_logout_uri` がそのまま通る（`TASK-787` の記録の E-11）。空・読めない値のほか、全体を覆う範囲と、IPv4 を埋め込む 6 範囲に重なる範囲の拒否も要る（同行の 2026-12-03 の追記 3） | 項目の追加。`backchannel_logout_uri` を持つ登録で必須になりうる | #6327 |
| `OCL-15` | RS256 の登録があるのに RSA の現行の署名鍵が無い構成の拒否と、RS256 の登録が 0 件でも載せる方式の鍵が欠ける構成の拒否。読み込みは鍵の有無を受け取らない | 入口の引数か `AuthConfig` の欄 | #3703、0 件の側は #5778 |
| `OCL-40` | 「自社 RP 向け」の印と sector の不一致の拒否 | どの sector が自社 RP 用かを受ける引数か欄 | #2140 |
| `OCL-41` | `client_id` の文字種・長さ（全ての登録）と、自社 RP 用の sector の件数の上限 | 件数の側は `OCL-40` と同じ入力 | #2148・#2147 |
| `OCL-42` | sector の受け口の個数・https・ユーザー情報の検査と、`backchannel_logout_uri` への重ね書きの拒否。sector の登録の型も受け口の欄も無い | クライアントの登録とは別の入力 | #2152〜#2155 |
| `OCL-10` | 「ステートレス検証のみ」の印が無い登録の寿命を L 以内に抑える検査。今 L が掛かるのは `first_party_rp` の登録だけ | なし（対象を広げるかは 9 章の (8)） | #8030（#7976 の答えが前提） |
| `OPRV-7`（`validate` の名指しは無い） | ワイルドカードの `redirect_uri` の登録の拒否。今は `redirect_uris` の中身を見ないので、ユーザー情報・fragment 付き・任意の文字列も通る（`OPRV-7` が登録の拒否を書いているのはワイルドカードだけ） | なし | #3571（受け入れ条件にあるのは https とワイルドカード） |
| `OPRV-8`・`OPRV-73` | 本番で https 以外の `redirect_uri` の拒否 | なし | #3571 |
| `AGCR-6` | エージェント用の refresh の寿命と絶対期限の上限。項目が無い（アクセストークンの寿命は `OCL-7` の検査が掛かる） | 項目か `AuthConfig` の欄 | #2878 |
| `OCL-39`（`validate` の名指しは無く、`OCL-8` の前提が起動時の検査に含める） | sector の識別子の変更の拒否 | 台帳の直前の登録を受ける引数 | #2141 |
| `OCL-29`（名指しは無い。登録の前提） | 自社 RP の認証方式を `private_key_jwt` に限ること。今は `first_party_rp` が真でも、`client_secret_basic` の登録と、認証方式の無い public の登録が通る | 自社 RP の見分け方による | #3047 |
| `OCL-17`・`OCL-23`（名指しは無い） | 検証鍵の解析。今は任意の文字列が通る | 鍵の表現 | #3028（登録の側は #3029） |

空の `redirect_uris` も受理のまま（欠けとみなすかは人の判断待ち。`task-296-client-reg.md` の 3/8）。

表 2: 項目か値の種類が無く、書けば拒否になる形（`Ok` にはならないが、行の機能も使えない）。

| 行 | 今の結果 | 追跡先 |
| --- | --- | --- |
| `OCL-31`・`OCL-16` の `jwks_uri` | `UnknownItem`。https の検査も無い。足すと `private_key_jwt` に `verification_keys` を必須とする条件が変わる | #3054・#3394 |
| `OCL-61` の「トークン交換を許す」の印 | `UnknownItem`。実装の対象外（MS-12） | #3353・#3354（`hold:boundary`） |
| `OCL-19`・`OPRV-43` の `client_secret_post` | `InvalidItem`（方式の値）か `UnknownItem`（項目） | #3562 |
| `OPRV-10` の PKCE を任意にする登録 | `UnknownItem` | #3573 |
| `OCL-15` の範囲外の署名方式 | 型が 2 方式だけなので渡せない。文字列は `InvalidItem` | 文字列からの変換は #3700 |

- 残りの行（`OCL-3`・`OCL-5`・`OCL-7`・`OCL-9`・`OCL-63` と、`OCL-13` の (a)〜(c)・`OCL-10` の印ありの側）は、crate 内の検査がある。上限の値が緩いと効かない点は上のとおり。
- `OCL-8` は、`OCL-39`〜`OCL-41` を含む起動時の検査が全て通ることを前提にしているので、表 1 が残る間はその前提がそろわない。
- `AuthConfig::validate` の `Ok` が保証しない行は `task-726-usage.md` の 5 章にある。この節は登録の読み込みの `Ok` の話で、別に数える。

## 2. 入口の形

| 案 | 形 | 得失 |
| --- | --- | --- |
| A（Claude の案） | 自由関数 `load_registrations(config: &ValidConfig, limits: RegistrationLifetimeLimits, entries: Vec<RegistrationEntry>) -> Result<LoadedRegistrations, RegistrationLoadError>` | 既存の公開 API を変えない。`auth_config` が登録に依存せず、後で別 crate へ移しやすい |
| B | `ValidConfig` のメソッド | 型の縛りは同じ。`auth_config` から `client_registry` への依存ができ、別 crate へ移すときに壊れる |
| C | `AuthConfig` が登録を持ち、`validate` の中で検査する | 起動時の検査が 1 か所になる。`AuthConfig` の形と意味が変わる破壊的変更で、Provider を使わない組込み先にも掛かる |

spec の行が名指す仮称との対応（Claude の読み）: `OCL-7`・`OCL-9`・`OCL-10` を含む 1 章の 16 行の分担は拒否する入口を `AuthConfig::validate`、`SESS-25` は `SessionPolicy::validate`（どちらも仮称。後者に当たる型はコードに無い）としている。`OCL` の行の名指しに近いのは案 C。案 A（案 B も同じ）では、起動時に `validate` と登録の入口の両方を呼び、どちらかの拒否で受付を始めないことを合わせて、行の期待の拒否と読むことになる。この読みでよいかは人が決める（9 章の (7)）。

案 A の呼び方の例（文書の例で、コードには足していない）。

```text
let config = auth_config.validate()?;
let limits = RegistrationLifetimeLimits::new(common_max, first_party_max, stateless_max);
let registrations = load_registrations(&config, limits, entries)?;
```

## 3. 公開する型

| 型 | 公開 | `#[non_exhaustive]` と外からの構築 | `Debug` |
| --- | --- | --- | --- |
| `RegistrationEntry` | する（`new` だけ） | 欄が非公開のため付けない（`LIB-22`） | 固定の文字列 |
| `RegistrationValue` | する | 付ける案（値の種類を足せるようにする）。列挙子は外から作る | 固定の文字列。`SecretString` と公開済みの `SigningAlg` を含む |
| `LoadedRegistrations` | する（`len`・`is_empty` だけ） | 欄が非公開。入口の戻り値だけで得る | 件数だけ |
| `RegistrationLoadError` | する（5 章） | 欄が非公開 | 位置・項目名・種類だけ |
| `RegistrationLoadErrorKind` | する | 付ける。外から作れてよい | 種類の名前だけ |
| 3 つの上限の型 | する（`new(u64)`） | 欄が非公開 | 型名だけ |
| `RegistrationLifetimeLimits`（新しい束） | する（`new` だけ） | 欄が非公開 | 型名だけ |

- どの型にも `Display`（誤りを除く）・`Serialize`・`Default`・`Deserialize` を足さない（`SECR-11`・`SECR-30`）。
- `LoadedRegistrations` の `get`・`iter` と、`ClientRegistration`・getter が返す型（`ClientId`・`ClientName`・`RedirectUri`・`LifetimeSecs`・`VerificationKey`・`SectorId`・`ClientType`・`TokenEndpointAuthMethod`）は crate 内に残す案。公開の利用者がまだ無く、`client_secret_hash` の出口を増やさない。`VerificationKey` の `Debug` は値をそのまま出す（#3028 が未決）。
- 内側の型（`LoadFailure`・`UnknownItem`・`RegistrationRejected`・`CombinationRejected`・`ClientSecretFormRejected`・`BackchannelLogoutRejected`・`LifetimeLimitRejected`・`LifetimeLimitReason`）は公開せず、5 章の形に要約する。
- 項目名の一覧（`CLIENT_REGISTRATION_ITEM_NAMES`。18 項目）は、公開の入口ができた時点で事実上の契約になる。必須の項目を後で足すと破壊的変更になる（7 章）。定数として公開するか、文書だけにするかは伺う。
- 今の 18 項目に無く、行が求めるか、足す見込みのあるもの（名前は決めていない）:
  - 宛先ごとの許すネットワーク（`OCL-13` の (d)）。`backchannel_logout_uri` を持つ登録で必須になりうる。空の一覧と読めない値は行が拒否を求める。項目そのものを省いた登録の扱いは行に明記が無く、範囲の無い宛先を許す既定は置かない案（E-11 と同じ）。
  - `jwks_uri`（`OCL-31`・`OCL-16`）、「トークン交換を許す」の印（`OCL-61`。省略は偽）、クライアントごとの `aud`（`OCL-58` の (c) の照合の相手。`OCL-3` の一覧にも無い）、エージェント用の refresh の寿命と絶対期限（`AGCR-6`）。
  - sector の受け口（`OCL-42`）はクライアントの項目ではなく、sector の登録の欄になる。

公開パスの案（仮称）: `lib.rs` の `mod client_registry` を `pub mod client_registry` にし、入口の関数と上の表の型を `fandhe_auth_core::client_registry` の直下に置く。別名の module と crate 直下の再公開は足さない。下位の module と他の項目は、非公開か `pub(crate)` のままにする。公開済みの `SigningAlg` は今の `signing_alg` のまま。

## 4. 引数

- `ProviderProfile` は公開の引数にしない案。入口の中で `Production` に固定し、開発の区分は #3570 が `ValidConfig` から導く。組込み先が `Development` を直接選べる口は作らない（`DPOL-30`〜`DPOL-32`・`OPRV-73`）。
- 3 つの上限の受け方: (a) 必須の引数（型で取り違えを防ぐ。公開 API の追加だけ。Claude の案）、(b) `AuthConfig` の欄にして未設定を `validate` が拒否する（破壊的変更。Provider を使わない組込み先にも必須になる）。
- どちらでも `u64::MAX` のような値で検査が実質効かなくなる。値は組込み先が定め、本体は持たない（`HOST-19`）。本体が拒否する上端（例: 認証セッションの絶対期限を超える上限を拒否する関係式）を置くかは伺う。推測の値は置かない。

## 5. 誤りの形

- `RegistrationLoadError` の公開の読み出しは `index() -> Option<usize>`・`item() -> Option<&'static str>`・`kind() -> RegistrationLoadErrorKind` と、`Display`・`Error`。
- 設定の側の失敗は `index` を `None` にする。
- 入力の値・一覧に無い項目の名前・秘密値は、今と同じく持たない（`SECR-11`・`SECR-23`）。

`RegistrationLoadErrorKind` の列挙子の案（仮称）と、今の `LoadFailure` からの要約:

| 列挙子 | 要約するもの | `index()` | `item()` |
| --- | --- | --- | --- |
| `MissingItem` | `MissingItem` | `Some` | `Some`（その項目名） |
| `InvalidItem` | `InvalidItem`（登録の項目） | `Some` | `Some`（その項目名） |
| `RepeatedItem` | `RepeatedItem` | `Some` | `Some`（その項目名） |
| `UnknownItem` | `UnknownItem` | `Some` | `None`（項目の位置は `Display` の文にだけ出す） |
| `RepeatedClientId` | `RepeatedClientId` | `Some` | `Some("client_id")` |
| `RejectedValue` | `RejectedItem`・`RejectedClientSecretForm`・`RejectedBackchannelLogoutUri` | `Some` | `Some`（その項目名） |
| `RejectedCombination` | `RejectedCombination` | `Some` | `Some`（その項目名） |
| `ExceedsLifetimeLimit` | `RejectedLifetime`（`SESS-25` を含む） | `Some` | `Some`（その項目名） |
| `InvalidConfig` | 設定の側の失敗（今は `index: 0` の `InvalidItem`） | `None` | `Some("session_absolute_lifetime")` |

## 6. 検査を飛ばせる口

| 迂回路 | 今 | 案での塞ぎ方 | 実装での確かめ |
| --- | --- | --- | --- |
| `SESS-25` を見ない `load_registrations` | `pub(crate)` | 変換と検査の本体を非公開の関数にし、本番から呼べる入口を `&ValidConfig` を受ける 1 つにする。今の試験の呼び出しは `#[cfg(test)]` の包みで受ける | 公開の口の走査、`compile_fail` |
| `#[cfg(test)]` の再公開 | crate 内の試験だけ | `cfg(test)` のまま。feature で開けない | 走査 |
| `LoadedRegistrations` の直接の構築 | 欄は非公開 | `Default`・`From`・公開の `new`・`Deserialize` を実装しない | `compile_fail` と型の否定の試験 |
| `ClientRegistration` の直接の構築 | crate 内 | 公開しない | 同上 |
| `ValidConfig` を作らずに呼ぶ | 作れるのは `validate` だけ | 変えない | 既存の `compile_fail` |
| 緩い上限の値 | 受理する | 4 章の伺い | 境界の負の試験 |
| 開発の区分を選ぶ | `cfg(test)` だけ | 公開の引数に出さない | 公開の署名の確認 |

型で塞げない残り: 登録を読んだときの `ValidConfig` と、後で実行に使う `ValidConfig` が同じであることは縛れない。登録を使う入口を公開する段で、組にした型を受けるかを決める。

## 7. 変わる公開 API と互換

- 案 A と 4 章の (a) は公開 API の追加だけで、既存の型と関数の署名は変わらない（破壊的変更なし）。案 B も追加だけ。案 C と 4 章の (b) は破壊的変更。
- 後から破壊的になりうる点（Claude の読み）:
  - 必須の登録の項目の追加。まず当たるのは、宛先ごとの許すネットワーク（`OCL-13` の (d)）。`backchannel_logout_uri` を持つ既存の登録が拒否に変わる。
  - 入口の引数か `AuthConfig` の必須の欄の追加。台帳の直前の登録（`OCL-39`）、自社 RP 用の sector の指定（`OCL-40`・`OCL-41`）、sector の受け口（`OCL-42`）、現行の署名鍵の有無（`OCL-15`）、照合する `aud`（`OCL-58` の (c)）。
  - 1 章の表 1 の検査を後から足すこと。署名は変わらなくても、`Ok` だった登録が拒否に変わる。項目名は文字列で渡すので、項目や検査の追加は `make api-diff` に出ない。変更記録と破壊的変更の印で知らせる。
  - `crate-provider` への移動。
- 公開の入口の rustdoc に書く文の案（実装の時点の残りに合わせる。1 章の表 1 と同じ範囲にする）:

```text
`Ok` は次を保証しない。
- `client_id` の文字種・長さと、自社 RP 用の sector の件数の上限（OCL-41）
- sector と「自社 RP 向け」の印の一致、sector の変更の拒否、sector の受け口（OCL-39・OCL-40・OCL-42）
- `introspect_audiences` の検査。public クライアントが持つ登録も、登録に無い宛先を含む登録も通る（OCL-58）
- `backchannel_logout_uri` の宛先ごとの許すネットワーク。項目が無く、範囲の無い宛先が通る（OCL-13）
- 載せる署名方式（ES256・RS256）の現行の署名鍵がそろっていること。RS256 の登録が 0 件の構成も含む（OCL-15）
- `redirect_uri` が https であること（OPRV-8）と、ワイルドカードでないこと（OPRV-7）。中身も、一覧が空かどうかも見ない
- 検証鍵が鍵として読めること（OCL-17・OCL-23）
- 自社 RP の認証方式が `private_key_jwt` であること。client secret の登録も public の登録も通る（OCL-29）
- 「自社 RP 向け」の印も「ステートレス検証のみ」の印も無い登録の寿命が L 以内であること（OCL-10）
- エージェント用の refresh の寿命と絶対期限（AGCR-6）
- 渡した 3 つの上限の値が妥当であること。大きすぎる値では、宣言した上限と共通の上限の比較（OCL-7 の (イ)）・OCL-9・OCL-10 の検査が効かない
- 寿命が 0 でないこと
`jwks_uri` は受けない。書いた登録は拒否する（OCL-31）。
```

## 8. 実装で直すもの

- `lib.rs` の `mod client_registry` の公開範囲、`dead_code` の理由、module の説明。
- `crates/core/tests/no_config_reload_scan.rs` の登録の規則（RL5・RL6）が、移した後の型と置き場を見続けること。
- `docs/rules/secret-values/type-list.md` の「crate 内」の記載、`CHANGELOG.md`、`make api-diff`。
- `crates/minimal-host` の起動の処理への結線と、拒否で組み立たない試験。
- 負の試験: 寿命が宣言した上限を 1 秒超、宣言した上限が共通の上限を 1 秒超、寿命が絶対期限を 1 秒超。各境界ちょうどは受理。1 件でも拒否なら全体を拒否。
- 1 章の表 1 と 7 章の rustdoc の文案を、実装の時点のコードと行で数え直すこと。

## 9. 伺うこと

(1)〜(6) の選択肢と代償は #7976 に書いた。(1) 公開するか・時期と置き場、(2) 入口の形と名前、(3) 上限の受け方と本体が拒否する上端、(4) 登録の中身と項目名の一覧を公開するか、(5) 誤りの形、(6) `token_lifetime_secs` の 0 の扱い。

(1) で先に公開する案（Claude の推奨。#7976 の 1 の (i)）の代償:

- 次の 2 つが `Ok` になる状態で出る。どちらも行の要求は有効なままで、満たしていない。
  - 許すネットワークの範囲が無い通知の宛先を持つ登録（`OCL-13` の (d)。#6327）。
  - L が掛からない登録（`OCL-10`。どちらの印も無い登録。#8030）。
- 公開しない場合との差: 公開しなければ、組込み先は `SESS-25`・`OCL-7` の拒否も使えないが、上の 2 つを含む登録に `Ok` を返す公開の口も無い。公開すると、後で検査を足したときに、`Ok` だった登録が拒否に変わる破壊的変更になる。
- 登録を使う入口（`device_authorization` など）はまだ公開でないので、公開した時点では、読み込んだ登録が通知の送出・発行に使われる公開の経路は無い。使う入口を公開する前に、上の 2 つの検査を入れるかを見直す（Claude の案）。

(7) 案 A か案 B のとき、行の名指しをどう読むか（2 章）。#7977 の着手には、この答えも要る。

- (i) 1 章の 16 行（と、登録の検査で名指すほかのファイルの行）の `AuthConfig::validate`（仮称）の拒否を、「`validate` と登録の入口の両方を起動時に呼び、どちらかの拒否で受付を始めない」ことと読む（Claude の推奨。案で、決定ではない）。**緩める向き**で、代償は、組込み先が登録の入口を呼び忘れると、登録の検査が掛からないまま `validate` の `Ok` だけで起動できること。`crates/minimal-host` の結線と rustdoc で示すが、登録を使う公開の入口がまだ無いので、今は型で防げない。
- (ii) `validate` 1 つが拒否する形に限ると読む。代償: 案 C になり、破壊的変更で、Provider を使わない組込み先にも掛かる。
- (iii) spec の行の名指しを先に直す。代償: spec の変更を待つ。直す手順は利用者の指示が要る。

(8) `OCL-10` の「印なし」を、「自社 RP 向け」の印も「ステートレス検証のみ」の印も無い登録まで広げて L を掛けるか（実装は #8030）。

- (i) 広げる（Claude の推奨。案で、決定ではない）。`OCL-10` の期待の文どおりで、厳しくする向き。代償: 自社 RP 向けでないクライアントで、L より長い寿命を使えなくなる。
- (ii) 今のまま（`first_party_rp` の登録だけ）。**緩める向き**。代償: `OCL-10` の期待は満たさないまま残り、残りの扱い（spec の行を直すか、別の受け先）も決めることになる。どちらの印も無い登録の寿命が、宣言した上限・共通の上限・`SESS-25` だけで抑えられる。

(7)・(8) は 2026-12-26 に #7976 の「決めること」の 7・8 に足した。どの答えでも行の要求値は変えない。(1) の答えを出すときは、1 章の表 1 の残りを `Ok` の保証の外に置いたまま公開してよいかも合わせて見る。

## 10. 一次監査（2026-12-26）

- 件数: この変更の分は高 0・中 2・低 5、以前からの分は中 3。
- この変更の分は全て直した。中は、表 1 と rustdoc の文案の `OPRV-7` の漏れと、先に公開する案の代償の書き方。低は、上限の値と寿命 0、`OCL-15` の範囲、`OCL-29` の public、`OCL-13` の範囲の拒否、閉じた issue の読み替え。2 回目の監査は、この変更の分が高 0・中 0・低 3、以前からの分は同じ中 3 件で、低は記録と #7976・#7977・#8030 の文を直した。
- 以前からの分はコードの側の残りで、この変更では直さない。内訳は、`OCL-10` の印なしの側（#8030）、`OCL-13` の (d)（#6327）、表 1 の残りの検査（それぞれの追跡先は表 1。`OPRV-7` は #3571）。
- 監査の結果は安全の確定ではない（`CG-2`）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

## 11. 利用者の答え（2026-12-26 追記）

9 章の問いに、利用者が推奨への一括の答え「推奨で」で答えた（個々の問いへの答えではない。`D-2026-12-26-3` の (3)(r)）。上の章の文は記録した時点のもので、書き換えない。記録したのは Claude で、判断したのは利用者。

| 問い | 答え | 向き |
| --- | --- | --- |
| (1) 公開 | 今の `core` で公開する。1 章の表 1 の検査が無いままの公開になる。2026-12-01 の「crate 内にとどめる」決定を改める | 緩める |
| (2) 入口の形 | 案 A | － |
| (3) 上限 | 3 つとも必須の引数。本体は上端を決めない | － |
| (4) 登録の中身 | 公開しない。件数だけ | － |
| (5) 誤り | 位置・項目名・種類だけ | － |
| (6) 寿命の 0 | `token_lifetime_secs` の 0 を拒否する | 厳しくする |
| (7) 行の名指し | (i)。設定と登録の両方の検査を起動時に呼び、どちらかの拒否で受付を始めないことと読む | 緩める読み |
| (8) `OCL-10` | (i)。どちらの印も無い登録にも L を掛ける。実装は #8030 | 厳しくする |

残る問い（同 (5)(i)。決める人は利用者）: 入口と型の名前、項目名の一覧を定数で公開するか、空の `redirect_uris` の扱い、読み込みに使った設定と実行の設定が同じことの守り方、登録を使う入口を公開する前に検査を入れるか。

- 前の 3 つは、利用者が 2026-12-26 18:00 UTC に、複数の伺いへの一括の答え「推奨で」で答えた（個々の問いへの答えではない。spec への記録は未了）。名前は仮称のまま作り、最初の版の公開の前に確定する。項目名の一覧は文書だけにする。空の `redirect_uris` は今と同じく受ける（代償は、書き忘れが起動時に見つからないこと）。（→ 2026-12-28: 前の 3 つは `D-2026-12-26-4` の (3)(c) に記録された。上の文は記録した時点のもの）
- 後の 2 つは、登録を使う入口を公開する作業の着手の前に伺う（同）。答えが出るまで、登録を使う入口を公開・結線しない（Claude の案）。

代償: (1) は、1 章の表 1 の検査が無いまま登録を読み込めること。(3) は、大きすぎる上限を渡すと一部の検査が効かなくなること。(7) は、登録の検査を呼び忘れても起動できること。表 1 の行の要求は有効なままで、この答えは行の要求とステータスを変えない（満たしたとは扱わない）。

## 12. #8030 の実装（2026-12-26 追記）

11 章の (8) を実装し、1 章の表 1 の `OCL-10` の行は解消した。7 章の文案の「どちらの印も無い登録の寿命が L 以内」の行は #7977 で載せない。9 章の (1) で `Ok` になる 2 つのうち残るのは `OCL-13` の (d)（#6327）。詳細は `task-296-client-reg.md`。

## 13. 実装の結果（2026-12-26 追記・#7977）

- 案 A の入口 `load_registrations` と 3 章の型を `fandhe_auth_core::client_registry` に公開した（名前は仮称）。`SESS-25` を見ない読み込みは `cfg(test)` の `unbound` だけ。`token_lifetime_secs` の 0 は `InvalidItem`。`crates/minimal-host` に `with_registrations` を結んだ。
- 数え直し: 基準 `d8542c1a` の後、`client_registry` と `auth_config` を変えたのは記録の追加（#8056）、`auth_config.rs` の 1 行（#8026）、12 章の実装（#8085）。12 章のとおり表 1 の `OCL-10` の行は解消し、公開の入口は `check_unmarked_lifetime` を呼ぶ。表 1・表 2 の追跡先の issue は open。spec の行は数え直していない。
- rustdoc は 7 章の文案から、寿命 0 の行を外し、空の `redirect_uris` を受けることを足した。
- `screen_access` に同名の公開の列挙 `RegistrationEntry` がある（名前の確定のときの材料）。
- 未検証: `make api-diff`・`make lib-api`（`cargo-public-api` が無い）、実際の組込み先の起動の停止。

2026-12-31 追記（#3563。上の文は記録した時点のもので、書き換えない）: 1 章の表 2 の `client_secret_post` のうち、項目の側は `allow_post` として足し、真は `RejectedValue` で拒否する。認証方式の値に書いた場合は `InvalidItem` のまま。3 章の「18 項目」は 19 項目になった。詳細は `TASK-305` の記録。

## 人の判定

未記入。
