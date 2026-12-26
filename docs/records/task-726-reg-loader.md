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
- まだ無い登録の検査: `client_id` の文字種・長さと件数の上限（`OCL-41`。#2147・#2148）、sector（`OCL-39`・`OCL-40`。#2137）、https の `redirect_uri`（#3571）、検証鍵の解析（#3028）。`OCL-8` は起動時の検査が `OCL-39`〜`OCL-41` も通すことを前提にしている。
- 置き場の予定は、`OCL-7`・`OCL-8` が任意の別 crate（仮の呼び名 `crate-provider`。名前・段階・`LIB-15` の判定は未決）、`SESS-25` の関係式が `core`。

## 2. 入口の形

| 案 | 形 | 得失 |
| --- | --- | --- |
| A（Claude の案） | 自由関数 `load_registrations(config: &ValidConfig, limits: RegistrationLifetimeLimits, entries: Vec<RegistrationEntry>) -> Result<LoadedRegistrations, RegistrationLoadError>` | 既存の公開 API を変えない。`auth_config` が登録に依存せず、後で別 crate へ移しやすい |
| B | `ValidConfig` のメソッド | 型の縛りは同じ。`auth_config` から `client_registry` への依存ができ、別 crate へ移すときに壊れる |
| C | `AuthConfig` が登録を持ち、`validate` の中で検査する | 起動時の検査が 1 か所になる。`AuthConfig` の形と意味が変わる破壊的変更で、Provider を使わない組込み先にも掛かる |

spec の行が名指す仮称との対応（Claude の読み）: `OCL-7`・`OCL-9`・`OCL-10` の分担は拒否する入口を `AuthConfig::validate`、`SESS-25` は `SessionPolicy::validate`（どちらも仮称。後者に当たる型はコードに無い）としている。`OCL` の行の名指しに近いのは案 C。案 A では、起動時に `validate` と登録の入口の両方を呼び、どちらかの拒否で受付を始めないことを合わせて、行の期待の拒否と読むことになる。この読みでよいかは人が決める。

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
- 項目名の一覧（`CLIENT_REGISTRATION_ITEM_NAMES`。18 項目）は、公開の入口ができた時点で事実上の契約になる。必須の項目を後で足すと破壊的変更になる。定数として公開するか、文書だけにするかは伺う。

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
- 後から破壊的になりうる点: 必須の登録の項目の追加、台帳との比較（`OCL-39`）や件数の上限（`OCL-41`）で入口の引数が増えること、`crate-provider` への移動。
- 公開の入口の rustdoc に書く文の案: 「`Ok` は、`client_id` の文字種・長さと件数の上限、sector の検査、https の `redirect_uri`、検証鍵の解析を保証しない。」（実装の時点の残りに合わせる）

## 8. 実装で直すもの

- `lib.rs` の `mod client_registry` の公開範囲、`dead_code` の理由、module の説明。
- `crates/core/tests/no_config_reload_scan.rs` の登録の規則（RL5・RL6）が、移した後の型と置き場を見続けること。
- `docs/rules/secret-values/type-list.md` の「crate 内」の記載、`CHANGELOG.md`、`make api-diff`。
- `crates/minimal-host` の起動の処理への結線と、拒否で組み立たない試験。
- 負の試験: 寿命が宣言した上限を 1 秒超、宣言した上限が共通の上限を 1 秒超、寿命が絶対期限を 1 秒超。各境界ちょうどは受理。1 件でも拒否なら全体を拒否。

## 9. 伺うこと

選択肢と代償は #7976 に書いた。(1) 公開するか・時期と置き場、(2) 入口の形と名前、(3) 上限の受け方と本体が拒否する上端、(4) 登録の中身と項目名の一覧を公開するか、(5) 誤りの形、(6) `token_lifetime_secs` の 0 の扱い。

## 人の判定

未記入。
