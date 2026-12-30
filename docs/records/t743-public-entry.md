# 外部ログインの開始と完了の入口を公開する形の案（#7917・TASK-743）

外部ログインの Plugin の口と、開始・完了の入口を公開する形の案と、それへの利用者の答えの記録。公開の口・コード・版は変えていない（版は 0.0.17、起点は `b38a0e6ad`）。
どの行も満たした・確定したとは扱わない（`ACPT-7`）。2 章と 4 章は Claude の案と読みで、利用者の決定は 3 章だけである。
根拠の行は `PLG-1`・`PLG-20`・`PLG-21`・`PLG-39`・`PLG-40`・`PLG-42`・`HOST-17`・`IDLK-11`・`AUDB-73`。

## 1. 今の形（公開が要る口）

パスは `crates/core/src/` からの相対。「crate 内」は組込み先から呼べないことを指す。

| 分類 | 型・関数 | ファイル | 公開 |
| --- | --- | --- | --- |
| 開始の入口 | `start_external_login`・`StartPorts`・`StartedExternalLogin` | `external_login/start.rs` | crate 内 |
| 開始の固定の段 | `begin_external_login`・`BeginPorts` | `external_login.rs` | crate 内 |
| Plugin の開始の口 | `PluginBeginPort`（同期）・`BeginInput` | `external_login/start.rs` | crate 内 |
| 完了の入口 | `complete_external_login`・`CompleteRequest`・`CompletePorts` | `external_login/complete.rs` | crate 内 |
| 本人の引き当てつきの完了 | `complete_linked_login` | `external_login/linked_login.rs` | crate 内。停止の拒否は未実装（`TODO(TASK-267)`） |
| Plugin の完了の口 | `PluginVerifyPort` | `external_login/complete.rs` | crate 内 |
| コード交換の口 | `CodeExchangePort` | `external_login/pkce_exchange.rs` | crate 内。完了の入口には未結線 |
| 接続の登録 | `ConnectionRegistry`・`validate_connection`・`ValidConnection` | `external_login/connection_registry.rs`・`connection_validate.rs` | crate 内 （→ 2026-12-29: 登録簿は公開になった〔#8201〕。`validate_connection` は crate 内のままで、公開の 1 件の検査は `ConnectionRegistry::validate`） |
| 接続の引き当て | `ConnectionLookup`・`RegisteredConnection` の `new` | `external_login.rs` | 公開（検査を通らない値を作れる） （→ 2026-12-29: 2 つとも削除した） |
| 保存と照合の口 | `StateKeyPort`・`FlowStateStore`・`BrowserBindingPort`・`ConnectionStatusLookup`・`CodeVerifierCipherPort`・`NonceDigestPort` | `external_login/` の各ファイル | crate 内 |
| 期限 | `FlowTtl`・`FlowExpiry` | `external_login/flow_ttl.rs` | crate 内 |
| 結果と印 | `VerifiedAuthorizationUrl`・`AcceptedLogin`・`EvidenceMatched`・`ConnectionActiveVerified` | `external_login/` の各ファイル | crate 内 |
| 型だけ公開 | `BeginRequest`・`BeginOutcome`・`FlowState`・`BeginError`・`CompleteError` | `external_login.rs` ほか | 公開（入口は無い） |
| 型だけ公開 | `ExternalAssertion`・`VerificationScope` | `external_assertion.rs` | 公開（`VerificationScope` は crate の外から作れない） |
| Plugin の登録簿 | `PluginRegistry`・`PluginDescriptor` | `plugin_registry.rs` | 公開（記述子だけを持ち、実体は持たない） |
| OIDC の Plugin | `OidcPlugin`（記述子を返すだけ） | `crates/plugin-oidc/src/plugin.rs` | 公開。開始・完了の操作は無い |
| OIDC の部品 | 認可要求の組み立て・ID トークンの検証・`ConnectionJwksCache`（1 接続 = 1 インスタンス） | `crates/plugin-oidc/src/` | crate 内（`token_exchange`・`jwks` の取得の口・`discovery`・`id_token`・`reauth`・`google` は公開） |
| 契約テスト | `PluginUnderTest`（`begin`・`complete`） | `crates/db-tests/src/contract/plugin.rs` | 公開。本番の trait ではない |

## 2. 公開する名前・形・変わる公開 API（案）

「答え n」は 3 章の番号。番号の無い項と、引数の並び・型の置き方は Claude の案で、実装の PR で変わりうる。

### 足す公開の名前

| 名前 | 形 | 根拠 |
| --- | --- | --- |
| trait `ExternalLoginPlugin` | `descriptor`、非同期の `begin`、非同期の `complete`。`make plugin-args` が探す名前 | 操作の名前は答え 94、開始の非同期は答え 96 |
| `BeginInput` | 固定した接続・`state`・`nonce`（OIDC）・`code_challenge`。作れるのは本体だけ | 今の型を公開する案 |
| `CompleteInput` | 固定した接続と流れの値・コールバックの入力・接続の秘密・`code_verifier`・通信の口 2 つ・時計。作れるのは本体だけ | 新しい型。時計は答え 98、口の分離は答え 100 |
| 入口 `begin_external_login` | 検査済みの設定（`ValidConfig`）・今の時刻・要求・接続と Plugin の登録簿・Plugin の実体・口を受け、照合を通った URL だけを返す | 答え 94・95・106 |
| 入口 `complete_external_login` | コールバックの値・今の時刻・時計・口を受け、本人の引き当てまで行う。停止の拒否が入るまで公開しない | 答え 94・103 |
| 進行中の状態の秘密値と保存の口 | 本体が 1 つの秘密値にまとめ、保存先はそのまま出し入れする | 答え 104 |
| 契約テスト用の完了の関数 | 外部の申告だけを返す。型は 6 章の案 | 答え 101 |
| 開始と完了で使う口の trait | 1 章の「保存と照合の口」のうち、組込み先が実装するもの | 公開の範囲は実装の PR で決める |

### 変わる・消える公開の名前

| 対象 | 変化 | 受け持ち |
| --- | --- | --- |
| `RegisteredConnection` の `new`・`ExternalRegistration` の `new` | 検査を通る形に置き換える（破壊的）。公開の `ConnectionLookup` も公開の入口では受けない（非公開にするか消すかは #8201。案） | #8201 （→ 2026-12-29: 済み。`ConnectionLookup` は消した） |
| 接続の設定 | 許す `scope` の範囲が必須項目に増える | 登録は #8201、開始の拒否は #8216（答え 102） |
| `plugin-oidc` の接続ごとの値の `new`（`ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId`・`ConnectionKeySource`・`ConnectionTokenClient` など） | 検査済みの接続から作る形にする（破壊的） | #8202 |
| `OidcPlugin` | `new` が時計のずれの許容値と応答の大きさの上限を受ける。trait を実装する（破壊的） | #8216（答え 97・99） |
| `PluginUnderTest` | 公開した trait に合わせる（破壊的） | #8216 |
| crate 内の `start_external_login` と固定の段 | 固定の段の名前を変え、`start_external_login` を `begin_external_login` にする | #8216（答え 94） |
| crate 内の `PluginBeginPort`・`PluginVerifyPort`・`CodeExchangePort` | trait に置き換える | #7788・#8216 |

## 3. 利用者の答え 13 点

利用者に示した問いと推奨の表（13 問）に対して、2026-12-29 03:07 UTC に「推奨で」という一括の答えがあった。個々の問いへの答えではなく、範囲は示した文まで。
spec への記録は次の回で、この時点では未記録。向きの欄が「記載なし」の項は、示した文に向きが書かれていない。

| 番号 | 答えの中身 | 代償 | 向き |
| --- | --- | --- | --- |
| 94（名前） | 入口は `begin_external_login`・`complete_external_login`、Plugin の操作は `begin`・`complete`（仕様の仮称に合わせる） | 内部の関数を改名する | 記載なし |
| 95（実体） | 今のまま組込み先が渡し、本体が登録済みの内容と全項目を照らす | 内容を偽って名乗る Plugin は見抜けない | 記載なし |
| 96（非同期） | 開始の操作は非同期にする | Plugin を作る側の書き方が少し増える | 記載なし |
| 97（鍵の一覧） | Plugin は 1 つにし、中で接続ごとに分けて持つ | 削除した接続の分が残るので、片付けが要る | 記載なし |
| 98（時刻） | 完了の操作に時計を渡し、検証の直前に読む。入口は今のまま値で受ける | 入口と Plugin で、読む時刻がわずかに違う | 記載なし |
| 99（許容値と上限） | 時計のずれの許容値と、応答の大きさの上限は、Plugin を作るときの設定で渡す | 接続ごとには変えられない | 記載なし |
| 100（通信の口） | 公開鍵の取得に使う口は、ほかの通信と別に渡す（取得は 2 秒で打ち切る決定のため） | 組込み先が口を 2 つ用意する。同じ口を 2 回渡す誤りは防げない | 厳しくする |
| 101（契約テスト） | 完了を直接呼ぶ口（置くことは決定済み）は、外部の申告だけを返し、ログインの成立には届かない関数にする | 本番からも呼べ、接続の状態を見ずに外部と通信できる | **緩める** |
| 102（`scope`） | 接続に許す範囲を登録し、超えていれば開始を拒否する。OIDC では `openid` を必須にする | 接続の必須項目が増える | 厳しくする |
| 103（停止の拒否まで） | 完了の入口と結果の型を公開しない。公開後の完了は、本人の引き当てまで本体が行う | 完了の公開が #2327・#2328 の後になる | 厳しくする |
| 104（状態の保存） | 本体が 1 つの秘密値にまとめ、保存先はそのまま出し入れする。`state` などの生の値は入れない | 保存先は中身を列に分けられず、形式の互換は本体が保つ | 厳しくする |
| 105（公開の順） | 接続の登録（#8201）→ Plugin の口と開始 → 停止の拒否の後に完了 | 途中の版では、開始できてもログインは完了しない | 記載なし |
| 106（開始の戻り） | 本体の照合を通った URL だけ | 組込み先は `state` を記録に使えない | 厳しくする |

番号は、示した文の番号。2 章と 4 章の「答え n」も同じ番号で引く。

示した文に添えた事（番号 96 の別の実装の例は省く）:

- 番号 96: FAPI 2.0 は、認可の要求を先にサーバーへ送る方式（PAR）を必須にしている。同期の口にすると、後で対応するときに互換が壊れる。PAR を採るかどうかは決めない。
- 番号 101: #7917 の条件「接続の確認を飛ばせる公開の口が無い」には、この口はログインが成立しないので反しない、と読むことも一緒に認める形で伺った。
- 番号 102: OIDC の標準は、要求に `openid` を含めることを必須（MUST）にしている。

出典: [RFC 9126（PAR。要求を POST で先に送る）](https://www.rfc-editor.org/rfc/rfc9126.txt)、
[FAPI 2.0 Security Profile（PAR を必須にする）](https://openid.net/specs/fapi-security-profile-2_0-final.html)、
[OpenID Connect Core 1.0 の 3.1.2.1（`openid` は必須）](https://openid.net/specs/openid-connect-core-1_0.html)。

## 4. Claude の読み・案（答えの文に無い細部）

利用者の決定ではない。実装の PR で変えうる。

- trait の引数の型は `BeginInput` と `CompleteInput` の 2 つにまとめる。欄を非公開にし、後から足せる形にする。
- 今の完了の口は、接続の設定・通信の口・時刻・認可コードを渡さず、実装が持つ前提になっている。trait では引数にする。
- 認可コードは `PLG-20` の 6 種の外で、渡す項目に足すことは `D-2026-12-27-1` の (3)(g) で決まっている。行への反映は、実装の前に spec で確かめる。
- 番号 101 の「置くことは決定済み」も同じ (3)(g) を指すと読む。
- 今の完了の口に渡る `ConnectionActiveVerified` は、`flow_state` で `FlowState` 全体に届く。`PLG-20` の範囲に合わせ、`FlowState` に届かない束縛の型に置き換える。
- `VerificationScope`・`code_verifier`・`nonce` の照合の口を流れの束縛の一部と数えるのは、書き手の読みである。許容値と上限を Plugin の作成時の設定に置く形は `PLG-20` の 6 種の外の値を Plugin に持たせることになり、`task-737-plugin-scope.md` の 3(e) の扱いは spec に記録されていない。
- （未定。全体を守る方式と一緒に、#8216 の着手の前に利用者が決める）進行中の状態の中身は、`state` は鍵なしの SHA-256、`nonce` と結び付けの値は比較用の形、`code_verifier` は暗号化した形（`AUDB-73` の読み）にする。今の `FlowState` に `state` は無く、保存の鍵として `StateKeyPort` が作る。検索の鍵と期限は、秘密値の外で保存の口に渡す。
- 期限と `state` のハッシュは秘密値の中にも持ち、消費の後に本体が確かめ直す（`PLG-4`）。既にある鍵を上書きしない契約は変えない。版などの拒否の条件は #8216。
- この照合は取り違えと保存先の実装の誤りを見つけるもので、保存先に書ける人の改ざんは見つけられない（7 章）。DB の復元で消費済みの流れが戻ることも防げず、復元の後の失効し直し（`ORST-23`・`TASK-566`）が受ける。
- `CompleteInput` の時計は `dyn Clock` で渡す。
- 時計のずれの許容値は、今の `ClockSkewTolerance`（0〜300 秒、既定 60 秒）をそのまま使う。応答の大きさの上限に既定値は置かない。
- 入口は `ValidConfig` と今の時刻から期限を中で作り、`FlowExpiry` は公開しない。
- 公開鍵の保持は接続 ID と `jwks_uri` で分け、消した接続の分を消せる形にする（答え 97 の片付け。`PLG-21`）。
- 結び付けの値は、本体が開始の前に別の口で発行し（今の `issue_browser_binding` は crate 内）、発行した値でなければ開始できない（`PLG-2`）。処理 ID も本体が作る。条件は #8216。
- 答えの「外部の申告」の中身は、今の `ExternalAssertion` に当たると読む。ただし型はそのまま返さない案にする（6 章）。
- `BeginOutcome`・`FlowState` は、開始の入口が返さなくなる（答え 106）。型を公開のまま残すかは決めていない。`FlowState` を保存先から組み立て直す公開の口（`TODO(TASK-793)`）は、答え 104 の形なら要らなくなると読む。

## 5. 実装の分け方

| 順 | issue | 中身 | 前提 |
| --- | --- | --- | --- |
| 1 | #7788 | crate の中の結線の残り（完了の側の口の形、コード交換の結線など）。公開はしない | #7757 |
| 2 | #8201 | 接続の登録・有効化を公開する形と、読み直した接続の再検査。`scope` の範囲の登録 | #7788・#7917 |
| 2 | #8202 | `plugin-oidc` の設定を検査済みの接続から作り、件数と長さの上限を置く | #7788 |
| 3 | #8216 | Plugin の trait と開始の入口の公開。契約テスト用の完了の関数 | #7788・#7917・#8201・#8202 |
| 4 | #8217 | 完了の入口の公開 | #8216・#2327・#2328 |

- 答え 105 の順は「接続の登録 → Plugin の口と開始 → 完了」。#8202 は答えの文に無いが、#8216 の issue が前提に挙げている。
- #8216 で公開する trait は 2 操作をそろえる（`PLG-20` の検査の対象）。完了の**入口**と結果の型は #8217 まで公開しない。
- #7917 の受け入れ条件のうち、コードの `TODO(TASK-726)` の追跡先の付け替えは、この記録では行っていない。

## 6. 検査を飛ばせないようにする条件と、その例外

| 条件 | 今 | 守り方と受け持ち |
| --- | --- | --- |
| 検査した設定（`ValidConfig`）を渡さないと開始できない | 期限は `FlowTtl` の `from_config` が `AuthConfig` を受けて作る（crate 内） | 開始の入口は `ValidConfig` だけを受ける。#8216 の受け入れ条件 |
| 検査を通っていない接続から進めない | 開始と完了は `ConnectionRegistry` を受ける（中身は `ValidConnection` だけ）。公開の `ConnectionLookup`・`RegisteredConnection` は検査を通らない | #8201 が登録と読み直しに同じ検査を通し、#8216 の入口はその登録簿だけを受ける （→ 2026-12-29: `ConnectionLookup`・`RegisteredConnection` は削除した） |
| 完了で接続の確認を飛ばせない（`PLG-40`） | `ConnectionActiveVerified` は crate 内で、作れるのは確認の成功だけ | #8216 は完了の入口を公開せず、`CompleteInput` を crate の外で作れないようにする。#8217 は入口の中で確認を流し、公開の引数で省けないようにする |
| 停止された人を通さない（`IDLK-11`） | 未実装 | 拒否（#2327・#2328）が入るまで、`complete_linked_login` の結果を crate の中でもセッションの確立につなげない。#8217 は、引き当てと確立の操作の両方で拒否を確かめてから公開し（`LIFE-51`）、本人なしでは外部の識別情報を返さない |
| 登録した許可リストの外へ送れない（`HOST-8`・`PLG-20`） | `ConnectionOutbound` は公開で、任意の許可リストから作れる | 完了の入口と契約テスト用の関数は絞る前の口を 2 つ受け、本体が検査済みの接続の許可リストで両方を絞る。組込み先が作った絞り込みは受けない（#8216・#8217） |

### 緩める向きの例外: 契約テスト用の完了の関数（答え 101）

以下は Claude の案と読み。

- 通らない検査は接続の状態だけではない。`state` の消費と期限、ブラウザとの結び付け、目的、登録簿と記述子の照合、根拠の照合（`iss`・`aud`・`nonce` など）も通らない（`PLG-1`〜`PLG-4`・`PLG-43`）。
- 今の `ExternalAssertion` は公開の `identity_key` で鍵になり、`IdentityLinkStore` の引き当て・連結に渡せる。そのまま返さず、契約テスト専用の別の型にする。
- `VerificationScope` は今、有効を確かめた印からしか作れない。この関数には印の無い作り方が要る。
- 呼んだ側は申告の接続 ID・`issuer`・`subject` を読めるので、鍵を組み直すことや、本体の外で自分のセッションを作ることは防げない。
- この限界と、上の「接続の状態」のほかに通らない検査は、答えの前に示していなかった。答えの後の 2026-12-29 に利用者へ知らせたが、承認は得ていない（未承認）。限界の全部を示し、#8216 の着手の前に改めて伺う。答えが記録されるまで、この関数を作らない。

受け入れ条件は #8216・#8217 に足した（Claude の案）。

## 7. 限界と、まだ伺っていない点

まだ伺っていない・答えを得ていない:

- 契約テスト用の完了の関数を、6 章の限界の全部を承知で置くか（#8216 の着手の前）
- 進行中の状態の秘密値を、認証付きの暗号か MAC で全体として守るか（#8216 の着手の前に伺う）。採らないなら、保存先を信頼する前提を公開の説明に書く
- 公開鍵の一覧の件数の上限の値（#8202。先行の実装の値を添えて伺う）。応答の大きさや URL の長さで新しい値を決めるときも同じ
- PAR を採るか、いつ採るか
- 接続に許す `scope` の登録の名前と形（#8201。公開の前に伺う）
- 2 章の型の名前・引数の並び・口の trait の公開の範囲。名前は最初の公開までは変えられる扱い（#8216 の受け入れ条件は Claude の案）

限界:

- 本体は、渡された実体が固定した `plugin_id` の Plugin であることを確かめられない（答え 95）。
- 開始と完了に別の登録簿を渡すことは、本体では防げない（登録の後の値の変更は #8201 が受ける）。
- 公開の口が同期で止まる実装・制御を返さない実装は打ち切れない。公開の説明に書く（#8216）。
- 契約テストの既存の利用と、ほかの issue への影響は確かめていない。
- この記録は文書だけで、2 章の形はコンパイルして確かめていない。

## 8. 監査

AI の一次監査の 1 回目は、この記録の分が高 0・中 5・低 5（直した）、以前からの低 1（7 章の限界に書いた）。2 回目（直した版）は高 0・中 0・低 3 で、直した。AI のレビューの P1（番号 101 の限界の承認が無い）には、上のとおり改めて伺う形にした。人のレビューは未実施である。安全の確定ではない（`CG-2`）。

## 追記（2026-12-29・#8201 の 2 本目。上の文は記録した時点のもので、書き換えない）

1 章の表の「接続の登録」の行は、crate 内から公開に変わった（`ConnectionRegistry`・`ValidConnection` と、設定と誤りの型。
`validate_connection` は crate 内のまま）。名前の一覧は `./t743-connection-checks.md` の 6 章。ほかの行は変わらない。
`RegisteredConnection` の `new` と公開の `ConnectionLookup` の置き換えは残る（#8201 の後の PR）。

## 追記（2026-12-29・#8201 の 3 本目。上の文は記録した時点のもので、書き換えない）

2 章の「変わる・消える公開の名前」のうち、保存の型 `ExternalRegistration` の置き換えを行った（`from_valid`・
`from_stored`・読む口）。`ValidConnection` へ直接変える口は置いていない。SAML の行を保存の型で作るために
`ConnectionConfig::saml`・`SamlConnectionConfig` を公開した（登録は拒否のまま）。`RegisteredConnection`・
`ConnectionLookup` の撤去は残る。

## 追記（2026-12-29・#8201 の 4 本目。上の文は記録した時点のもので、書き換えない）

`RegisteredConnection` と `ConnectionLookup` を削除した。公開の変更と限界は `t743-connection-checks.md` の 9 章。

## 追記（2026-12-30。上の文は記録した時点のもので、書き換えない）

3 章の「spec への記録は次の回」の 13 問（番号 94〜106）は、`D-2026-12-29-1` の (3)(c)〜(o) に記録済み。
番号 107〜115 の答えは同 (3)(p)〜(x) にある（どれも一括の答え「推奨で」で、個々の問いへの答えではない）。上で未決・伺い中と
していた点は、次のとおり答えが出た。実装の有無はこの追記では述べない。

| 番号（同 (3)） | 答えの要約 | 上のどの点か |
|---|---|---|
| 107（p） | 途中の状態を本体が丸ごと暗号化し、保存先の改ざんを見つける（厳しくする向き） | 4 章の「未定。全体を守る方式」、7 章の「暗号か MAC」の項目 |
| 108（q） | 契約テスト用の完了の口を、示した限界の全部を承知で置く（緩める向き）。守りは 3 点: 戻り値は契約テスト専用の別の型、受けるのは登録の検査を通った接続だけで通信もその許可リストの中、限界の全部を公開の説明に書く | 6 章の「未承認」、7 章の 1 つ目の項目 |
| 109（r） | 公開の名前は仕様の仮称に合わせ、検査は登録簿にまとめる | 接続の登録の公開の形 |
| 110（s） | 保存する接続は設定の全部 | 保存の型 |
| 111（t） | 読み直しで 1 件でも検査に落ちたら全体を拒否 | 接続の登録 |
| 112（u） | 同じ戻り先の URL を複数の接続で使うことを拒否（厳しくする向き） | 接続の登録 |
| 113（v） | `issuer` と方式の変更を拒否（厳しくする向き）。変えられないものは `D-2026-12-29-2` の (3)(b) も見る | 接続の登録 |
| 114（w） | 許す権限の範囲の項目は `allowed_scopes`。空と重複を拒否し、合計 8,192 バイトまで（厳しくする向き） | 7 章の `scope` の項目 |
| 115（x） | 公開鍵の一覧は 100 件までで、超えたら一覧ごと拒否する（厳しくする向き） | 7 章の件数の上限の項目 |

7 章のうち、PAR を採るか、ほかの型の名前・引数の並び・公開の範囲、応答の大きさや URL の長さで新しい値を決めるときの伺いは、この答えに含まれない。

追記（2026-12-30。上の文は記録した時点のもの）: `CodeVerifierCipherPort` は `FlowCipherPort` に、`SealedCodeVerifier` は `SealedValue` に替わった（`t743-sealed-flow.md`）。
