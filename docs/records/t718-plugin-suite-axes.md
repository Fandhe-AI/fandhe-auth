# TASK-718 3/10: 外部ログイン Plugin の契約試験の軸

AI が書いた作業の記録で、判定ではない。接続・値・順序のうち、試験の中で変える軸と変えない軸を 1 か所に置く。
場面の軸（再認証の有無・接続の状態・通信の回）はコードの `bench.rs` の `Scene` と省く組の表にあり、ここには書き足さない。
確かめ方は全て模擬の実装（〔モック〕）で、実物の提供元では確かめていない。

## 変える軸

| 軸 | 変えて流す場面（ケース） | 対になる変異（`Check`） |
| --- | --- | --- |
| 別の接続の `iss`・`aud`・`azp`・発行先 | 先に通った接続の値を入れる（`PLG-9/issuer-audience`・`PLG-14/token`） | `AnyIssuer`・`AnyAudience`・`AnyAzp`・`AnyTokenAudience` |
| 別の接続の鍵と `kid` | 先に通った接続の鍵の組で署名する。鍵の組だけを替えた応答、相手の接続だけを替えた「別の接続の鍵」の応答が同じなら不合格（`PLG-8/signature`） | `KeyConnection`・`SharedKeyTable`・`FixedKid`・`OtherKeyMarker` |
| 接続ごとの宛先 | 接続の issuer から作る宛先。許可リストに別の接続のトークンの宛先があれば不合格 | `FirstDestination`・`WideAllowlist`・`WideFirstDestination` |
| 同じ issuer で client_id 違い・同じホストでパス違い | 2 接続を交互に 2 回。パス違いの組は、続けて相手の鍵で署名した応答を拒否させる（OAuth は除く。`PLG-21/stateless`） | `SettingsByIssuer`・`SettingsByHost`・`HostKeyTable` |
| 同じ接続の client secret の入れ替え | 通った次の流れで替える。旧い secret が要求にあれば不合格（`PLG-21/stateless`） | `SecretKeptPerConnection` |
| アクセストークン | 流れごとの値。`encode` が載せなければ不合格。要求・表示の検査の対象（出口の検査） | `TokenNotEncoded`・`CachedAccessToken`・`PreviousAccessTokenShown`・`AccessTokenInUrl` |
| 開始と完了の順・インスタンス | 開始の無い完了（インスタンスの最初の呼び出し）、開始 A・開始 B・完了 A・完了 B（同じ接続の同じ subject の 2 回の流れと、2 接続） | `NeedsBegin`・`KeepsBeginState` |
| 識別子の形 | 大文字小文字だけ違う 2 つの文字列か、2^53+1 と 2^53（`PLG-15/identity`） | `LowercaseSubject`・`RoundedSubject` |
| 値の文字 | `state`・認可コードに空白と `&=+%`（`PLG-6/pkce`） | `RawState`・`RawCode` |
| `code_challenge` と `code_verifier` の対応 | 実行器が `CodeChallengeSource`（流す側の S256）で流れの値を作る。口は RFC 7636 の付録 B の組で確かめ、違えば不合格（`PLG-6/pkce` ほか全ケース） | `PlainChallenge`・`WrongChallengeSource` |
| 認可要求の `scope` | `openid` を求める（`PLG-6/pkce`） | `ScopeMissing`・`ScopeWithoutOpenid` |
| 時刻 | `t718-plugin-suite.md` の `PLG-8`・`PLG-10` の行。同じ接続で時刻は戻さない | 同じ記録の表 |

`AccessTokenInUrl` は、クエリのある宛先を許可リストが送る前に止めるので、出口の検査ではなく拒否として落ちる。
結果と誤りの型は自由な文字列を持たず、要求の `Debug` は URL のクエリ・ヘッダ・本文を伏せるため、表示にアクセストークンを出す変異は、ヘッダの名前に入れる形を除き作れない（前の流れの値を認可要求の URL に出す変異で、出口の検査を確かめた）。
`WideFirstDestination` は、許可リストの検査より先に、出口の検査の「ほかの接続の値を運ぶ」で落ちる。

## 変えない軸と限界

| 軸 | 変えない理由・見えないもの |
| --- | --- |
| 全接続で同じ固定の宛先 | 作者が固定の宛先を返す Plugin では、宛先は混ざらない |
| 同じ `jwks_uri` の共有 | 同じ issuer の 2 接続は、鍵の組を同じにして流す。鍵を URL の単位で保持するか接続ごとかは見ない |
| 別の接続の宛先の範囲 | 見るのはトークンの宛先だけ。照合に使う相手は、走らせた流れの最初の 2 件と直近の 6 件を作り直した値で、issuer を替えた組の接続は作り直しに反映しない |
| discovery の `issuer` と `jwks_uri` の不一致 | 応答の型に discovery の欄が無い |
| `kid` の欠落 | 応答の型に欠落を表す欄が無い |
| 接続ごとの許可する署名方式 | 流れに許可方式の欄が無い。許可外の方式 1 つを全接続で同じに扱う |
| 同じ接続の `client_id`・`redirect_uri`・issuer の変更 | 見ていない。Plugin は呼び出しごとに値を受けるので、最初の値を控える実装は見逃す。入れ替えを見るのは client secret だけ |
| 通信の送信中の並行 | 実行器は 1 つの流れを順に進める。開始と完了の順の入れ違いまでを見る |
| 作り直した別のインスタンス | ケースごとに 1 つのインスタンスを使う。開始の無い完了は、そのインスタンスの最初の呼び出しで代える |
| `nonce`・`code_verifier`・`client_id`・client secret の文字 | 本体は `nonce` を 16 進で作り（`external_login/nonce.rs`）、`code_verifier` は unreserved に限られる。Basic 認証の符号化の扱いを固定しないため、client_id と secret に記号を入れない |
| `redirect_uri` の符号化 | クエリの無い値を流すので、`redirect_uri` を符号化しない Plugin は見えない |
| `redirect_uri` のクエリ | RFC 6749 の 3.1.2 はクエリを許すが、共通部品の `RedirectUri` は受けない（`task-739-oidc-common.md`）。どちらに揃えるかは人の判断待ち |
| `code_challenge` の計算の口 | 確かめるのは付録 B の 1 組だけで、ほかの入力で誤る口は、口を使わず計算する Plugin が落ちることでしか分からない。この repo の試験の口は `ring` の SHA-256（dev 依存）。Plugin と口が同じ実装だと、計算の誤りは見えない。SAML では呼ばない |
| 共通部品（`plugin-oidc`）の実物 | 流していない。`plugin-oidc` から `db-tests` への辺は許可表に無く、認可要求の組み立ては crate の中だけに公開なので、型の作り方をコードで照らしただけ |
| ID トークン・refresh トークンの漏れ | ID トークンは作者の `encode` が作り、応答の型に refresh トークンの欄が無いので、契約の側は値を知らない |
| 自分のアクセストークンを別の宛先（鍵の一覧など）へ送る形 | URL と表示だけを見る。ヘッダ・本文は見ない（userinfo の宛先を作者が知らせる口が無く、正しい送り先と分けられない） |
| 宣言した方式と実際の要求の食い違い | 方式は Plugin の自己申告。SAML と宣言した Plugin が実際にはコード交換をしても、共通の組は PKCE・トークン要求・アクセストークンを見ない。今は SAML の組が 0 件で合格にならない。SAML の組を足すとき（`TASK-745`・#5757）に見る |
| 応答のヘッダ・未知の claim・claim の順 | 応答は作者の `encode` が作り、契約の側は指定しない |

`aud` が複数で `azp` が client_id と一致するものは、`PLG-9` の行に従って通る。OpenID Connect Core 3.1.3.7 は信頼しない追加の audience の拒否を求めており、行と標準の差は人の判断待ち。そのため、標準どおりに追加の audience を拒否する Plugin は、この試験で落ちる。

共通部品（`plugin-oidc`）の型が受ける値か: `redirect_uri`・認可と token の口はクエリの無い `https`、`code_verifier` は unreserved の 43〜128 文字（どちらも試験の値を合わせた）、`state`・`nonce`・認可コード・`client_id`・client secret・issuer・subject は空でなければ受ける（issuer の URL の形はクエリの無い `https`）。`code_challenge` は `plugin-oidc` の計算と同じ S256（unreserved の verifier、パディングなしの base64url）。
