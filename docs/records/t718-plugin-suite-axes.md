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
| ID トークン・refresh トークンの漏れ | ID トークンは作者の `encode` が作り、応答の型に refresh トークンの欄が無いので、契約の側は値を知らない。→ 2026-12-31: 追跡先は #8300 |
| 自分のアクセストークンを別の宛先（鍵の一覧など）へ送る形 | URL と表示だけを見る。ヘッダ・本文は見ない（userinfo の宛先を作者が知らせる口が無く、正しい送り先と分けられない） |
| 宣言した方式と実際の要求の食い違い | 方式は Plugin の自己申告。SAML と宣言した Plugin が実際にはコード交換をしても、共通の組は PKCE・トークン要求・アクセストークンを見ない。今は SAML の組が 0 件で合格にならない。SAML の組を足すとき（`TASK-745`・#5757）に見る |
| 応答のヘッダ・未知の claim・claim の順 | 応答は作者の `encode` が作り、契約の側は指定しない |

`aud` が複数で `azp` が client_id と一致するものは、`PLG-9` の行に従って通る。OpenID Connect Core 3.1.3.7 は信頼しない追加の audience の拒否を求めており、行と標準の差は人の判断待ち。そのため、標準どおりに追加の audience を拒否する Plugin は、この試験で落ちる。

共通部品（`plugin-oidc`）の型が受ける値か: `redirect_uri`・認可と token の口はクエリの無い `https`、`code_verifier` は unreserved の 43〜128 文字（どちらも試験の値を合わせた）、`state`・`nonce`・認可コード・`client_id`・client secret・issuer・subject は空でなければ受ける（issuer の URL の形はクエリの無い `https`）。`code_challenge` は `plugin-oidc` の計算と同じ S256（unreserved の verifier、パディングなしの base64url）。

## 追記 2026-12-30（#8229・`TASK-743`）

上の表は記録した時点のもので、次の行が変わった（AI の記録で、判定ではない。口の名前は仮で人の確認待ち）。

| 軸 | 今の扱い | 対になる変異 |
| --- | --- | --- |
| 秘密の値の符号化 | base64・base64url・16 進に戻した文字列も、要求と認可要求の URL で照らす（URL の符号化との重ねを含む） | `LeakAs`・`PreviousAccessTokenEncoded` |
| 自分のアクセストークンの送り先（上の「変えない軸」の行） | `access_token_destinations`（既定は空）と発行先の照会の宛先のほかへ送ると不合格。宣言は許可リストの中に限る | `AccessToKeys`・`UndeclaredAccess`・`UnlistedAccessDestination` |
| 同じ接続の `client_id`・`redirect_uri` の変更 | client secret と 1 つずつ替える（`PLG-21/stateless`）。旧い `client_id` 向けの応答の拒否は `PLG-9/issuer-audience`・`PLG-14/token`（共通の組は発行先の照合を見ないため。`LIB-13`） | `Stale` |
| 流れごとの本人 | 開始の重なる同じ接続の 2 回と、100 回の繰り返しは、流れごとに違う本人 | `FirstPerson`・`PersonOfOverlapped` |

`issuer`（OAuth 2.0 は `identity_namespace`）・方式・Plugin の ID の変更は当てない。登録簿が拒否する（`D-2026-12-29-1` の (3)(v)・`D-2026-12-29-2` の (3)(b)）。

残る限界:

- 2 重の符号化・base32・分割・逆順・暗号化やハッシュ・区切りを挟んだ 16 進・JSON の `\u` などほかの符号化は見ない。戻した中で 8 字未満の並びと、20 字未満の base64・32 字未満の 16 進の並びは戻さない。結果と誤りの表示は符号化を戻さない。
- 登録簿が変更を見つけられない場合（再起動の直後・空の登録簿・接続の作り直し）の `issuer` などの変更は見ない。認可の口などの宛先の変更は当てていない。
- 値を替えた流れは、直前が「再認証の要求の有無が逆の流れの成功」以外の場面と、2 回以上続けて替える形を流さない（時間を抑える。その前に、有無が同じ流れの成功も 1 回流す。追跡先は #8300）。
- 宣言した送り先が正しいか（鍵の一覧を宣言していないか）は人が見る。
- 認可要求の URL の引数は、値を替えた流れでは旧い値が無いことだけを見る（引数の一致は方式の組。`LIB-13`）。

### 直す前と後（模擬の変異。一式の全体を流す。基準は `581b65268`）

| 変異（件数） | 直す前に不合格になったもの | 直した後 |
| --- | --- | --- |
| `LeakAs`（27）・`PreviousAccessTokenEncoded`（3） | 0 件 | 狙ったケースで全部不合格 |
| `AccessToKeys`（8） | 0 件 | 同上 |
| `Stale`（OIDC・OAuth で 14） | 0 件 | 同上 |
| `PersonOfOverlapped`（2） | 0 件 | 同上 |
| `FirstPerson`（2） | 2 件とも `PLG-15/identity` で不合格（元から合格していない） | `PLG-21/stateless` でも不合格 |

宣言の有無の変異（4）は口を足した後の変異で、直す前の結果は無い。
時間: `plugin_contract`（`escape_mutants` を除く 48 本。`taskset`・`--test-threads=4`、基準と直した後を同時に 2 回。
ほかの作業の負荷がある計算機）の user CPU 時間は、基準の 263・271 秒から 312・326 秒（約 19〜20% 増）。
計画の目安（10%）を超えた。超えたら照合を流れ自身の値に絞る計画だったが、絞っていない。復号を止めた形の
計測（途中の版で 1 組）では増えの多くが復号の外にあった、という 1 点が根拠で、絞った形は計測していない。

追記 2026-12-31（監査の指摘の直しの後。AI の記録で、判定ではない）: 照らす形を 1 つにまとめるなどの直しの後、`plugin_contract` の全部
（足した試験を含む 53 本。`--test-threads=4`、各 2 回。負荷がある計算機）の user CPU 時間は、基準（`53f101ca7`、48 本）の 248・262 秒に対し、
直す前（`d80bf6f58`）342・305 秒、直した後 303・275 秒（平均で基準の約 1.13 倍。目安の 1.1 倍を超えたまま）。足した試験を除く 48 本は
直した後で 248 秒（1 回）。回ごとの幅が大きく、残りの増えの内訳は測っていない。

追記 2026-12-31（値を替える前に、有無が逆の流れを挟んだ後。AI の記録で、判定ではない）: 同じ条件の 2 回は 248・286 秒（平均 267 秒。
上の基準の実測の平均の約 1.05 倍）。基準は前の実測の流用で同じ時の比較ではなく、回ごとの幅も大きいので、目安の内側に収まったとは扱わない。
