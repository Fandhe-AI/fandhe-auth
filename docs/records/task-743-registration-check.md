# TASK-743 (2/10〜4/10): 接続の登録の検査（#5432・#5433・#5434）

TASK-743 の `-method-check-table` の記録（同じディレクトリ）から移した節（原文のまま）。

## 2/10（#5432）: OIDC の登録の固有の項目の検査

`crates/core/src/external_login/oidc_connection_check.rs` に、表の OIDC の登録の段の固有の 7 行の検査を置いた。表の行を順に回し、検査の無い行は拒否する。名前と置き場は仮称で〔提案〕、人の確認待ち。呼び出し元はまだ無く、`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

OIDC の行の扱い（範囲の分け方は Claude の読みで、決定ではない）:

| 段 | 項目 | 扱い |
|---|---|---|
| 登録（固有） | `Issuer`・`ClientId`・`AllowedSigningAlgorithms`・`JwksUri`・`PkceS256Support`・`ClientSecretMethod`・`DestinationAllowlist` | この段で検査を実装 |
| 登録（共通） | `ConnectionId`・`PluginId`・`DescriptorMethodConsistency`・`SelfIssuerCollision`・`ConfigCheck` | 未実装（#5434） |
| 実行時 | `PkceS256`・`Nonce` | 部品はある（`pkce.rs`・`nonce.rs`） |
| 実行時 | `UnsignedStrengthRejection`・`StepUpSatisfaction` | 判定の部品はある（`oidc_strength.rs`・`reauth_check.rs`）。完了の流れへの結線は未実装 |
| 実行時 | `Iss`・`Aud`・`Alg`・`Azp` | 本体の照合は未実装（#5435・#5436） |
| 契約テスト | OIDC の組の行 | 未実装（割り当ては #5437、実行への反映は #5438） |

読み（Claude の読みで、決定ではない）:

- `PLG-42` が OIDC で許可リスト内と名指すのは `jwks_uri` だけ。discovery の URL と `token_endpoint` の欄も必須にして照合する（`HOST-8` に合わせた厳しい側の読み）。認可のエンドポイントは対象外、userinfo は欄を置かない。
- URL の形の拒否は許可リストの照合が兼ね、別の URL の検査は書かない。
- PKCE は宣言に `S256` の完全一致があれば受ける（`plain` の併記は可）。
- 検査の結果の `Ok` は固有の項目の合格だけを表す。検査済みの型と登録の口は #5434。

試験と変異: 試験は `oidc_connection_check_tests.rs`。`PLG-42` が求める件数の負の試験はここでは満たさない（#5439）。次の 3 つの変異はそれぞれ試験が終了コード 101 になり、戻した。

- 表の OIDC の `JwksUri` の登録の行を外す。
- 署名方式の候補に `HS256` を足す。
- 許可リストの接続 ID の照合を外す。

2/10 の実行結果（2026-12-26。基準は `origin/main` の `b13a9dfa`）:

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6882・failed 0・ignored 330） |
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3906・failed 0） |
| `make secret-scan` | 終了コード 0（0 件） |
| `scripts/check-method-addition.sh` | 終了コード 2（検査不能。M0: `ExternalAuthMethod` の定義が 2 件と数える）。違反は 0。合格ではない。`origin/main` の展開でも同じ出力 |

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は流していない（実行する手段が無かった）。

上の `scripts/check-method-addition.sh` の行の訂正: M0 で止まると表と組の検査（M1・M2）は実行されないので、「違反は 0」は表の側の確認にならない。表の側はこの script では未検証。

## 3/10（#5433）: OAuth 2.0 と SAML の登録の固有の項目の検査

`external_login/` に `oauth_connection_check.rs`（表の OAuth 2.0 の固有の 8 行）と `saml_connection_check.rs`（SAML の固有の 5 行）を置き、3 方式で共有する部品を `connection_check.rs` へ移した（OIDC の振る舞いと試験の期待は変えていない）。名前と置き場は仮称で〔提案〕、人の確認待ち。呼び出し元はまだ無く、`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

| 段 | 項目 | 扱い |
|---|---|---|
| 登録（固有・OAuth 2.0） | `ClientId`・`AuthorizationEndpoint`・`TokenEndpoint`・`UserinfoEndpoint`・`PkceS256Support`・`SubjectSource`・`ClientSecretMethod`・`DestinationAllowlist` | この段で検査を実装 |
| 登録（固有・SAML） | `IdpEntityId`・`IdpVerificationKey`・`AllowedSigningAlgorithms`・`SpAudience`・`AcsUrl` | この段で検査を実装。署名方式の候補は空で、どの値も拒否する |
| 登録（共通） | 共通の 5 項目 | 未実装（#5434） |
| 実行時・契約テスト | 両方式の行 | この段では足していない（#5435〜#5438） |

残りと引き継ぎ:

- `PLG-42` の期待のうち、項目の揃った SAML の接続が登録を通る部分は満たしていない（`D-2026-12-19-12`）。
- 署名方式の候補に値が入ると SAML の固有の検査は通るようになる。登録の口（#5434）の側に SAML を明示して拒む腕が要る。

読み（Claude の読みで、決定ではない。人の確認待ち）:

- OAuth 2.0 は認可のエンドポイントも許可リストと照合する（`PLG-42` が 3 つを名指す）。`HOST-8` の許可リストの一覧に認可のエンドポイントは無い。代償は、Plugin の外向き通信の宛先に認可の URL が加わることと、クエリを持つ認可の URL の提供元を登録できないこと。
- SAML の検証鍵は 1 つの不透明な文字列で受ける。形式・複数の鍵・鍵の交代は決めていない。
- ACS の URL は未設定だけを拒み、scheme などの形は見ていない。SAML の扱いを決めるときに足すかを決める。
- 2 節の「SAML の `state` の運び方」: 全方式で必須の行は変えない。`04-behavior/` に運び方の定めは見当たらない。PoC の SAML の模擬 Plugin は `RelayState` に `state` を載せ、`InResponseTo` と別に扱っている〔モック〕。これに沿えば照合は成り立つと読めるが、確定の根拠にしない。実装は SAML の開始を認める決定の後。

変異（それぞれ `cargo test -p fandhe-auth-core --locked --lib` が終了コード 101 になり、戻した）:

- 表の OAuth 2.0 の `UserinfoEndpoint` の登録の行を外す。
- 表の SAML の `AcsUrl` の登録の行を外す。
- OAuth 2.0 の照合から認可のエンドポイントを外す。
- SAML の署名方式の候補に `RS256` を足す。
- OAuth 2.0 の出所の検査を常に合格にする。

`scripts/check-method-addition.sh` が終了コード 2 になる件（2/10 の節）は、`method_check_tests.rs` の文字列 `"pub enum ExternalAuthMethod {"` を定義と数えることが原因とみる（Plan の段の確認。この段では直していない）。

3/10 の実行結果（2026-12-26。基準は `origin/main` の `133e0037`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3942・failed 0） |
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6939・failed 0・ignored 330） |
| `make secret-scan` | 終了コード 0（0 件） |
| `API_BASELINE_REV=133e0037 make api-diff`（`cargo-public-api` を PATH に足した） | 終了コード 0（比較 4 crate、公開 API のシグネチャの変化 0） |
| `make method-add` | 終了コード 2（検査不能。2/10 の節と同じ M0）。合格ではない |

この後に `oauth_connection_check.rs` の局所変数の名前を `*_endpoint` に揃えた（秘密情報の検査の代入形の誤検知を避ける）。流し直したのは `make lint`・`cargo test -p fandhe-auth-core --locked`（passed 3942・failed 0）・`make check` で、いずれも終了コード 0。

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は未実施（実行する手段が無かった）。

## 接続の残りの URL の長さと scheme（#7788）

`issuer`・`jwks_uri`・`token_endpoint`・`userinfo_endpoint` に、8192 バイトを超える値と小文字の `https://` で始まらない値の拒否を当てる（`PLG-42`。利用者の答え〔2026-12-28 の伺い 67-2。#7788 に記録〕）。

- 部品は `connection_check` の `https_url`。`client_id` と同じ `url_value` を通すので制御文字も拒む（4 つとも、今までも宛先の照合が拒んでいた）。クエリ・パスの条件は足さない。
- OIDC の `token_endpoint` は固有の行が無いので、宛先の行（`DestinationAllowlist`）で拒む。`userinfo_endpoint` は OAuth 2.0 だけの欄で必須のまま。SAML に 4 つの欄は無い。
- `issuer`・`jwks_uri`・OAuth の 2 欄の `http://` などは、宛先の行ではなく欄の行が先に拒む（種類は `NotAllowed` のまま）。
- 検査は crate 内だけで、公開の登録の口は無い。`CHANGELOG.md` は、接続の必須項目の「crate 内の変更」の項に一文足した。

## 4/10（#5434）: 接続の登録の検査の入口と登録の口

`external_login/` に `connection_validate.rs`（`validate_connection` と検査済みの型 `ValidConnection`）と `connection_registry.rs`（`ValidConnection` だけを受ける登録の口）を置いた。全て crate 内で、公開 API は変えていない。名前と置き場は仮称で〔提案〕、人の確認待ち。`PLG-41`〜`PLG-43` を満たしたことを意味しない（`ACPT-7`）。

| 共通の登録の行 | 検査 |
|---|---|
| `ConnectionId` | 空は `ConnectionId::new` が拒む。空白だけの値は検査が未設定として拒む（値は切り詰めない） |
| `PluginId` | `PluginRegistry` で記述子が引ける（`PLG-23`） |
| `DescriptorMethodConsistency` | 記述子の方式と設定の方式が一致する |
| `SelfIssuerCollision` | 外部の `issuer`・IdP のエンティティ ID が自社の発行者の並びと一致しない（`PLG-29`） |
| `ConfigCheck` | 方式の固有の検査を流す。SAML は通っても `MethodNotRegistrable` で拒む |

読み（Claude の読みで、決定ではない。人の確認待ち）:

- `ConfigCheck` の意味は spec に定義が見当たらず、「その方式の設定の検査を全部通ること」と読んだ。
- 自社の発行者と許可リストの値は、引数の並びで受ける。並びが空か空白の要素を含めば方式によらず拒む。OAuth 2.0 は `issuer` を持たないので一致の比較をしない。
- 比較でそろえるのは、前後の空白、scheme と authority の大文字小文字、port の先頭ゼロと空の port、https の `:443`、末尾の `/`。percent-encoding と host の末尾の `.` はそろえない（限界）。`://` の無い値は前後の空白を除いて比べる。
- 接続 ID の重複は登録の口が拒む。検査の側では見ない（保存先から読み直した接続を再検査できなくなるため）。
- 値の有無の確かめは、空白だけの値も未設定として拒む（値は切り詰めない）。
- SAML は署名方式の候補が空のため、`SpAudience`・`AcsUrl` の欠けは署名方式の行が先に拒む。SAML の Plugin は `PluginRegistry` に登録できないので、入口では `PluginId` の行で拒まれる。

走査の表: `crates/core/tests/free_text_judgement_scan.rs` の `CARRIER_CLASSES` に 3 方式の設定の型を `PUBLIC` で足した（74 → 77 行）。`register` の引数が文字列を運ぶ型を持つため。値は有無の確かめ・完全一致・宛先の許可リストの照合に使う。加えて OIDC の `issuer` と SAML の IdP のエンティティ ID は表記をそろえて自社の発行者と比べ、OIDC の `issuer` は discovery の URL の組み立てにも使う。分類は Claude の案で、人の確認待ち。

残り:

- `PLG-42` の期待のうち、SAML の登録が通る部分は満たしていない（`D-2026-12-19-12`）。
- 公開の登録・有効化の API と `disable_connection` との対、公開の `RegisteredConnection::new`・`ExternalRegistration::new` の置き換え、保存先から読み直した接続の再検査の結線、同じ接続 ID の内容の更新（`Q-2026-11-02-13`）は未実装。
- `VerifiedEvidence` と照合（#5435・#5436）、組の割り当て（#5437・#5438）、件数をそろえた負の試験（#5439）。

変異（それぞれ `cargo test -p fandhe-auth-core --locked --lib external_login` が終了コード 101 になり、戻した）: 表の `SelfIssuerCollision` の行を外す、`PluginId` の検査を常に合格にする、方式の一致の比較を外す、`refuse_saml` を素通しにする、登録の口の重複の検査を外す、SAML の署名方式の候補に `RS256` を足す。

4/10 の実行結果（2026-12-26。基準は `origin/main` の `8e8bfbfa`。流したのは `b0234c05c` にレビュー指摘の修正〔コメント・試験・走査の表の理由の文〕を加えた内容。`api-diff` だけは行に書いた別の時点の値）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 3967・failed 0） |
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 6983・failed 0・ignored 333） |
| `make secret-scan` | 終了コード 0（0 件） |
| `API_BASELINE_REV=8e8bfbfa make api-diff`（`cargo-public-api` を PATH に足した） | 終了コード 0（比較 4 crate、公開 API のシグネチャの変化 0）。レビュー指摘の修正の前の値で、修正の後は流し直していない（`cargo-public-api` が見当たらなかった） |
| `make method-add` | 終了コード 2（検査不能。2/10 の節と同じ M0）。合格ではない |

この段のセキュリティの確認は実装者の自己確認だけで、`security-auditor` の監査は未実施（実行する手段が無かった）。

## 8/10（#5438）: 組の割り当てを契約テストの実行に反映

`fandhe-auth-db-tests` の `suite::plugin_report` は、流す組を割り当て表（`suite/plugin/assignment.rs`）から決める。本体（core）と本番の登録の口は変えていない。名前は全て仮称で、人の確認待ち。

置いたもの:

- 組の種類の列挙と、`_` の無い `match` でのケース表への対応（組を足して対応を書き忘れるとコンパイルできない）。
- 実行の後の抜けの確認。割り当て表から求めた表の名前とケースを、結果と比べる。ケースが 0 件の SAML の組は表の名前でしか分からない。ケースは全部の表を合わせて探す（`PLG-13/evidence` は共通の表にある）。欠けは `PluginReport::missing` に入り、`assert_clean` が失敗する。
- `PluginReport::assert_clean_for`。`assert_clean` の後に、契約の版・本体の crate の版・Plugin の ID・方式を完全一致で照らす（`D-2026-12-24-8` の (3)(b)・`D-2026-12-24-9` の (3)(d)）。
- 模擬の組込み先（`crates/third-party-host/tests/plugin_contract.rs`）の登録の流れを `assert_clean_for` に替えた。

設計の判断と限界（Claude の案で、決定ではない。人の確認待ち）:

- 本体の版は引数で受ける。core に公開の版の定数は足さない。`report.core_version()` を渡すと照合の意味が無くなる（型では防げない）。本番のビルドとの差は版と feature の解決の比較（V3。#5240）が受ける。core に定数を置く案は未決。
- 見るケースが無い行は失敗にしない。7/10 の一覧のとおりで、充足ではない（`AUDB-6`・`ACPT-7`）。
- 照合は取り違えを見つけるもので、悪意のある Plugin からの隔離ではない（`PLG-22`）。Plugin の crate の版・出所・能力は見ない。
- `PLG-44` の期待 (3) は、模擬の組込み先で、試験に落ちた Plugin と照合が合わない報告が登録に進まない（0 件）ことを見たところまで（〔仮想〕〔モック〕）。判定の欄: （空欄。人が記録する）
- 組の表の版は別に照らさない（`D-2026-12-24-10` の (3)(a)）。

issue のコメント（#7995 からの引き継ぎ）:

- `CheckId` の載せ忘れの試験は足していない。使い捨てで未使用の列挙子を足すと `cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings` が `never constructed` で失敗した（戻した）。
- `plugin_registry.rs` の注釈は、検査表の置き場を書いた形になっていることを確認した（変更なし）。

変異（終了コード 101 を確かめて戻した）: OIDC のケース表を空にする、2 つ目の組を飛ばす、OAuth のケース表の 1 件目を落とす、欠けの検査を外す、表の名前の比較を外す、4 項目の比較を 1 つずつ外す、`assert_clean_for` の中の `assert_clean` を外す。

残り: 件数をそろえた負の試験（#5439）、使い方の文書と全体の確認（#5440）、V3 と組込み先への求め方（#5240）、SAML の組の入力と確認の記録の版との照合（SAML を扱うとき）。

実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施。

8/10 の実行結果（基準は `origin/main` の `6160499a3`）:

| コマンド | 結果 |
|---|---|
| `make lint`・`make build`・`make check` | 終了コード 0 |
| `make test` | 終了コード 0（passed 7643・failed 0・ignored 391） |
| `make method-add`・`make secret-scan`・`make secret-expose`・`make secret-impl` | 終了コード 0 |
| `make api-diff` | 終了コード 0（`API_BASELINE_REV=6160499a3`。比較 4 crate、公開 API のシグネチャの変化 0。`cargo-public-api` を PATH に足した） |

## 接続の必須項目の追加と OAuth 2.0 の名前空間の照合（#7788）

全て crate 内で、公開 API は変えていない。欄の名前は仮称で人の確認待ち。`PLG-*` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

利用者の決定（2026-12-28 の一括の答え。spec の `D-2026-12-28-3` の (3)(c) に記録）:

- `authorization_endpoint`（送り出す先）と `redirect_uri`（戻り先）は OIDC と OAuth 2.0 の必須項目、`identity_namespace` は OAuth 2.0 だけの必須項目。SAML には当てない（登録の拒否は今のまま）。
- 2 つの URL は `https` で、クエリ・フラグメント・userinfo などが付かないものだけ。欠けた登録は拒否する。
- 影響: OAuth 2.0 の正しい結果が照合を通る。代償: クエリ付きの戻り先は使えない。名前を後から変えると同じ人が別人になる。
- 追加の根拠は `D-2026-12-27-1` の (3)(g)(e)（接続の必須項目）。

利用者の決定（2026-12-28 の答え。#7788 に記録。spec への記録は未了）:

- 名前空間の値の形: 1〜128 文字の英小文字・数字・`.` `_` `-` `:` `/` で、先頭と末尾は英小文字か数字。値は直さずに登録を拒否する。登録後の変更を見つける仕組みはまだ無い（示した代償）。
- OAuth 2.0 で同じ流れのコード交換の印が無ければ拒否する。
- 空白だけの利用者の識別子は拒否する。
- 自社の発行者と同じ名前空間は拒否する。
- 小文字の `https://` で始まらない URL・IPv6 の直書き・末尾ドットのホスト・ポート 0・壊れた `%` は拒否する。
- 制御文字か 8192 バイト超の `client_id` と URL は拒否する。

Claude の案・読み（決定ではない。人の確認待ち）:

| 項 | 内容 |
|---|---|
| URL の形 | 検査の関数は `url_syntax::https_endpoint_ok`。上の拒否のほか、使えない文字も拒否する |
| 名前空間の扱い | 無い・空・空白だけは未設定として拒む。`assertion.issuer()` とはバイト単位で照らす。自社の発行者との比較は `SelfIssuerCollision`（`PLG-29` の比較の形）。秘密値・個人情報を入れない |
| 許可リスト | OIDC の認可の宛先は形だけを見て、外向き通信の許可リストには入れない（ブラウザの行き先）。戻り先も同じ。OAuth 2.0 の認可の宛先は今までどおり許可リストも見る |
| 接続どうしの同じ名前 | 拒否しない。`PLG-29`・`PLG-42` の拒否の条件に無く、外部 Identity の鍵は接続 ID を含む（`IDLK-1`） |
| OAuth 2.0 の流れの照合 | 根拠に流れごとの値が無いので交換の印を使う。印は本体の交換の関数だけが作る。OIDC は `nonce` が照らすので求めず、渡すなら同じ流れに限る。完了の入口は印を渡さない |
| subject | 空白だけは照合で欠落にする（`ExternalSubject` の型は変えない） |

残り:

- 登録簿はメモリ上だけで、保存先から読み直した接続の名前が前と変わっていないかは確かめない。
- 2 つの URL は、まだ開始の認可要求・コードの交換・URL の照合から使っていない（#7788 の続き）。OIDC の discovery が返す認可の宛先との突合も無い。
- OAuth 2.0 の `assertion.issuer()` は Plugin の申告で、提供元の署名は無い。
- 公開の登録の API はまだ無い。
- 完了の入口は交換の印を渡さないので、入口を通した OAuth 2.0 は `EvidenceMissing` で拒否する。印は Plugin の結果と同じ 1 回の呼び出しから得る形で結線する（#7788 の続き）。
- 交換の印と Plugin が返した結果は結び付いていない。Plugin が並行の処理やキャッシュの中で結果を取り違える場合は見分けられない。結び付けは完了の口を公開する PR（#7788 の続き）で扱う。
- 値が単独で上限以下でも、組み合わせや percent-encoding で認可要求の URL が 8192 バイトを超える場合は残る。

監査の後の修正（独立の監査は AI による一次監査で、人のレビューではない。中 1・低 6）: 同じ接続の別の流れの結果が OAuth 2.0 で通る点を交換の印で直し、URL に載る値と subject の拒否、記述の直しを入れた。

陰性対照（検査を 1 つずつ外し、`cargo test -p fandhe-auth-core --locked --lib -- external_ url_syntax` が失敗することを確かめ、戻した）: 名前空間の照合、OAuth 2.0 の名前空間・戻り先・認可の宛先の行、OIDC の戻り先・認可の宛先の行、URL の形のクエリ・scheme・authority の拒否、OAuth 2.0 の自社の発行者との比較。

実行結果（2026-12-28。基準は `origin/main` の `dd6fccd56f87baf3943f8d39dbf3788785ab75d3` を取り込んだ版）。

`a3233b56` の内容で流したもの:

| コマンド | 結果 |
|---|---|
| `cargo fmt --check`・`cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings` | 終了コード 0 |
| `cargo test --locked --no-fail-fast -p fandhe-auth-core -p fandhe-auth-minimal-host` | 終了コード 0（passed 4611・failed 0・ignored 6） |
| `make check` の中身（4 並列で 16 検査） | 終了コード 0 |
| `make secret-scan`・`make secret-expose` | 終了コード 0 |

`a3233b56` では流していないもの:

- plugin-oidc・db-tests・third-party-host の試験。5 crate 全体の試験は CI の結果で見る。
- 変異。監査の前の分は基準が `8520950f` の版、監査の後の 6 件は main を取り込む前の版で流した。内容は、別の流れの交換の印の拒否、OAuth 2.0 の印なしの拒否、空白だけの subject の拒否、`client_id` の制御文字の拒否、値の長さの上限、OAuth 2.0 の `PkceS256` の行（コンパイル時の下限で落ちる）。
- 公開 API の差分の検査。

名前空間の値の形を足した後の確認（2026-12-28。`a3233b56` の上の未コミットの変更。この時点では形の答えはまだ無かった）:

- `cargo fmt --check`・`cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings` は終了コード 0。
- `cargo test --locked --no-fail-fast -p fandhe-auth-core -p fandhe-auth-minimal-host` は終了コード 0（passed 4614・failed 0・ignored 6）。1 回目は 2 件落ちた。接続先の名前の走査（`no_idp_branch_scan`）は試験の値を中立の名前に直した。時間に依存する `not_cutting_off_is_detected` は、単独でも 2 回目の全体でも通った（1 回目は負荷の高い状態）。
- 陰性対照: 上限・文字の種類・先頭・末尾の検査を 1 つずつ外すと形の拒否の試験が落ちることを確かめ、戻した。
- `make check` の中身（4 並列で 16 検査）・`make secret-scan`・`make secret-expose` は終了コード 0。5 crate 全体の試験と公開 API の差分の検査は、この変更の後も流していない。

main `4732388b` を取り込んだ後の確認（2026-12-28。上の実行結果は取り込みの前のもの）:

- 完了の入口（#7168）は交換の印に `None` を渡す。入口を通した OAuth 2.0 が拒否される試験を足した。
- `cargo fmt --check`・`cargo clippy -p fandhe-auth-core -p fandhe-auth-plugin-oidc --all-targets --locked -- -D warnings` は終了コード 0。
- `cargo test --locked --no-fail-fast -p fandhe-auth-core -p fandhe-auth-plugin-oidc` は終了コード 0（passed 4519・failed 0・ignored 1）。
- 陰性対照（1 つずつ無効にして試験が落ちることを確かめ、戻した）: 照合の側の印なしの拒否（入口の試験も落ちる）、交換の印の流れの一致、秘密を引く前の流れの一致。

## 9/10（#5439）: 検査表と照合の負の試験

追加は試験と本節だけ（本番コード・公開 API・依存は不変）。件数の 100 は spec の操作の件数に合わせた試験の量で、要件の値ではない。合格は〔モック〕の範囲で、`PLG-41`〜`PLG-43` を満たした・確定したとは書かない（`ACPT-7`・`CG-2`）。

置き場は照合と登録の入口の試験ファイル末尾の `mod negative_tests`（別ファイルは `start_tests.rs` の階層の走査か `jws_issue` の `typ` の走査が失敗）。

操作ごとの件数と、期待する拒否の分類（完全一致）。「通り」の行は同じ組を ID だけ変えて繰り返す:

| 操作 | 件数 | 期待 |
|---|---|---|
| `PLG-43` (1) 根拠の欠け | 133 | `nonce` の欠けは `PluginRejected`、ほかは `EvidenceMissing` |
| `PLG-43` (2) OIDC の 1 項目の不一致 | `iss` 769・`assertion.issuer()` 769・`aud` 248・`azp` 248・`alg` 159 | `EvidenceMismatch` |
| `PLG-43` (2) 別の流れの `nonce` | 931 | `PluginRejected` |
| `PLG-43` (2) OAuth 2.0 の 1 項目の不一致 | 名前空間 769・発行先 248・識別子 222 | `EvidenceMismatch` |
| `PLG-43` (3) 方式の取り違え | 120（20 通り） | `MethodConfused`（1 通りは `EvidenceMissing`） |
| `PLG-43` (4) 記述子と接続の不一致・記述子なし | 144（48 通り） | `DescriptorMethodMismatch` |
| `PLG-43` (5) 申告だけ | 120（2 通り） | `EvidenceMissing` |
| `PLG-42` (2) S256 なし | 222 | `PkceS256Support` |
| `PLG-42` (2) 署名方式の未指定・候補外 | 157・184 | `AllowedSigningAlgorithms` |
| `PLG-42` (2) 自社の発行者と一致 | OIDC 128・OAuth 2.0 128 | `SelfIssuerCollision` |
| `PLG-42` (2) 許可リスト外 | 120 | `DestinationAllowlist` |
| `PLG-42` (3) SAML の 1 項目の欠け | 160（1 項目あたり 32） | 行だけの口でその項目の `Unset`。入口は `PluginId` |
| `PLG-42` (4) 記述子と設定の方式の違い | 120（4 通り） | `DescriptorMethodConsistency` |

陽性対照と限界:

- 照合の試験は、正しい組で `verify_evidence` が印を出すことを見る（OAuth 2.0 は同じ流れの交換の印を渡す）。
- SAML は登録できないので、項目ごとの欠けは固有の行の口で見る。署名方式の行は候補が空のため、その欠けを見るとき以外は外している。入口で示せるのは登録簿が変わらないことだけ。
- 代替の乱数は周期を持つので、実際に始めた別の流れの `nonce` は 3 件で、残りは自分の値を 1 か所変えた値。
- 検査表そのもの（`PLG-41`）の壊れた表・照合の無い行・行の下限の試験は既にあり、足していない。

変異（`negative_tests::` に絞った実行が終了コード 101 になり、戻して一致を確かめた）: 照合の `iss`・`assertion.issuer()`・`aud`・`azp`・`alg`・`nonce`、OAuth 2.0 の名前空間・発行先・識別子、中身なしの分類、種別の確かめ、`nonce` を持つ流れの OAuth での拒否、記述子の方式（照合・登録）、S256 の完全一致、署名方式の有無と候補、自社の発行者（OAuth 2.0 の名前空間の比較を含む）、OIDC・OAuth の許可リスト、SAML の 5 項目（#7788 の取り込み後に全部流し直した）。

残り:

- SAML の接続に OIDC の根拠を渡す組と、`InResponseTo`・Audience・ACS の URL の不一致（SAML は登録できず照合も無い。`D-2026-12-19-12`）。SAML の署名方式の行の陽性対照と、SAML の登録が通る期待は、候補が未決。
- 完了の入口を通した同じ試験と通し（#7844）、拒否の分類が監査に残ることの確認（#5524）。
- `PLG-43` (3) の OAuth の根拠を OIDC の強度の経路へ渡す例は、経路の件数分は未実施（照合の拒否と、単発の `plg_13_method_swap_does_not_raise` だけ）。
- `PLG-41` の操作 (2)（不変条件 6 件を 3 方式の模擬 Plugin で各 100 件）は満たしていない。
- 使い方の文書と全体の確認（#5440）、人のセキュリティレビュー（`TASK-83`。未実施）。

実装を専門の subagent へ委譲する手段が無く、実装者が行った。セキュリティの確認は自己確認だけで、`security-auditor` の監査は未実施。

9/10 の実行結果（基準は `origin/main` の `4577a44fe`）:

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked` | 終了コード 0（passed 4294・failed 0） |
| `make lint`・`make build`・`make check`・`make secret-scan`・`make secret-expose` | 終了コード 0 |
| `make test` | 終了コード 0（passed 7769・failed 0・ignored 399） |
