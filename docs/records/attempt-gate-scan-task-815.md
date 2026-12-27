# TASK-815 4/8・5/8 公開の関数と型、口の実装の走査の記録（#6479・#6480）

`TASK-815`（親 Issue #6475）の記録の続き。1/8〜3/8 は `task-815-attempt-gate.md`。対象は `HOST-26`（Must・検討中）。
走査は判定ではない。`HOST-26` のステータスは変えず、満たしたとは読まない（`ACPT-7`・`CG-2`）。
規則 ID・名前・境界・区分はすべて Claude の案と読みで、決定ではない。

## 結論

- 口（`AttemptGate`）を取らない公開の検証の関数は、**判定待ちの 34 関数と、固定の表のほかの区分の行を除いて 0 件**。
  この 0 件は、候補を「種の型」と動詞で拾った範囲の数である。種の型は次の 19 個（足さない型と理由は「種の型」の節）:
  `PresentedInvitation`・`PresentedReinvitation`・`PresentedRecoveryCode`・`AuthCodeValue`・`PresentedRefresh`・`UserCodeHmac`・`UserCode`・`DeliveredCode`・`InviteValueChecked`・`PresentedSession`・`PendingAuthzKey`・`RegistrationBinding`・`BrowserBinding`・`UntrustedExternalInput`・`IdToken`・`ApiKeyValue`・`CallbackParams`・`PresentedToken`・`SecretString`。
- 固定の表の行のうち、セッションの値・保留の鍵・許可の ID の操作（6 件）は、3/8 の記録の (d) の読みで対象外に置いた。この読みは決定ではない。
- 前段を通ったことを示す公開の型は、**判定待ちの 2 型**（`InviteValueChecked`・`InviteStartAccepted`）を除いて 0 件。
- 口の答え（`AttemptDecision`）を返す・持つ公開の型と関数は、定義と `AttemptGate::admit` の戻り値を除いて 0 件。
  `AttemptDecision::Allow` が誰でも作れる公開の値であることは判定待ち。

## 走査（`crates/core/tests/attempt_gate_scan/`）

範囲は `crates/*/src` のうち試験専用の crate を除く全て（表に無い crate は本番）。`#[cfg(test)]` の項目と別ファイルは除く。
除く一覧は `scripts/check-crypto-primitives.sh` の `TEST_ONLY_DIRS` を読み、本番の 6 crate と試験専用の 9 crate を試験で固定する（stub の 1 crate は `core` に名前を書けないので、件数と名前の終わりで見る。ほかは名前で見る）。「公開」は字句の `pub` と `pub trait` のメソッド。
`include!`・`#[path]`（`cfg_attr` の中も）・閉じない形・引数の並びをマクロの変数で受ける `fn` は検査不能として落とす。
除くのは、確かに試験だけと言える形に限る（`production.rs`）。

- `#![cfg(test)]` でファイル全体を除くのは、先頭の内側の属性の並びにあるときだけ。ほかの位置は検査不能。
- 囲み（mod・関数・マクロなど）の中で別ファイルを指す試験の mod、試験の mod の中のさらに囲みの中の `mod 名;`、マクロの中の `mod 名;`、crate の根のファイル（`lib`・`main`・`bin`）を指す試験の mod は検査不能。
- 試験の mod の宣言が指すファイルでも、同じパスの mod を本番でも（インラインを含む）宣言していれば除かない。
- マクロの中の `#[cfg(test)]` は、マクロが捨てうるので除かない。
- 本番の crate の `Cargo.toml` で根のファイルの場所を変える形は、試験で落とす。

試験は `make test` で流れる。

| 規則 | 内容 |
| --- | --- |
| G1 | 候補（提示の秘密の型〔種の型〕を受けるか返す、`SecretString` 以外の種の型を欄に持つ公開の型を受ける、または名前の最初の語が検証の動詞。種の型を型に含む公開の定数・static、種の型を受ける関数の型を欄に持つ公開の型、検証の動詞の名前を付ける公開の再輸出も含む。第 1 引数の `self` は、指す型を受けると数える）は、口を引数に取るか固定の表（`table.rs`）にある。種の型の別名（`type`・`use .. as ..`。非公開を含む）と、囲みの `impl`・`trait` の型引数・`where` も同じに数える。`SecretString` は署名に直接か別名で現れる場合だけで、欄に持つ型へは広げない（限界） |
| G2 | `AttemptDecision` が公開の署名・欄・別名・再輸出・定数・trait の実装に現れない |
| G3 | 口を取る公開の関数（囲みの `impl`・`trait` の型引数・`where` で取る形を含む）と戻り値を固定（今は `check_invite_value` だけ）。口を戻り値で渡す公開の関数・公開の trait のメソッドは 0。口を欄か型引数に持つ公開の型（非公開の型を挟む形を含む）、口を継ぐ公開の trait、口の別名は 0。通った後の 2 型は欄が非公開の struct（unit・enum・公開の欄は違反）で、返す・受け取る関数（`self` で受けるものを含む）も固定し、欄・変換・別名は 0、derive は `Debug` だけを許す。名前に `passed`・`admitted`・`admission` の語を持つ公開の型・trait・別名・定数、`AttemptGate` で始まる公開の名前、口と同じ名前の別の型は 0 |
| G4 | `InviteLookup` が公開でなく、再輸出されない（#7982 で意図して直す） |

- 動詞は `verify`・`check`・`consume`・`redeem`・`exchange`・`validate`・`authenticate`・`match`・`judge`・`decide`・`accept`・`confirm`・`complete` と三人称の形。語の単位で見る（`checked_add` は入らない）。`complete` は計画の動詞に足した（3/8 の記録の `complete_recovery` を拾う）。
- 非 async で戻り値が型そのものの `new` は、値を型に入れるだけとして表に要らない（15 件）。`Option`・`Result` で返す `new` と async の `new` は、候補なら表に要る（足した 17 行は、本体を読み、値の形だけを見て照合しないと読んだもの）。
- 走査したのは 342 ファイル・公開の関数 1280 件（マクロの呼び出しに渡す `fn 名` の 19 件を含む）。表は 170 行。空振り防止の下限は、ファイル 308・公開の関数 1150・表に要らない `new` 13（実数の約 9 割）。
- 欄や型引数に種の型を持つ型は、公開でなくても数える（公開の型が非公開の型を挟む形を拾う）。可視性の印が無い名前は、定義した module とその子孫のファイルの中だけで数える。
- `fn 名` の後ろが `(` か `<` でない形は、マクロの定義の照合部か呼び出しに渡す名前なので、関数宣言と読まない。渡す名前は動詞の判定だけに掛ける。マクロの中に普通に書いた関数・型・`impl` は、外と同じに読む。
- `self` で受ける形を数えると、値を読み出すだけの関数が候補に入る。戻り値も見るので、秘密の値を返すだけの関数も入る（合わせて 64 件）。除外の規則は作らず、本体を読んで表の行にした（足し忘れは走査が落ちる）。

## 種の型

種の型は、外から提示された秘密の値を、秘密値の型で包んで受ける型とする（Claude の読み）。`core`・`client`・`plugin-oidc` の公開の型を一通り見て、監査の指摘の `PresentedSession`・`PendingAuthzKey` のほかに次を足した。

- `RegistrationBinding`・`BrowserBinding`: ブラウザが提示する結び付けの値。
- `UntrustedExternalInput`・`IdToken`: 外部 IdP から受けた検証前の値。
- `ApiKeyValue`・`CallbackParams`・`PresentedToken`: 今は `pub(crate)` の型。公開にしたときに候補へ入るように先に置く。

先に置く型を選んだ基準（Claude の案）は、`pub(crate)` の型のうち、外から提示された値を照合の前に受ける入れ物で、照合の関数が引数に取るもの。
初めから種の型にある `UserCode`・`DeliveredCode` も `pub(crate)` である。基準に近いが置いていない型は次の 3 つで、公開にする段で見直す。

- `StateId`（`passkey_state.rs`）: 保存した state を引く ID で、発行にも使う。直接受ける関数は `consume_state`・`consume_finish_state_id` で、公開にすれば動詞で候補に入る。要求の型（`passkey_add.rs`・`invitation/finish.rs`）の欄にもある。
- `ProofSite`（`dpop/verifier.rs`）: 提示の場所を表す列挙。access token を欄に持つ。
- `StartRequest`（`device_authorization.rs`）: 形の検査を通った後の要求。`client_secret` を持ちうる。

足さない公開の型と理由:

| 型 | 理由 |
| --- | --- |
| `SessionId` | 秘密値の型で包むが、定義の文でセッションの値そのものを入れないとする内部の識別子。値との関係は未決（`TASK-213`）で、値から導く形に決まれば見直す |
| `SessionHandle` | 秘密値の型で包むが、定義の文で認証に使わないとする識別子。対象を指すだけで、権限の証明にならない。秘密値に含めるかは未決 |
| `WebauthnStateId`・`DeviceRequestId`・`FirstPasskeyGrantId`・`AuthCodeGrantId`・`RecoveryCodeId`・`RefreshJti` など | 秘密値の型で包まない識別子。3/8 の (d) は許可の ID を受ける操作を挙げない側に読む。`consume_webauthn_state`・`exchange_device_request` は動詞で候補に入っている |
| `StateToken`・`PendingAuthzNonce`・`PendingAuthzState` | 本体が作って渡すか、保存して返す値で、提示を受ける型でない |
| `NewRefresh`・`NewRecoveryCode`・`RecoveryCodeReissue`・`IssuedTokenSet`・`RenewedTokens`・`StoredRefresh` | 発行した値か、受け取って保存する値 |
| `WebauthnStatePayload`・`WebauthnState`・`SessionValueHash` | 保存する本体と保存用のハッシュ |
| `ConnectionSecrets`・`OutboundRequest`・`OutboundResponse` | 自分の側の秘密と通信の入れ物 |

足さない型でも、`SecretString` を署名に直接書く関数と、動詞で始まる関数は候補に入る。

## 表の区分

| 区分 | 件数 | 内容 |
| --- | --- | --- |
| 判定待ち | 34 | 下の一覧 |
| 値を型に入れるだけ | 19 | `OutboundRequest::with_header`・`with_body` と、`Option` で返す `new` 17 行 |
| 値を読み出すだけ | 64 | 種の型と、それを欄に持つ型の、`self` を受けて値を返す関数。秘密の値を返す関数 |
| 対象外の読み | 6 | セッションの値 3・保留の鍵 2・許可の ID 1 の操作（3/8 の (d)） |
| 契約テストの部品 | 47 | `db-tests` の準備・読み戻し・中断の注入・競合の実行と記録・結果の判定 |

判定待ちの 34 関数（秘密の値・ID の操作とその部品 18、動詞か引数の型で候補に入ったもの 16）:

- `decide_invite_start`（#7982）
- 保存の操作 13: `consume_recovery_code`・`find_recovery_code_owner`・`start_recovery`・`complete_recovery`・`redeem_invitation`・`redeem_reinvitation`・`record_registration_attempt`・`match_registration_attempt`・`exchange_auth_code`・`rotate_refresh`・`revoke_refresh_lineage`・`exchange_device_request`・`consume_webauthn_state`
- `AuthCodeGrant::matches`・`plugin-oidc` の `exchange_code`
- `client` の `SessionRefresher::run`・`RefreshRequestPort::request_refresh`（利用側が保存中の refresh を Provider へ送る入口と口。本体は照合しないが、3/8 の記録に読みが無い）
- 発行した値の書き込み 3: `issue_auth_code`・`insert_unique_user_code`・`hold_pending_authz`（新しい行の保存で、提示された値の正しさは答えない）
- 設定・規則の判定 12: `AuthConfig::validate`・`csrf_gate` の `decide`・`LedgerEntryKind::accepts_actor`・`OutboundAllowlist::check`・`check_plugin_resolution`・`RecoveryInputField::check_placement`・`RecoveryScreen::check_field`・`validate_return_to`・`ScreenAccessRule::decide`・`RegistrationEntryRule::decide`・`SecurityHeaders::check_response`・`plugin-oidc` の `verify_connection_discovery`
- 送出の完了の記録 1: `RevocationStore::complete_outbox_notice`

後ろの 3 項の 16 関数は、動詞か引数の型で候補に入った。前の版は Claude の読みで対象外に置いていたが、3/8 の記録・#6475 と #6479 のコメント・spec の決定に、
`HOST-26` の対象に入るかの読みが見つからないので、判定待ちに移した。

`record_registration_attempt`・`revoke_refresh_lineage`・`matches`・`exchange_code` は 3/8 の一覧に無く、Claude の読みで判定待ちに倒した。

3/8 の (b)（`verify_registration_finish`・`complete_registration`・`verify_api_key_recorded`）は `pub(crate)` なので対象外。公開にすると候補に入って落ちる。

## 利用者への伺い（答えはまだ無い。推奨は付けない）

1. `InviteValueChecked` を「前段を通ったことを示す公開の型 0 個」（`D-2026-12-22-11` の (3)(c)）に数えるか（`D-2026-12-26-1` の (5)(b)）。`InviteStartAccepted` も口の許可の後にしか得られないので、同じ伺いに含める（Claude の読み）。
2. 口を取らない `decide_invite_start` の扱い。今は 2 段の形で受け入れ済みで、まとめるのは #7982（`D-2026-12-26-1` の (3)(c)）。
3. 公開の保存の操作を検証の関数に数えるか（3/8 の伺いの 4）。`matches`・`exchange_code`・`SessionRefresher::run`・`request_refresh` も同じ問いに含める。
4. 誰でも作れる `AttemptDecision::Allow` を「0 個」に数えるか。走査は `admit` の戻り値を除いている。
5. 動詞で候補に入った設定・規則の判定 12 と送出の完了の記録 1 と、発行した値の書き込み 3 を、検証の関数に数えるか。

この段が閉じた後の追跡先は親の #6475。

## 限界

- 外部 crate の型の中身、外部 trait の実装の引数、derive 以外の属性マクロが足すコードは見えない。
- マクロが組み立てる名前は見えない。たとえば `pub fn $name()` を持つマクロに `m!(verify_x)` と渡すと、`verify_x` は候補に入らない（引数に種の型が書いてあれば入る）。`m! { fn a / verify_b .. }` の `verify_b` も見ない。
- 型は名前の字句だけで見る。同じ名前の別の型は区別しない（違反の側に倒れる）。非公開の名前の範囲はファイルの単位で、ファイルの中の `mod { .. }` は分けない。
- 自作の trait を挟む形は見えない。たとえば `PresentedRefresh` を返すメソッドを持つ trait を境界にした `fn take<T: HasRefresh>(v: T)` は、動詞で始まらなければ候補に入らない。
- `use` で `Debug` の名前に別の derive を取り込む形は、許した `Debug` と区別しない。
- マクロの定義の中で、`fn` の前の修飾子を繰り返しで書く形（`pub $($c)? fn`・`$(pub)? fn`・`$($v)* fn`）は公開と読めず、候補に入らない。今のソースには無い。
- マクロに名前だけを渡し、展開で `mod 名;` を作る形（`m!(a)`）は見えない。同じ名前の `#[cfg(test)] mod a;` があると、本番の `a.rs` を除く。
- 項目に付けた属性マクロが `#[cfg(test)]` を捨てる形は見えず、その項目を試験として除く。
- `SecretString` を欄に持つ公開の型は、種の型を除き G1 の候補に広げない。たとえば `SecretString` の欄を持つ型を後から足し、動詞でない名前の関数で受けると、走査は通る。広げると表に無い違反が 156 件増え（2026-12-26 に、非公開の型を挟む形も含めて一時的に広げて数えた）、区分を決めていない。
- 表の `$name::new` の行は、`opaque_secret!` マクロの定義の中の `new` を字句で読んだもの（型の名前はマクロの変数の `$name`）で、マクロが作る型ごとには見ていない。
- 戻り値が型そのものの `new` の中で照合しても見えない。表は（ファイル・型・関数名）で持つので、載った関数の引数・戻り値・本体の変更も見えない。
- 種の型を受けも返しもせず動詞で始まらない関数（`&str` や `&[u8]` で値を受ける別の動詞）は候補に入らない。
- `pub trait` のメソッドの `self` は trait の名前と読み、実装する型は見ない。`impl Trait for 型` の中のメソッドも公開の関数に数えない。
- 口を引数でなく、囲みの `impl`・`trait`、型の欄、継いだ trait、別名で受ける形は、どれも G3 の違反になる。要る形が出たら、人が見て固定の一覧に足す。`Option` で包んだ口は見分けない。
- 通ったことを示す型を名前で見分けるのは、`passed`・`admitted`・`admission` の 3 語だけ。たとえば口を取らない `fn enter() -> Option<Ticket>` が返す `Ticket` のように、この語を含まない名前の型は見つけない（口を取る関数が返す形は、戻り値の固定で落ちる）。
- 外部 crate の関数を、名前を変えずに公開で再輸出する形は見ない。
- 口を引数に取ることは、検証の前に 1 回呼ぶことを示さない。前段の制限があるとも読まない（`D-2026-12-03-20` の (4)(c)(i)）。呼び出しの試験は #6481 など。
- 方式の crate を足した場合の網羅は #6482、許可を返す公開の実装は #6480、使い回しは #6481、CI の確かめは #6483。
- 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

## 検証の結果（2026-12-26。`origin/main` の `b13a9dfa` を取り込み、レビュー指摘の直しを載せた作業ツリー）

- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（22 passed・0 failed）。
- `cargo test -p fandhe-auth-core --test free_text_judgement_scan --locked`: 終了コード 0。
- `cargo fmt --check`・`cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings`: 終了コード 0。
- 2026-12-26 の一次監査: 高 0・中 2・低 4。中のうち 1 件（種の型の漏れ）と低の A-2・A-3・A-5 を直した。残る中 1 件は、判定待ちを除いた 0 件であることで、利用者の判定待ち。
- 2 回目の監査: この変更の分は高 0・中 0・低 6。A-4 を除く 5 件を直した。以前からの分の中 1 件（判定待ちを除いた 0 件であること）は利用者の判定待ち。
- 3 回目の監査: この変更の分は高 0・中 0・低 1（書き込み 3 行の区分の基準の違い）で、3 行を判定待ちに移した。以前からの分の中 1 件は変わらない。
- PR #8054 の AI レビューの 4 件（ファイル全体の属性の位置・同名の mod の切り替え・型引数の名前・囲みの中の試験の mod）と、同じ考え方の抜けを直した。
  この分は、直しを 1 つずつ戻すと自己試験が落ちることを確かめた。走査の件数（342・1280・15）、表の 170 行、判定待ちの 34 行は変わらない。
- それより前に足した自己試験は、直す前の実装で検出できないことを先に確かめた。
- 対照: 実物のソースに違反を 1 つずつ足すと、どれも走査が落ちる。全て元に戻し、差分が無いことを確かめた。
  - レビューの指摘の形: 口を取らない `verify_injected`、種の型の別名、関数と `impl` の `where` の `for<'a>`、マクロの呼び出しの中の公開の関数、raw 識別子の欄の後ろの公開の関数、許していない derive。
  - 監査の指摘の形: `PresentedSession`・`PendingAuthzKey` を受ける関数、口を持つ公開の型、囲みの `impl` で口を受ける関数、口を継ぐ公開の trait、口を戻り値で渡す公開の trait のメソッド、公開の定数の関数、検証の名前を付ける再輸出。
- `make lint`・`make build`・`make test`・`make check`・`make secret-scan`: コミットの前に main のセッションが流した結果は PR 本文に書く。
- 2026-12-26 の追記（`TASK-718` 3/10・#5233。上の数は記録した時点のもので、書き換えない）: 外部ログイン Plugin の契約試験の 10 関数（`PluginUnderTest::begin`・`complete`、`PluginFlow` の値を読み出す 5 つ、`IdpAnswer::nonce`・`access_token`、`CodeChallengeSource::code_challenge`）を、「契約テストの部品」の行に足した。`db-tests` は本番の依存に入らず、提示された値の検証をしない（Claude の読み）。走査の規則・判定待ちの 34 行・下限は変えていない。

## 追記: 招待の発行の操作の 9 行（TASK-245 1/8・#1724）

上の件数は記録した時点のもので、書き換えない。表は 170 行から 179 行、判定待ちは 34 から 35 になった。外部ログイン Plugin の契約試験の 10 行（#5233）と合わせると 189 行。

- 判定待ち（1 行）: `InvitationStore::issue_invitation`。発行した値の書き込みで、ほかの `WRITE` の行と同じ扱い（Claude の読みで、判定は利用者）。
- 値を型に入れるだけ（1 行）: `InvitationIssuance::new`。期限と発行の時刻の順を見るだけで、照合しない。
- 読み出し（4 行）: `InvitationIssuance` の `acting_session`・`contact`・`expires_at_ms`・`invitation`。
- 契約テストの部品（3 行）: `InvitationIssueReadBack::count_invitation_rows`・`InvitationInterruptedIssue::issue_invitation_interrupted`・`InvitationInterleavedRevocation::issue_invitation_with_interleaved_revocation`。

追記（#7952）: `SessionHandle` の 2 行を消して 187 行になった。詳細は `task-231-list-handle.md`。

## 5/8 口の実装と許可を作る箇所（#6480）

対象は `HOST-26`（Must・検討中）。走査は判定ではなく、ステータスは変えない（`ACPT-7`・`CG-2`）。
規則 ID（G5・G6）・名前・「非公開の型への実装も 0 件に含める」は Claude の案で、人の確認待ち。変更は試験と記録だけで、公開 API と依存は変えていない。
口の形は「検証の関数が `AttemptGate` を引数で受け、自分で 1 回呼ぶ」で、持ち回る値は無いので、この段の 0 件は口について数える。

### 3 つの 0 件と確かめる仕組み

| 本番（試験専用でない `crates/*/src`）で 0 件にするもの | 仕組み |
| --- | --- |
| 許可を返す公開の `AttemptGate` の実装 | G5（実装を、指す型の可視性によらず 0 件にする）・G6（許可を作る箇所）・`types.rs` の否定の試験 |
| `AttemptGate` の既定の実装 | G5（trait は `attempt_gate.rs` に 1 つ、メソッドは本体の無い `admit` だけ）・`attempt_gate.rs` の `compile_fail` |
| 口を通らずに検証へ進む公開の経路（下の「範囲の外」と「判定待ち」の分を除く） | 4/8 の G1〜G3 と G5・G6 の組み合わせ（新しい表は作らない） |

- G5 は総称の実装・`&T` や `Box<T>` への委譲・feature や `cfg(any(test, ..))` で切る実装・マクロの定義や呼び出しの中（繰り返しを含む）の実装も、字句の `AttemptGate for`（間に `<..>`・`::<..>` を挟む形を含む）が現れれば同じに数える。
- G6 は `AttemptDecision` を名指すファイルの `Allow` のうち、定義の列挙子と `match` の腕のパターン `AttemptDecision::Allow =>` のほかを違反にする（`Self::Allow`・`<AttemptDecision>::Allow`・再輸出も落ちる）。
  腕と数えるのは、パスの直前が `{`・`,`・`}` で、直接の囲みが `{`、どの囲みもマクロの呼び出し・定義でない形だけ。or パターンの後ろ（`X | AttemptDecision::Allow =>`）やマクロの中の `match` は、正しい形でも違反の側に倒す。
  列挙子は `Allow`・`Deny` の 2 つ、derive は `Debug`・`Clone`・`Copy`・`PartialEq`・`Eq` に固定し、`AttemptDecision` と `attempt_gate` の glob の `use` は置かない（glob は名前の出所を字句で追えないため）。
- 口を通らない経路の読み: 本番に口の実装と許可を作る箇所が無ければ、口を受け取らない公開の関数は、口を求める検証の関数に渡す口を作れない。通った後の 2 型を作る箇所が各 1 つであることは `tests/invitation_registration_paths.rs` が見る。
- 孤児規則により、`core` の外の crate が `AttemptGate` を実装できるのは自分の型だけである。本番の crate の実装は、マクロが作るものを除き、走査する字句に現れる。
- `types.rs` は、試験用の口を陽性対照に、`()`・`bool`・`AttemptDecision`・`AttemptKind`・`&'static`／`Box`／`Arc`／`Option` で包んだ口・関数ポインタが口を実装しないことと、`AttemptDecision` に `Default`・`From<bool>`・`From<()>`・`FromStr`・`Deserialize` が無いことを型で見る。有限の一覧で、0 件の証明ではない。

### 範囲の外

- 組込み先の実装が実際に計数しているか。回数・上限・待ち時間が効くことは組込み先が確かめる。
- 組込み先が常に許可する実装を渡すことは、型でも走査でも防げない。口があることを、前段の制限があることと読まない（`D-2026-12-03-20` の (4)(c)(i)）。

### 判定待ち（動かしていない）

判定待ちの関数 35（4/8 の 34 と、上の追記の 1）・公開の型 2・値 1（`AttemptDecision::Allow`）は、利用者の答えが無いままである。この段の「口を通らない公開の経路が 0 件」は、これらを除いた数である。
除いた数のまま入れるという 2026-12-26 の決定は #6479 についてのもので、この段に当てはまるとは読まない。追跡先は #6475 と #7982。
`AttemptDecision::Allow` は外の crate から誰でも作れる公開の値のままで、G6 が見るのは本番の `src` の中だけ。

### 限界

- `AttemptDecision` の字句が無いファイルで、型の名前を受け取って `Allow` を組み立てるマクロの定義は見えない。
- マクロが組み立てる `impl`、口の名前を引数で受けるマクロ、trait の本体の中のマクロの呼び出しが足すメソッドは見えない。
- 試験専用の crate の `src` は走査の外で、`publish = false` の固定に頼る。
- `match` の `Deny` の腕が検証へ進む形と、許可の使い回しは見ない（#6481）。後から足す方式の crate の網羅は #6482、CI の確かめは #6483。
- 口を `dyn` で受けるための変換用の実装を本体に足すと G5 が落ちる。そのときは人が見て固定の一覧を足す。
- 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

### 検証の結果（2026-12-26。`origin/main` の `54ad5407` に載せた作業ツリー）

- コミットした自己試験は、合成の違反が G5 16 形・G6 21 形、実物の変異が 6 件。
- 次の 17・4 は足す前の走査に流した当時の記録の数で、内訳はここに残しておらず、上の今の数とは一致しない。
- 足す前の走査に合成の違反 17 形と実物の変異 4 つを流した。20 件は違反が 0 件だった。`fake` の `#[cfg(test)]` を外す変異だけは、G2（欄の `AttemptDecision`）で落ちた。
- 対照: 型の否定の 1 行を試験用の口に差し替えると compile が落ちる（E0283）。`core/src/lib.rs` に許可を返す公開の実装を足すと G5・G6 で落ちる。どちらも元に戻した。
- 走査の件数は、`056faf66` を merge した後でファイル 358・公開の関数 1307・表に要らない `new` 15・表 179 行・`match` の腕の `Allow` 1。下限の値は変えていない。
- merge の後に `attempt_gate_scan`（27 passed）・`make lint`・`cargo test --workspace --no-fail-fast --locked`（7157 passed・0 failed・339 ignored）を流し直し、終了コード 0。下の項目の実行は merge の前である。
- `cargo test -p fandhe-auth-core --test attempt_gate_scan --locked`: 終了コード 0（27 passed）。`invitation_registration_paths`・`free_text_judgement_scan`・`--doc` も終了コード 0。
- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0。
- `make test`: 1 回目は `minimal-host` の `contract_suite_tests::recovery_code` が 1 件落ちた（終了コード 2。この変更が触らない crate）。
  その試験の単独の再実行と `cargo test --workspace --no-fail-fast --locked`（7122 passed・0 failed・338 ignored）は終了コード 0。原因は調べていない。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。
- PR 前のレビューの指摘（G5 がマクロの中の実装の一部を見落とす）の直しの後: 足した形の最初の 1 つ（繰り返しの中の `impl`）が直す前の実装で検出できないことを確かめた。`attempt_gate_scan`（27 passed）・`cargo fmt --check`・`make lint`・`make check` は終了コード 0。`make test` は 590 秒の制限内に終わらず、完了を確かめていない（未検証）。
- レビューの指摘（`impl AttemptGate::<> for S {}` を G5 が、値を作る式の `AttemptDecision::Allow =>` を G6 が見落とす）の直し: 足した形の最初の 1 つ（`impl AttemptGate::<> for S {}` とマクロの呼び出し `pick!(AttemptDecision::Allow => ())`）が直す前の実装で検出できないことを確かめた。直しの後は `attempt_gate_scan`（27 passed）・`make lint`・`make check`・`make test`（7157 passed・0 failed・339 ignored）が終了コード 0。`security-auditor` の監査は未実施のまま。

## 追記: 発行の型の 1 行（`TASK-245` 2/8・#1725）

上の件数は記録した時点のもので、書き換えない。値を型に入れるだけの行に `InvitationIssuance::with_phone_policy` を足し、表は 188 行になった。期限と発行の時刻の順と電話番号の可否を見るだけで、提示された値を照合しない（Claude の読み）。
G7 は関連型の `type Output = ..` を別名として全体に当てるため、crate 内の型の `Output` に秘密値の型を書くと、秘密値を持たない公開の型（`db-tests` の `Case`）が落ちる。今回は平文を `Output` で返さない形にした。走査の扱いは変えていない。
