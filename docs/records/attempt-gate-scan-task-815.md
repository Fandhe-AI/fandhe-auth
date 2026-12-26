# TASK-815 4/8 公開の関数と型の走査の記録（#6479）

`TASK-815`（親 Issue #6475）の記録の続き。1/8〜3/8 は `task-815-attempt-gate.md`。対象は `HOST-26`（Must・検討中）。
走査は判定ではない。`HOST-26` のステータスは変えず、満たしたとは読まない（`ACPT-7`・`CG-2`）。
規則 ID・名前・境界・区分はすべて Claude の案と読みで、決定ではない。

## 結論

- 口（`AttemptGate`）を取らない公開の検証の関数は、**判定待ちの 16 関数と、固定の表のほかの区分の行を除いて 0 件**。
- 前段を通ったことを示す公開の型は、**判定待ちの 2 型**（`InviteValueChecked`・`InviteStartAccepted`）を除いて 0 件。
- 口の答え（`AttemptDecision`）を返す・持つ公開の型と関数は、定義と `AttemptGate::admit` の戻り値を除いて 0 件。
  `AttemptDecision::Allow` が誰でも作れる公開の値であることは判定待ち。

## 走査（`crates/core/tests/attempt_gate_scan/`）

範囲は `crates/*/src` のうち試験専用の crate を除く全て（表に無い crate は本番）。`#[cfg(test)]` の項目と別ファイルは除く。
除く一覧は `scripts/check-crypto-primitives.sh` の `TEST_ONLY_DIRS` を読み、件数（8）と本番の 6 crate を試験で固定する。「公開」は字句の `pub` と `pub trait` のメソッド。
`include!`・`#[path]`・閉じない形は検査不能として落とす。試験は `make test` で流れる。

| 規則 | 内容 |
| --- | --- |
| G1 | 候補（提示の秘密の型〔種の型〕を受ける、`SecretString` 以外の種の型を欄に持つ公開の型を受ける、または名前の最初の語が検証の動詞。第 1 引数の `self` は、指す型を受けると数える）は、口を引数に取るか固定の表（`table.rs`）にある。`SecretString` は署名に直接現れる場合だけで、欄に持つ型へは広げない（限界） |
| G2 | `AttemptDecision` が公開の署名・欄・別名・再輸出・定数・trait の実装に現れない |
| G3 | 口を取る公開の関数と戻り値を固定（今は `check_invite_value` だけ）。通った後の 2 型は欄が非公開の struct（unit・enum・公開の欄は違反）で、返す・受け取る関数（`self` で受けるものを含む）も固定し、欄・`Clone`／`Copy`／`Default`・変換・別名は 0。名前に `passed`・`admitted`・`admission` の語を持つ型と定数、`AttemptGate` で始まる型は 0 |
| G4 | `InviteLookup` が公開でなく、再輸出されない（#7982 で意図して直す） |

- 動詞は `verify`・`check`・`consume`・`redeem`・`exchange`・`validate`・`authenticate`・`match`・`judge`・`decide`・`accept`・`confirm`・`complete` と三人称の形。語の単位で見る（`checked_add` は入らない）。`complete` は計画の動詞に足した（3/8 の記録の `complete_recovery` を拾う）。
- 非 async で戻り値が型そのものの `new` は、値を型に入れるだけとして表に要らない（11 件）。`Option`・`Result` で返す `new` と async の `new` は、候補なら表に要る（足した 16 行は、本体を読み、値の形だけを見て照合しないと読んだもの）。
- 走査したのは 340 ファイル・公開の関数 1243 件。表は 120 行。
- `self` で受ける形を数えると、値を読み出すだけの 39 関数が候補に入る。除外の規則は作らず、本体を読んで表の行にした（足し忘れは走査が落ちる）。

## 表の区分

| 区分 | 件数 | 内容 |
| --- | --- | --- |
| 判定待ち | 16 | 下の一覧 |
| 値を型に入れるだけ | 18 | `OutboundRequest::with_header`・`with_body` と、`Option` で返す `new` 16 行 |
| 値を読み出すだけ | 39 | 種の型と、それを欄に持つ型の、`self` を受けて値を返す関数 |
| 対象外の読み | 18 | 発行の書き込み、セッション・許可の ID の操作、設定と規則の判定、送出の口と送出の完了 |
| 契約テストの部品 | 29 | `db-tests` の準備・読み戻し・中断の注入・結果の判定 |

判定待ちの 16 関数:

- `decide_invite_start`（#7982）
- 保存の操作 13: `consume_recovery_code`・`find_recovery_code_owner`・`start_recovery`・`complete_recovery`・`redeem_invitation`・`redeem_reinvitation`・`record_registration_attempt`・`match_registration_attempt`・`exchange_auth_code`・`rotate_refresh`・`revoke_refresh_lineage`・`exchange_device_request`・`consume_webauthn_state`
- `AuthCodeGrant::matches`・`plugin-oidc` の `exchange_code`

`record_registration_attempt`・`revoke_refresh_lineage`・`matches`・`exchange_code` は 3/8 の一覧に無く、Claude の読みで判定待ちに倒した。

3/8 の (b)（`verify_registration_finish`・`complete_registration`・`verify_api_key_recorded`）は `pub(crate)` なので対象外。公開にすると候補に入って落ちる。

## 利用者への伺い（答えはまだ無い。推奨は付けない）

1. `InviteValueChecked` を「前段を通ったことを示す公開の型 0 個」（`D-2026-12-22-11` の (3)(c)）に数えるか（`D-2026-12-26-1` の (5)(b)）。`InviteStartAccepted` も口の許可の後にしか得られないので、同じ伺いに含める（Claude の読み）。
2. 口を取らない `decide_invite_start` の扱い。今は 2 段の形で受け入れ済みで、まとめるのは #7982（`D-2026-12-26-1` の (3)(c)）。
3. 公開の保存の操作を検証の関数に数えるか（3/8 の伺いの 4）。`matches`・`exchange_code` も同じ問いに含める。
4. 誰でも作れる `AttemptDecision::Allow` を「0 個」に数えるか。走査は `admit` の戻り値を除いている。

この段が閉じた後の追跡先は親の #6475。

## 限界

- マクロが作るコード、別名の再輸出、外部 crate の型の中身、外部 trait の実装の引数は見えない。
- `SecretString` を欄に持つ公開の型は、種の型を除き G1 の候補に広げない。たとえば `SecretString` の欄を持つ型を後から足し、動詞でない名前の関数で受けると、走査は通る。広げると表に無い公開の関数が 56 件増え（2026-12-26 に一時的に広げて数えた）、区分を決めていない。
- 表の `name::new` の行は、`opaque_secret!` マクロの定義の中の `new` を字句で読んだもの（型の名前は `$name` の `name`）で、マクロが作る型ごとには見ていない。
- 戻り値が型そのものの `new` の中で照合しても見えない。表は（ファイル・型・関数名）で持つので、載った関数の引数・戻り値・本体の変更も見えない。
- 種の型を受けず動詞で始まらない関数（`&str` や `&[u8]` で値を受ける別の動詞）は候補に入らない。
- `pub trait` のメソッドの `self` は trait の名前と読み、実装する型は見ない。`impl Trait for 型` の中のメソッドも公開の関数に数えない。
- 口を欄に持つ型の `self` 経由と、`AttemptGate` を継ぐ別の trait は口と読まない（違反の側に倒れる）。`Option` で包んだ口は見分けない。
- 口を引数に取ることは、検証の前に 1 回呼ぶことを示さない。前段の制限があるとも読まない（`D-2026-12-03-20` の (4)(c)(i)）。呼び出しの試験は #6481 など。
- 方式の crate を足した場合の網羅は #6482、許可を返す公開の実装は #6480、使い回しは #6481、CI の確かめは #6483。
- 〔仮想〕の静的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

## 検証の結果（2026-12-26。`origin/main` の `83d60708` を取り込んだブランチに、レビュー指摘の直しを載せた作業ツリー）

- `make lint`・`make build`・`make check`・`make secret-scan`: 終了コード 0（`secret-scan` は 0 件）。
- `make test`: 終了コード 0（6753 passed・0 failed・316 ignored）。走査と自己試験は 13 件。
- 対照: `new` の扱いの条件を「全ての `new` は表に要らない」に戻すと走査と自己試験が落ちる。通った後の 2 型の定義の判定を外すと自己試験が落ちる。どちらも戻した。`check_invite_value` をメモリ上で書き換える変異は自己試験に含む。
- `self` の受け手と `where` 節の扱いを直した後に、上の 4 つと `make test` を流し直した（終了コード 0。`make test` の件数は同じ）。対照: 受け手の判定を外すと走査と自己試験の 5 件が落ち、`where` 節の読み飛ばしを外すと自己試験の 2 件が落ちる。どちらも戻した。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。
