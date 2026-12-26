# TASK-247 招待からの登録の完了の記録（1/8）

## 範囲

- 対象は 1/8（#1620）。招待の消費・本人の作成・最初の credential・記録を 1 操作で確定する crate 内の段（`crates/core/src/invitation/finish.rs`）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。名前・形は仮称。

## 確かめたこと（〔モック〕の単体試験）

- 別の開始の state と結び付け、state の期限以後、時刻の巻き戻りは、store を呼ばずに拒否する（`LIFE-9`・`LIFE-8`）。
- 時刻の巻き戻りの拒否は spec の要求ではなく選択である。外への応答は期限切れと同じになる。
- 2026-12-25: `cargo test --locked -p fandhe-auth-core` は終了コード 0（成功 3563・失敗 0）。照合・期限・巻き戻りの判定を 1 つずつ外すと、対応する試験が落ちた。

## 限界

- `invitation` がその開始に使った招待かは縛れない。追跡は 2/8（#1621）。
- state の照合は、照会の実装が保存した state の ID を返すことに依存する。要求の ID をそのまま返す実装では効かない。
- 再送に同じ本人を返す部分（`LIFE-11`）は未実装で、今の再送は拒否か `Duplicate` になる（#1622）。
- `account_created` の通知の記録は無い（`TASK-254`・#2498）。渡すのは `ChangeKind::PrincipalCreation` の 1 件だけである。
- 本番の照会（`RegistrationStateLookup`）の実装と、登録の応答の検証の配線は無い。

## 失敗の外への写し方

- `register/finish` の検証の失敗を外へ `register_failed` の 1 種類で返すことは、#1619 の 2026-12-22 の利用者の決定による。同じ決定は、入力の形の不正と重複の扱いを変えていない。
- 招待の使用済み・期限切れと時刻の巻き戻りも同じ 1 種類で返すと読んだ（Claude の読み。決定の文には無い）。
- `Duplicate`・`Internal`・`LookupFailed`・`Store` の外への写し方は、この段では決めない（重複は `PKEY-34` が検討中）。追跡は #1621。
- `Duplicate` は連絡先の重なりの手掛かりになりうる（`THRT-25`）。配線の前に利用者へ伺う。

## 人の確認待ち

- `HAPR-9` の走査の表に足した `InvitationStore`・`WebauthnStateId` の分類（Claude の案）。
- `PrincipalCreation` の 1 件を `LIFE-10` の記録と読むこと（Claude の読み。通知の記録を満たしたとは読まない）。
- 契約が返さないはずの拒否を `Internal` にすること、`BoundRegistration` を秘密値の型の一覧に含めること（いずれも Claude の案）。

## 2/8（#1621）: 登録の検証の配線

上の「限界」などは 1/8 の時点の記録で、書き換えない。事実の記録で、判定は人が行う（`ACPT-7`）。

### 足したもの

- `verify_registration_finish`: 結び付けと招待の照合 → state の一度だけの消費 → 応答の検証の順。確定は既存の `complete_registration`。
- 開始の招待との一致（Claude の案）: 照会が `InvitationMatch` を返し、`Matched` だけを通す。保存が無ければ拒否する。照合した招待だけが確定に届く。
- 検証の口 `RegistrationVerifyPort`: 応答は実装が要求ごとに持ち、本体は受け取らない。実物の検証の実装は無く、依存は足していない。

### ID ごとの範囲（〔モック〕。「満たした」とは読まない）

| ID | この段の範囲 | 残り |
|---|---|---|
| `PKEY-9` | 完了は `StateId` だけを受け、戻り値・誤りに出さない | 応答・ブラウザ側は組込み先 |
| `PKEY-10` | 登録の完了で state を 1 回だけ消費し、拒否の後の再提示も受けない | 契約テストは `db-tests` |
| `PKEY-11` | 照合・消費・確定で期限を確かめる | 同上 |
| `PKEY-12` | 期限を過ぎた state を受けないことだけ | 既定値などは `TASK-192` |
| `PKEY-13` | 再使用・口の拒否（origin の違いを含む）・期限切れで受理 0 | 件数の試験は #1777・#1778。実物の検証は `TASK-191`（#1767） |
| `PKEY-38` | 作っていない。行の前提は既存の credential でのログインで、招待からの初回登録には当たらないと読んだ（Claude の読み。人の確認待ち） | `TASK-201` |

### 確かめたこと（2026-12-25）

- `cargo test --locked -p fandhe-auth-core`: 成功 3593・失敗 0。`make lint`・`make check` は終了コード 0。
- 手の変異（戻し済み）: 消費の段を外す・口の結果を無視する・招待の一致の判定を外す・照合と消費の順を入れ替える。どれも対応する試験が落ちた。
- DB・ブラウザ・実物の WebAuthn の検証は流していない。

### 組込み先の条件と限界

- 開始の state に招待（のハッシュ）を結び付けて保存し、照会で照らすこと。今の保存の実装（`adapter-pg`）にこの欄は無い。
- 照会は保存した state の ID を返すこと。試験に確かめの形を置いたが、本番の照会の実装は repo に無い（`TASK-584`・`TASK-718`）。
- state の消費は確定とは別の操作である。同じトランザクションに入れるかは未決のまま。

### 残り

- credential の公開鍵の保存（契約は ID だけ）: `TASK-191`。
- 再送に同じ本人を返す扱い（#1622）。成功の後の再送は拒否になるので、記録との照合を置く位置を #1622 で決める。
- `account_created`（`TASK-254`・#2498）。拒否の理由を監査へ渡す口と語（`TASK-210`・#6236）。語は足していない。
- 重複・内部の失敗・保存先の失敗の外への写し方は実装していない（利用者へ伺う）。

### 人の確認待ち

- 招待の一致を照会の結果で受ける形、招待の保存を組込み先の条件にすること（Claude の案）。
- `HAPR-9` の走査に足した `RegistrationVerifyPort` の分類、`secret-expose-list.txt` に足した 1 行。
- 計画の案は口に応答の関連型を置く形だったが、`HAPR-9` の走査が関連型を解けないため、応答は実装が持つ形にした（走査の規則は変えていない）。
- 口の拒否の型の名前は `RegistrationResponseRejection`（`Rejected` を含む名前は `UISF-4` の走査に当たる。走査は緩めていない）。

## 3/8（#1622）: 冪等な再送の処理

上の 1/8・2/8 の「未実装」の記載は当時の記録で、書き換えない。事実の記録で、判定は人が行う（`ACPT-7`）。名前・形は仮称。

### 足したもの（案は Claude の案）

- `verify_registration_finish` の最初に、冪等の記録との照合（`match_registration_attempt`）を置いた。順序は「再送の照合 → 結び付けの照合 → state の消費 → 応答の検証」。
- state・招待・credential・結び付けの全一致なら、記録済みの本人を返して終わる。照会・消費・検証・`redeem_invitation` は呼ばない。
- 一致しなければ既存の経路へ進む。照合の失敗は `Store`（契約に無い拒否は `Internal`）で、state を消費しない。
- 照合の鍵の credential の ID は要求が名乗る未検証の値で、保存するのは検証を通った ID である。
- 契約の trait・DB の列・adapter は変えていない。`RegistrationReplay` に crate 内の消費型メソッドを 1 つ足した。

### 確かめたこと（〔モック〕の単体試験。`LIFE-10`・`LIFE-11` を満たしたとは読まない）

- 同じ要求の再送は最初の本人を返し、state の消費・検証・`redeem`・書き込みが増えない。期限を過ぎた再送も同じ。
- 4 値のうち 1 つを変えた再送は拒否で、書き込みは増えない。使用済みの state を別の credential で出すと 20 件で受理 0。
- 結果が不明でも書き込みが残った要求は、再送で同じ本人になる。何も残らなければ成功にならない。
- 2026-12-25: `make lint`・`make build`・`make test`・`make check`・`make secret-expose` は終了コード 0。`make test` は成功 6287・失敗 0。
- 手の変異（戻し済み）: 照合の一致で返さない・照合の失敗を記録なしに倒す・返す本人を変える。どれも対応する試験が落ちた。
- DB・ブラウザ・実物の WebAuthn の検証は流していない。

### 限界

- 最初の要求が確定する前に届いた同じ要求は、記録が無いので拒否になりうる。確定の後に送り直せば同じ本人が返る。
- 成功の応答で結び付けの Cookie を消すと、その後の再送は結び付けが無く拒否になる。Cookie の扱いは組込み先。
- 名乗りの ID と検証済みの ID が食い違う組込み先では、再送が一致せず拒否になる。
- 冪等の記録の保存期間は決めていない。照合の分の応答時間の差は `TASK-473`。再送の監査の語は足していない（`TASK-210`・#6236）。
- 件数の試験は #1623・#1624・#1625。

### 人の確認待ち

- `PKEY-13` の「state の再使用の受理 0」に、`LIFE-11` の同じ要求の再送を含めないこと（Claude の読み。2/8 の再使用の試験の期待を変えた根拠）。
- 再送の照合に state・招待の期限を当てないこと（Claude の案。spec の行に明記は見当たらない）。
- 未検証の credential の ID を照合の鍵に使う形（Claude の案）。
- 秘密値の型の一覧に足した 2 型の分類（Claude の案）。

## 4/8（#1623）使用後の招待での別の開始の件数（`LIFE-4`・`LIFE-10`・`LIFE-11`・`THRT-25`）

本番のコード・契約の trait は変えていない。試験 `crates/core/src/invitation/tests/finish_count_tests.rs` を足した。
100 件の招待を 1 つの模擬の store に入れ、完了が書いた行を開始の照会が読む。

### 確かめたこと（〔モック〕の単体試験。`LIFE-11` を満たしたとは読まない）

- 使用前は開始が 100/100 成立し、100 件の完了の後の同じ招待での別の開始は 0/100（外への拒否は `InviteInvalid` の 1 種類）。行の件数は変わらない。
- 使用前に開いた別の開始からの完了は 0/100（`InvitationConsumed`）で、本人・異なる本人の ID・credential・`PrincipalCreation` の記録・使用済みの招待は各 100。
- 陰性対照（`AUDB-6`）: 消費を記録しない store では、使用後の開始が 100 件成立し、本人は 200 人になる。
- 手の変異（戻し済み）: 開始の判定の使用済みの腕を成立にする・完了の `AlreadyConsumed` の写しを変える。対応する試験が落ちた。
- 2026-12-25: `make lint`・`make test`・`make check`・`make secret-expose`・`make secret-scan` は終了コード 0。`make test` は成功 6308・失敗 0。

### 限界と残り

- 実 DB・HTTP・ブラウザ・実物の WebAuthn の検証は流していない。並列は見ていない。
- 残り: 16 並列（#1624）、再送 3 回の件数（#1625）、ブラウザ（#1626）、外部通知の経路（#1627）。`LIFE-7` の再使用の試験は `TASK-245`（#1728）。

## 5/8（#1624）16 並列で別の authenticator からの完了（`LIFE-11`・`AUDB-14`・`AUDB-2`・`AUDB-6`）

本番のコード・契約の trait は変えていない。試験 `crates/core/src/invitation/tests/finish_count_tests.rs` に足した。
招待 1 件に別々の開始を 16 個開き、16 本のスレッドから credential と本人の ID が全て異なる完了を同時に行う。これを 10 回繰り返す。

### 確かめたこと（〔モック〕の単体試験。`LIFE-11` を満たしたとは読まない）

- 前提: 各回で開始は 16/16 成立し、state は全て異なる。
- 10 回とも成功はちょうど 1 件で、残り 15 件は `InvitationConsumed`。本人・credential・`PrincipalCreation` の記録・使用済みの招待は各 1 で、本人が 2 人以上できた回は 0/10。
- 保存された本人と credential は、成功を返した要求のものと一致する。
- 陰性対照（`AUDB-6`）: 消費の読みと書きの間でロックを放し、全員をそろえてから書く store では、成功が 16 件、本人が 16 人になる。
- 手の変異（戻し済み）: 完了の `AlreadyConsumed` の写しを `Internal` に変える・完了が `AlreadyConsumed` を無視して成功を返す・上の試験の store を陰性対照の壊し方にする。3 つとも試験が落ちた。
- 2026-12-25: 件数の試験 `finish_count_tests`（lib）は 20 回繰り返して 20 回とも通った。`make lint`・`make build`・`make test`・`make check`・`make secret-expose`・`make secret-scan` は終了コード 0。`make test` は成功 6330・失敗 0・無視 285。

### 限界と残り

- 1 プロセス内のスレッドの競合で、同時の消費を 1 件に絞るのは store の実装の義務である。DB での同時消費は契約テスト（`ADB-6/concurrent`・`AUDB-53/concurrent`）が持つが、core の完了の経路と DB をつないだ並列は流していない。
- HTTP・ブラウザ・実物の authenticator・WebAuthn の検証は流していない。
- 残り: 再送 3 回の件数（#1625）、ブラウザ（#1626）、外部通知の経路（#1627）。

## 6/8（#1625）再送 3 回の件数（`LIFE-11`・`LIFE-10`・`AUDB-6`）

本番のコード・契約の trait は変えていない。試験 `crates/core/src/invitation/tests/finish_count_tests.rs` に足した。
100 件の招待の完了を 1 つの模擬の store に確定させた後、同じ要求を招待ごとに 3 回ずつ送り直す（再送は計 300 件で、初回は 3 回に含めない）。
全招待を一巡してから次の回へ進む。確定の後の照会は state を使用済みと返す。

### 確かめたこと（〔モック〕の単体試験。`LIFE-11` を満たしたとは読まない）

- 300 件とも成功し、同じ招待の最初の本人と一致する（不一致 0）。
- 本人・異なる本人の ID・credential・`PrincipalCreation` の記録・使用済みの招待は各 100 のまま。冪等の記録と記録全体も 100 件のままで、照会は増えない。
- 陰性対照（`AUDB-6`）: 鍵を照らさず最初の記録の本人を返す store では、300 件とも成功するが、一致は 3 件だけになる。
- 手の変異（戻し済み）: 照合の一致で返さない・上の試験の store を陰性対照の壊し方にする。2 つとも試験が落ちた。
- 2026-12-25: 件数の試験 `finish_count_tests`（lib の招待）は 20 回繰り返して 20 回とも通った。`make lint`・`make build`・`make test`・`make check`・`make secret-expose`・`make secret-scan` は終了コード 0。`make test` は成功 6351・失敗 0・無視 298。

### 限界と残り

- セッションの発行 0 は数えていない。言えるのは、完了の経路がセッションの口を受け取らず、戻り値が本人の ID だけであることまで。
- 成功の応答で結び付けの Cookie が消えた後の HTTP の経路の再送は試していない。
- 実 DB・HTTP・ブラウザ・実物の WebAuthn の検証は流していない。同じ要求の並列の再送は見ていない。
- 残り: ブラウザ（#1626）、外部通知の経路（#1627）。

## 7/8（#1626）ブラウザの仮想 authenticator での試験（`LIFE-10`・`LIFE-11`・`AUDB-6`）

本番の crate は変えていない。`crates/e2e-harness` に手順・模擬の受付・試験を足した（構成は `docs/harness/e2e-invite-register.md`）。
ブラウザ・仮想 authenticator・loopback の HTTP は実物（〔仮想〕）、完了の受付と保存は模擬で、WebAuthn の検証と core の完了の経路は通らない。

### 確かめたこと（2026-12-25。`LIFE-10`・`LIFE-11`・`PKEY-13` を満たしたとは読まない）

- Chrome 159: `make e2e-chrome` は終了コード 0。招待からの登録は 3 回中 3 回成立した（`runs: 3`・`established: 3`・`completed: true`）。
- 陰性対照: 別の challenge を期待する受付では、ブラウザの登録は成功し、完了は `RegisterFailed`、成立は 0/1。
- 上の実行は、作業環境が設定していた `CARGO_PROFILE_DEV_DEBUG`・`CARGO_PROFILE_TEST_DEBUG`・`CARGO_INCREMENTAL` を外して流した。
- 手の変異（戻し済み）: 台帳の challenge の照合を外すと陰性対照が落ちた。完了の送信を止めると 2 件とも落ちた。
- `make lint`・`make build`・`make test`・`make check`・`make secret-expose`・`make secret-scan` は終了コード 0。`make test` は成功 6403・失敗 0・無視 305。

### 限界と残り

- Firefox は未検証。作業環境に geckodriver・Firefox が無く、試験は書いたが流していない。「各ブラウザで 3 回とも成立」は残っている。
- 実物の完了の経路とブラウザをつなぐには、core の入口の公開（`TASK-584`）と応答の検証（`TASK-191`）が要る。
- 成功の応答の後の再送（`LIFE-11`）と結び付けの Cookie は扱っていない。
- 残り: 外部通知の経路（#1627）。

## 8/8（#1627）外部への通知の経路（`LIFE-11`・`LIFE-10`・`Q-2026-10-15-11`・`AUDB-6`）

本番のコード・契約の trait は変えていない。走査の試験 `crates/core/tests/registration_finish_no_external_notice.rs` を足した。
事実の記録で、判定は人が行う（`ACPT-7`）。

### 確かめたこと（2026-12-25・26。ソースの走査。`LIFE-10`・`LIFE-11` を満たしたとは読まない）

- 登録の完了を本体の外へ通知する経路は、走査した 20 ファイルと呼び出し箇所の範囲では見つからなかった（0 件）。
- 完了の段が使う trait の口は `InvitationStore`・`WebauthnStateStore`・`RegistrationStateLookup`・`RegistrationVerifyPort` の 4 つで、結び付けの段は `RegistrationStateLookup` だけ。
- 完了の段と結び付けの段（`invitation/finish.rs`・`binding.rs`）は、関数の引数の型（`Fn` 系・関数ポインタの `fn(`）・`dyn`・`std`・`spawn` などの出口が 0 件、`.await` は再送の照合・state の消費・確定の 3 つ、`use` の根は本体・秘密値の型だけ。
- state の消費の経路（`passkey_state.rs` と `passkey_state/` の `finish.rs`・`consume.rs`・`payload.rs`）の出口の語は、`Debug` の実装の `std` と、state ID の生成の `dyn`（乱数の口）だけ。`use` の根は、本体・秘密値の型のほかは crate 内の名前（`finish`・`issue`・`ConsumeStateError`）だけ。`.await` は `finish.rs` と `consume.rs` が各 2、ほかは 0。いずれも現状の値との完全一致で固定した。
- 上の 4 つの trait の見出し（上位の trait）と全ての `fn` の名前を完全一致で固定した。
- 完了・結び付け・消費の 6 ファイルは、`use` の文の全体と、本文に直に書いた module の経路（`crate::`・`super::`・外の crate・子の module）を完全一致で固定した。
- 末尾の試験 module で切るファイルは、印の後ろが 1 つの module だけで、その閉じ括弧でファイルが終わることも確かめる。
- 完了の 2 関数に本番の呼び出し元は無く、`redeem_invitation` は宣言・呼び出し・2 つの実装の 4 ファイルに各 1 件（`db-tests` と試験 module を除く）。
- 通知を思わせる語は、走査した 20 ファイル（上の段と消費の経路、招待と state の保存の契約、参照実装の 12 ファイル）で 0 件。
- 参照実装の 12 ファイルは、完了が呼ぶ契約の操作（再送の照合・state の消費・確定）とその補助。`adapter-pg` の `invitation.rs`・`webauthn_state.rs`・`credential.rs`・`principal.rs` と、`minimal-host` の `memory_store/` の `identity.rs`・`reinvitation.rs`・`redemption.rs`・`credential.rs`・`records.rs`・`digest.rs`・`flow.rs`・`webauthn.rs`。
- `RegistrationStateLookup` と `RegistrationVerifyPort` の参照実装は無い（試験の模擬だけ）。
- 内部の記録は通知に数えないと読んだ（Claude の読み。人の確認待ち）。`PrincipalCreation` は確定と同じ操作で保存先へ渡す記録で、`account_created` の記録は未実装。
- 参照実装 2 つ（`adapter-pg`・`minimal-host`）の確定が書くのは、招待の消費・本人・credential と登録状態・連絡先・role・冪等の記録・変更の記録（読んで確かめた。outbox の行は無い）。
- 手の変異（戻し済み）: `WebauthnStateStore` に既定の実装を持つ `notify_completed` を足して消費の後に呼ぶと、語の走査と `.await` の数の試験が落ちた。
- 手の変異（戻し済み）: 完了に `AuthEventSink` の引数を足す・`FnOnce` の引数を足して確定の後に呼ぶ・別の module から `complete_registration` を呼ぶ・`fn(&PrincipalId)` の引数を足して呼ぶ。4 つとも対応する試験が落ちた。
- 手の変異（戻し済み）: 走査に足した 9 ファイル（`webauthn_state.rs`・`flow.rs` など）に通知の語を 1 つずつ入れる。9 回とも語の走査の試験が落ちた。
- 手の変異（戻し済み）: 4 つの trait に既定の実装つきの同期のメソッドを 1 つずつ足す（`InvitationStore` は確定の後に呼ぶ）・完了と消費の file で `crate::relay::announce` を直に呼ぶ・`finish.rs` と `credential.rs` の試験 module の後ろに関数を足す。対応する試験が落ちた。
- 2026-12-26: `origin/main` の `b6a197d4` までを取り込んだ木で、`make lint`・`make test`・`make check`・`make secret-scan` は終了コード 0。`make test` は成功 6477・失敗 0・無視 309。

### 限界

- 文字列の発見的な走査で、マクロ・別名・ブロックコメントは見えない。trait でない型の引数で渡る口は禁止語だけが頼り。
- 別の file で型に足した固有のメソッドや、固定していない trait のメソッドを呼ぶ形は見えない。
- 参照実装の 12 ファイルは、通知を思わせる語（と `redeem_invitation` の件数）だけで見る。`use`・経路・出口・`.await`・関数の引数の型の固定は、完了・結び付け・消費の 6 ファイルだけ。
- AI による一次監査を行い、高・中の指摘は残っていない（安全の確定ではない。`CG-2`）。
- 走査の表に無い file の関数の中は見ない。`minimal-host` の `memory_store.rs`（書き込みを 1 単位にする `atomically` など）は、別の領域の通知の記録（outbox）も持つので語の走査に入れていない。
- 組込み先の実装（保存先・照会・検証の口の中の動作、DB の側の仕掛け）は対象外。DB・ブラウザの試験は流していない。

## 一式のまとめ（1/8〜8/8）

| 段 | issue | 確かめた内容 | 証拠 |
|---|---|---|---|
| 1/8 | #1620 | 完了を 1 操作で確定する段、state・期限の拒否 | 〔モック〕 |
| 2/8 | #1621 | 照合・state の消費・応答の検証の順 | 〔モック〕 |
| 3/8 | #1622 | 同じ要求の再送は同じ本人 | 〔モック〕 |
| 4/8 | #1623 | 使用後の招待での別の開始の件数 | 〔モック〕 |
| 5/8 | #1624 | 16 並列の完了は 1 件だけ成功 | 〔モック〕 |
| 6/8 | #1625 | 再送 3 回で本人が増えない | 〔モック〕 |
| 7/8 | #1626 | Chrome の仮想 authenticator での登録 | 〔仮想〕（完了の受付と保存は模擬） |
| 8/8 | #1627 | 外部への通知の経路は、走査した 20 ファイルと呼び出し箇所の範囲では見つからなかった（0 件） | ソースの走査 |

表のどの段も、`LIFE-10`・`LIFE-11` を満たしたとは読まない（`ACPT-7`）。

### 残り

- Firefox は未検証。追跡は #7970。
- ブラウザの試験の完了は模擬で、本体の完了の経路を通らない（`TASK-584`・`TASK-191`・#1767）。
- `account_created` の記録は未実装（`TASK-254`・#2498）。
- 実 DB と完了の経路をつないだ並列、HTTP の経路の再送、セッションの発行 0 件の計数は未実施。追跡は #7970。
- 結び付けの Cookie は未実施。Cookie は `TASK-539`（#4387）が持つ。
- 応答の時間差は `TASK-473`、監査の語は `TASK-210`・#6236。
- 人の確認待ちは、1/8〜3/8 は各段の「人の確認待ち」の節のとおり。4/8〜7/8 には節が無い。8/8 は、内部の記録を通知に数えないという Claude の読み。

## 残りの確かめ（#7970。2026-12-26）

上の「残り」の、実 DB とつないだ並列・再送・セッションの計数と Firefox の節である。上の文は書き換えない。

### つなぎ方（Claude の案。人の確認待ち）

- 親は `crates/adapter-pg/tests/registration_finish_pg.rs`（`#[ignore]`）、子は `crates/core/src/invitation/tests/finish_bridge_tests.rs`。子は本物の完了の入口を呼び、契約の操作を stdin / stdout の行で親へ渡す。
- 入口は crate の外に出さず、core から adapter-pg への依存も足さないためにこの形にした。本番のコード・契約・`Cargo.toml` は変えていない。
- 実物は PostgreSQL（dev/postgres）・参照実装・完了の入口・state の発行と消費。模擬は結び付けの照会と応答の検証。行の転送は試験の道具である。

### 結果

- `cargo test -p fandhe-auth-adapter-pg --locked --test registration_finish_pg -- --ignored --nocapture`: 最初の 1 回と続く 10 回が終了コード 0（各 1 件成功）。
- 16 並列は 1 回の実行で 10 回。毎回、成功 1・招待の使用済み 15・その他 0 で、16 件の確定の要求は同時にそろった。増えた行は本人・認証手段・登録状態・連絡先・role・冪等の記録・変更の記録・招待・消費済みの招待が各 1、state が 16 である。残った認証手段の持ち主は成功した要求の本人だった。
- 再送: 3 件の招待に各 3 回で、9 回とも最初と同じ本人。全ての表の件数と消費済みの招待の数は変わらない。
- セッション: `auth_sessions`・`session_principals`・`session_change_records`・`refresh_` で始まる表は、並列と再送の後で 0 件。
- 陰性対照: 消費を忘れる保存先（専用の DB で連絡先の一意制約を外す）は 16 件が成功して並列の判定で落ちる。鍵を照らさない照合は同じ本人が 0 件になる。セッションを 1 行入れると同じ数え方が 1 を返す。
- 手の変異（確かめて戻した。いずれも終了コード 101）: 子の転送を 1 つのロックで囲むと同時の要求が 1 件で落ちる。再送の照合を「なし」にすると再送が 0 件になる。`AlreadyConsumed` の写しを変えると並列の 1 回目で落ちる。
- `make build`・`make lint`・`make check`・`make secret-expose`・`make secret-scan` は終了コード 0。`make test` は 1 回目に `fandhe-auth-minimal-host` の `memory_store::contract_suite_tests::recovery_code` が 1 件失敗し（この変更が触らない crate）、そのパッケージの再実行と 2 回目の `make test` は終了コード 0（成功 6875・失敗 0）。失敗の原因は調べていない。
- `make it-db`: 1 回目は終了コード 2 で、この変更が触らない `outbox_lease_sigkill_pg` の 1 件（`no leased open notice before kill`）が落ち、以降の試験は流れなかった。単独の再実行も同じで落ちた（原因と `main` での再現は確かめていない）。残りの 60 本（`registration_finish_pg` を含む）を `--no-fail-fast` で流すと終了コード 0（成功 140・失敗 0）

### Firefox は未検証

- 理由: 作業環境に geckodriver と Firefox が無い（`command -v geckodriver firefox` が該当なし）。7/8 の試験 `firefox_invite_register` はあるが、流していない。取得・導入はしていない。
- 代わりの手段: 動作の記録がある組み合わせ（`scripts/e2e-firefox.sh` の冒頭と `task-524-csrf-e2e.md` の「Firefox の実行」）で人が `make e2e-firefox` を流すか、使い捨てのコンテナでの実行を利用者が許可する。Chrome の結果は Firefox に数えない。

### 残り

- HTTP の経路の再送（完了の受け口が無い）、結び付けの Cookie（`TASK-539`）、実物の応答の検証（`TASK-191`）、照会の実装と入口の公開（`TASK-584`）、Firefox の実行。
- `make it-db` は CI の外で、この試験は PR の CI では流れない。
- 参照実装の合格は組込み先の合格に数えない。`LIFE-10`・`LIFE-11` を満たした・確定したとは記録しない。判定は人が行う（`ACPT-7`）。
- セキュリティの確認は実装の担当の自己点検だけで、独立の監査は受けていない（未実施）。
