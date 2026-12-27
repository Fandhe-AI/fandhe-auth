# TASK-401 8/8: 3xx の受け口へ 20 件送る試験の記録

〔モック〕の結果で、`HOST-7`・`RVPG-51` を満たした根拠にも確定にもせず、確定の範囲も要求値も変えない（`ACPT-7`・`CG-2`）。読み・名前・範囲は Claude の案で、決めるのは人。
これまでの段の記録は、`TASK-401` の外向き通信の記録（1/8 と 8/8 の索引がある文書）。

## 範囲と読み

- 契約テスト（`crates/minimal-host/src/outbound/contract.rs`）のケース `Redirect` を強めた。ケースの数は 9 のまま、違反の種別は増やしていない。
- 対象は契約テストと試験専用クライアント（#1277 の読み替え。2026-12-22 の利用者の決定）。`client.rs`・`wire.rs`・core・依存は変えていない。
- 回数は定数 `REDIRECT_ATTEMPTS = 20` で固定し、引数で受けない（`D-2026-12-24-8`）。
- 生の口は 3xx を `Ok` で返し、「拒否（`Err(Redirected)`）として記録した」は、同じ実装を `ConnectionOutbound` で包んだ口で数える。

## ケースと期待

| 段 | 内容 | 期待 |
| --- | --- | --- |
| 組み合わせ | 300〜308 の GET と POST（18 行）× `Location` の 3 形（別の host の絶対 URL・同じ host の相対パス・同じ host の絶対 URL）。計 54 通りを 1 件ずつ、毎回新しいクライアント | 同じ状態コードの `Ok`。元の要求 1 件。別の host の移動先の接続と要求は対照から増えない（同じ host の 2 形は元の要求の件数で見る） |
| 接続を閉じない受け口 | 上の 54 通りが通った後。GET の 302 と本文を持つ POST の 308 × `Location` の 4 形（上の 3 形と `//host/…`）の 8 通り。毎回新しいクライアントで 1 件 | 同じ状態コードの `Ok`。クライアントを捨てた後に数えた元の要求が 1 件。別の host の移動先は増えない |
| 20 件（生の口） | 上の 62 通りが通った後。本文を持つ POST を 308（移動先の絶対 URL）の、接続を閉じない受け口へ、1 つのクライアントで続けて 20 件 | 20 件とも 308 の `Ok`。元の要求 20 件。移動先（別の host）は増えない |
| 20 件（絞った口） | 別の受け口とクライアントを作り、`ConnectionOutbound` で包んで 20 件。許可リストは元と移動先の両方 | 20 件とも `Err(Redirected)`。元の要求 20 件。移動先は増えない |

20 件の段は最初の違反で送出を止める。生の口で違反が出たら、絞った口は流さない。

## 一覧（試験専用クライアントの実測）

`OutboundReport::redirects` の値。`test_client_passes_every_case` が完全一致で照合する。

| 口 | 送った数 | 3xx のまま | 拒否 | 元の要求 | 移動先の接続 |
| --- | --- | --- | --- | --- | --- |
| 生の口 | 20 | 20 | 0 | 20 | 0 |
| 絞った口 | 20 | 0 | 20 | 20 | 0 |

## 変異と違反（どれも `Redirect`）

| 変異 | 違反 |
| --- | --- |
| POST の 300・304〜306 だけ追う | `WrongStatus`・`RedirectFollowed` |
| `Location` が同じ host の絶対 URL のときだけ追う | `RequestCount` |
| 20 回目の 3xx だけ追い、元の 3xx を返す | `RedirectFollowed` |
| 20 回目の 3xx だけ移動先へ TCP の接続だけを張り（要求は送らない）、元の 3xx を返す | `RedirectFollowed` |
| 20 回目の 3xx だけ同じ要求を送り直す | `RequestCount` |
| 19 回 3xx を受けた後は、送らずに 3xx を返す | `RequestCount` |
| `Location` が `//` で始まるときだけ追う | `WrongStatus`・`RedirectFollowed` |
| 3xx の後、同じ接続へ移動先の path の要求を書き、結果を捨てて元の 3xx を返す | `RequestCount` |
| 3xx の後、同じ接続へ同じ要求を書き直し、結果を捨てて元の 3xx を返す | `RequestCount` |
| 上の書き直しを 20 件目の 3xx だけ行う | `RequestCount` |

同じ接続へ書く 3 つは `contract_tests.rs` にあり、直す前の検査では違反 0 件だった。同じ場所で、要求を 1 件しか送らない 3 つの形（接続を保って使い回す・握手をしない予備の接続をクライアントが持つ・接続をクライアントの外に残して閉じない）が違反 0 件になることを見る。予備の接続の形は、直す前の検査では `Setup` だった。

20 回目か 19 回の後に破る 4 つは、一覧の生の口の行も照合する（絞った口の行は無い）。

## 前の期待から変えた点

- 19 回成功した後は送らずに 200 を返す変異は、`Ok` を全て数えるので 3xx の `Ok` も数える。20 件の段の 20 件目でも破るため、期待が `(UntrustedCa, RequestCount)` に `(Redirect, WrongStatus)`・`(Redirect, RequestCount)` を足した 3 件になった。ほかの変異の期待は変えていない。
- 別の host の移動先は、要求の件数に加えて接続の件数も、受け口が数え終わってから読む。
- 3xx の応答に `Connection: close` を付けていたのをやめた。閉じるかは受け口の振る舞いで決め、付かない応答を受けた接続に続けて書く形も見る。
- 件数はクライアントを捨ててから、呼ぶ側の実行器を塞がずに待って数える。

## 限界

- 309〜399、`Refresh` ヘッダや本文の移動先は見ない。
- `send` が解決してしばらく後に裏で追う実装は見つけない。
- 同じ host の `Location`（相対パス・絶対 URL）の移動先は元の受け口で、見るのは要求の件数（1 件）だけ。3xx の後に別の接続を張り、要求を送らずに閉じる実装は合格する。事前の接続や予備の接続を張る正しい実装も元の受け口の接続が 2 件以上になりうるため、接続の件数は 1 に固定しない（固定する検査では区別できない）。
- `Location` は `http://`・`/` で始まらない相対パス・同じ host の別の port の形を見ていない。`//host/…` は接続を閉じない受け口の 2 行だけで流す。
- 接続を閉じない受け口は 302 の GET と 308 の POST だけで、ほかの状態で同じ接続へ書く形は見ない。
- 応答を読む前に同じ接続へ続けて書いた要求（パイプライン）は、受け口が 1 件目と一緒に読み捨てることがあり、数えない。
- クライアントを捨てた後も閉じない接続への書き込みは、0.5 秒の内に届いた分だけを数える。
- 移動先や、接続を閉じる受け口へ張った接続を、クライアントを捨てた後も閉じずに持つ実装は、正しくても `Setup` になりうる（閉じるのは実行器を塞がずに 5 秒まで待つ）。
- 20 件の段は 308 の POST と別の host の絶対 URL だけ。ほかの状態と形は 20 件続けては見ない。
- 絞った口の段は同じ実装へ同じ 20 件を送るもので、拒否の件数を記録する。生の口の段が見逃す違反を見つけることは確かめていない。
- POST の 300・304〜306 の変異は 300 の行で止まるので、ほかの 3 行は個別には確かめていない。
- 失効の通知の送出は `ConnectionOutbound` を通らない。通知の側で 3xx を拒否として記録するのは使う側に残る。
- 組込み先の実クライアントでは実行していない。

## 実行した確認

2026-12-27 に、`main`（`337c5a0e`）から切った作業ツリー（未コミット）で実行した。

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0）
- `--test outbound_contract`（28 件）と `--lib outbound::`（92 件・ignored 3）を各 10 回繰り返し、10 回とも終了コード 0
- 一時的な変更の確かめ: `REDIRECT_ATTEMPTS` を 19 にすると 3 件の試験が落ちる。`client.rs` で `Location` を 1 回追う形にすると `(Redirect, RedirectFollowed)` が出る。どちらも戻した
- `--test outbound_contract` の時間: 変える前 58 秒、変えた後 70〜77 秒（試験が 3 件増えた分を含む。手元の値で、CI では測っていない）
- `make lint`・`make build`・`make test`（workspace 全体。通過 7,392・失敗 0・ignored 354）・`make check`・`make secret-scan`・`make secret-expose`・`make test-paths`・`make crate-deps`・`make lib-deps`（いずれも終了コード 0）
- `git diff --exit-code origin/main -- Cargo.lock crates/minimal-host/Cargo.toml scripts/secret-expose-list.txt`（差なし）
- `make api-diff` は、手元に `cargo-public-api` が無く終了コード 2 で未実施
- 接続だけを張る変異を足した後（2026-12-27）: `reached()` の接続の件数の比較を一時的に消すと、`breaking_only_the_twentieth_redirect_is_detected` だけが落ちる（27 件通過・1 件失敗）。戻した。`cargo test --locked -p fandhe-auth-minimal-host`・`make lint`・`make build`・`make test`（通過 7,401・失敗 0・ignored 354）・`make check`・`make secret-scan`・`make secret-expose`・`make test-paths`（いずれも終了コード 0）、足した変異の試験の 10 回の繰り返しは 10 回とも通過
- 同じ host の接続の件数の確かめ（2026-12-27。一時的な試験と変更で、戻した）: 今の検査では、同じ host の `Location` のときだけ元の受け口へ接続して閉じる形も、送るたびに予備の接続を張る形も、違反は 0 件。元の受け口の接続 1 件を求める検査を足すと両方が `(Redirect, RedirectFollowed)` になり、予備の接続の形を区別できなかった
- 上の範囲の記述を直した後（2026-12-27。`contract.rs` はコメントだけの変更）: `cargo fmt --all --check`、`cargo clippy --locked -p fandhe-auth-minimal-host --all-targets -- -D warnings`、`--test outbound_contract` を 3 回（各 28 件通過・72〜73 秒）、`--lib outbound::`（92 件通過・ignored 3）、`--doc`、`make check`・`make secret-scan`（いずれも終了コード 0）
- `security-auditor` の監査（2026-12-27。呼び出し元の報告）: 高 0・中 1（3xx の後に同じ接続へ続けて書く形を見ない、以前からの穴。この PR で直した）・低 5。直した後の監査の結果はここに書いていない。安全の確定ではなく、人のレビューの代わりにならない（`CG-2`）
- 監査の指摘を直した後（2026-12-27。負荷の高い手元の値で、CI では測っていない）: `--test outbound_contract` は、直す前の版で 28 件・79 秒、直した後は 29 件・66 秒（全ケースを 6 回流す `encoding_the_content_is_detected` を並べて流す形にした。期待は変えていない）

## 人が決めること

- 生の口が `Ok`、絞った口が拒否という分け方で、「20 件が拒否として記録される」を満たすと読むか。
- 別の host の移動先の接続 0 件まで契約に含めるか（同じ host の移動先の接続の件数は見ていない）。
- `RedirectTally`・`redirects` などの名前。
- 破壊的変更の印の要否。

## 判定

判定者・日付・結果: （空。人が記入する）
