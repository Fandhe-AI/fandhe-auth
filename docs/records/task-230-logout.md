# TASK-230: ログアウトと他の全セッションの失効（記録）

対象は `TASK-230` の 1 段目（core の部分）の最後の段（#1492）と、`SESS-5`・`SESS-27`・`SESS-28`・`CSRF-2`。調べた base は `e3ca1a88`。
判定と「確定」への変更は人が行う（`ACPT-7`）。この記録はどの行も満たした・確定したとは書かない。spec は ID だけで引く。

## 1. 1 段目の段ごとの結果

| 段 | PR | 内容 |
| --- | --- | --- |
| 1/8 | #7691 | ログアウトの判定の入口（`session_logout.rs`） |
| 2/8 | #7850 | 成立したときの認証 Cookie の消去の指示 |
| 3/8 | #7865 | ログアウト前の値の拒否の試験と状態コードの指示 |
| 4/8 | #7872 | 他の全セッションの失効の判定 |
| 5/8 | #7902 | 失効の後の一覧の件数の試験（`session_list_display/revoke_others_tests.rs`） |

試験の保存先は〔モック〕で、実 DB・実ブラウザでの確認ではない。

## 2. `CSRF-2` の確認の担当

別 origin からのログアウトと他の全セッションの失効の送信が拒否されること（`CSRF-2`）の確認は、CSRF の側の `TASK-524`（#624）が持つ。
`TASK-230` では確かめ直さない。

| 操作 | 判定の入口 | `TASK-524` の form |
| --- | --- | --- |
| ログアウト | `revoke_current_session` | `FormKind::Logout` |
| 他の全セッションの失効 | `revoke_other_sessions` | `FormKind::RevokeOthers` |

- 結果は `task-524-csrf-e2e.md` の「3/8」「5/8」「8/8」「Firefox の実行」の節にある。Gate 無しの対照の CI での実行は `task-526-gate-ci.md` にある。
- 結果は〔仮想〕で、組込み先の本番の経路・Gate の登録の確認に数えない（`D-2026-12-19-11` の (3)(b)）。
- 利用者の成果の受け入れ（`D-2026-12-24-2` の (3)(f)）は仮想の認証器の Chrome・Firefox の範囲で、Safari・実機を含まず、行のステータスは変わらない。

## 3. 接続点

順序は、Gate の判定（`csrf_gate` の `decide`）→ 認証（`SessionStore::authenticate_session`）→ 判定の入口 → 応答。

呼び出し側が守ること:

- `Allow` の要求だけを入口へ通す。`NotChecked` は `rejection_status` が `None` でも通過を意味しないので、状態コードの有無で通さない。
- この 2 つの経路を Gate の除外のパスに入れない（`CSRF-5`・`CSRF-20`）。安全なメソッドで状態を変えない（`CSRF-4`）。
- ヘッダの値は `CsrfGateRequest` の契約どおりに渡す（`CSRF-22`）。

Gate の登録・403 の送出・経路・ハンドラは組込み先が行う。

つながっていない部分: Gate と実際の判定の入口を通しで流す試験は無い。E2E の受付は core の `decide` を使うが、
状態は試験の模型で、判定の入口は crate 内のため呼んでいない。

## 4. 経路は暫定

- core の本番のコードは経路名を持たない。`/logout`・`/sessions/revoke-others` は試験の代わりの名前で、**暫定**である。
- 経路の確定は `TASK-35`（#3664）。認証セッションの経路の一覧は `TASK-231` の 8/8（#1501）が作って渡す。
- 経路名が決まっても、判定と要求値は変わらない。

## 5. 流したコマンドと結果

この記録と doc の変更を置いた状態（base `e3ca1a88`）で流した。結果の欄はコマンドの後に書き、書いた後に `make check` をもう一度流した。

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib session_logout` | 0 | 21 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib csrf_gate` | 0 | 51 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test csrf_gate_switch_scan --test deprovision_call_site_scan` | 0 | 20 passed と 3 passed・0 failed |
| `cargo test -p fandhe-auth-e2e-harness --locked --test csrf_attack_env` | 0 | 28 passed・0 failed |
| `make lint`・`make build` | 0 | 失敗なし |
| `make test` | 0 | 6279 passed・0 failed・285 ignored |
| `make check` | 0 | 失敗なし |
| `cargo doc -p fandhe-auth-core --no-deps --document-private-items --locked` | 0 | 警告はあるが、`session_logout` を指すものは無い |

ブラウザの E2E（`make e2e-chrome`・`make e2e-firefox`）は、コードの振る舞いを変えていないので今回は流していない。

## 6. 残り

| 残り | 追跡先 |
| --- | --- |
| 組込み先が流したブラウザでの確認の記録の照合（2 段目） | #1490・#1491（`owner:joint`） |
| `SESS-5` の https の段 | 時期と追跡先は未決（`D-2026-12-07-10` の (5)(d)） |
| Gate を要求の経路に 1 か所だけ登録すること | #610 と組込み先 |
| 本番の経路での別 origin の拒否 | 組込み先の記録。受け先の行を人が確かめて記録するまで今の行が有効（`D-2026-12-03-20` の (4)(c)(i)） |
| 人のセキュリティレビュー | 本番の開始の前の `TASK-810`（未実施）。`TASK-83` は人のレビューをせずに閉じた（`D-2026-12-12-13`） |

## 7. 人の判断待ち

- 判定の入口の名前・置き場・公開（`LIB-15`）。
- `StoreError::Rejected` を「すでにログアウト済み」と読むか。
- 入口を公開した後に、Gate と判定の入口を通しで流す試験を置くか。
