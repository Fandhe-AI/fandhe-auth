# TASK-538 `state` の Cookie の消去と 2 回目の拒否の記録（#1983）

RP 向け crate（`fandhe-auth-client`）の、使い終わった `state` の Cookie の消去と、同じ `state` の 2 回目の拒否の記録。
根拠の ID は `CSRF-49`・`OCL-49`（どちらも検討中）。数の上限（#1982）は `t538-cookie-limit.md`。

受け入れ条件の 3 点は、既に入っている実装（`TASK-321`・#1982）で作られている。本番のコードは変えず、試験を 1 件足した。

| 条件 | 実装 | 試験・検査〔モック〕 |
| --- | --- | --- |
| 使い終わった Cookie が `Max-Age=0` で消える | `StateSetCookieValue::clear`、`CallbackOutcome::clear_state_cookie` | `csrf49_matched_state_returns_the_clear_value_for_its_own_cookie`、`csrf49_clear_value_ignores_the_configured_max_age`、`ocl49_a_finished_tab_clears_only_its_own_cookie`、`csrf49_a_refusal_around_consuming_clears_the_issued_cookie` |
| 同じ `state` の 2 回目は拒否 | `complete_callback`（`peek` → 結び付けと時刻の確認 → `consume_once`） | `ocl49_the_same_state_never_completes_twice`、`ocl49_a_finished_tab_clears_only_its_own_cookie`、`ocl49_concurrent_callbacks_complete_exactly_once`、`ocl49_a_state_that_failed_after_consuming_stays_used` |
| `Set-Cookie` を足す箇所は発行と消去の 2 つ | `set_cookie.rs` の `issue` と `clear` | `make set-cookie` |

- 「2 つの箇所」は、値を組み立てる箇所（発行と消去）と読む（Claude の読みで、決定ではない）。`clear` の呼び出し元は複数ある。
- 足した試験は、消費の段の前後で拒む 7 通り（期限切れ・時刻不明・消費の口の失敗・消費時に行が無い・競合の負け・保存の側の期限切れ・復号できない値）で、
  消去値の名前が発行した Cookie と同じで、`Max-Age=0` であることと、交換と検証の口を呼ばないことを見る。
- 次の壊し方を 1 つずつ当てて確かめた（確かめた後は元に戻した）: `complete_callback` の消去値の名前を別の値から導くと
  足した試験が落ちる（足す前は全件合格した）。`clear` の `Max-Age` を 1 にすると落ちる。`Self::assemble` を呼ぶ
  3 つ目の関数を足すと `make set-cookie` が失敗する。
- 消去値を返さない場合: `state` か結び付けの欠落・不一致、消費済みの行の再送、許容幅を越えて開始より前の時刻など。Cookie は有効時間
  （最大 10 分）で消える（理由は `task-321-state-cookie.md`）。
- 期限切れで消去値を返すことは利用者の決定（`D-2026-12-30-4` の (3)(d)、照合してから返すことは `D-2026-12-30-7` の (3)(h)）。
  時刻不明・消費の口の失敗・消費時に行が無い・競合の負け・復号できない値で返すことは Claude の読みで、判定は
  `task-321-state-cookie.md` の「結び付けの一致の後の拒否で消去値を返すこと」の欄で人が行う。
- 期限切れの行が保存から消えた後は、照合できないので返さない（`D-2026-12-30-12` の (3)(c)(e)）。
- 残り: 実際のブラウザで Cookie が消えることの確認（#1985・#1986 の条件に足した。Claude の案）、応答への付与の結線（#7877）、
  `SameSite` の 2 構成（#1984〜#1986）、2 タブ（#1987）、loopback（#1988）。
- `CSRF-49`・`OCL-49` は検討中のままで、満たしたとは言わない（`ACPT-7`・`CG-2`）。

人が確かめる点（判定欄は人が書く）。

| 確かめる点 | 判定 |
| --- | --- |
| 「2 つの箇所」を組み立ての箇所と読むこと | |
| 実際のブラウザでの消去の確認をどの作業で行うか | |
