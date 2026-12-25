# TASK-234: passkey の削除（記録）

対象は `TASK-234` の 1/6（#1508）と、`SESS-33`・`SESS-38`・`SESS-45`・`PKEY-26`。2/6 以降もここへ追記する。base は `61a3a545`。
判定と「確定」への変更は人が行う（`ACPT-7`）。この記録はどの行も満たした・確定したとは書かない。spec は ID だけで引く。
spec の原文は計画の段で pin `282746f` を読んだ。実装の段では読み直していない。

## 1. 1/6 で置いたもの

再認証の鮮度を確かめてから `RevocationStore::revoke_credential_with_notice` を 1 回呼ぶ入口（`crates/core/src/passkey_delete.rs`）。

- 共通の鮮度の関門（#1709）は、着手の時点の `origin/main` に無かった。`api_key::session_gate` の `resolve_session`・`check_recent_auth` を呼ぶ。
  変更は可視性の 2 か所だけで、窓の判定は写していない。#1709 と衝突した場合、`session_gate.rs` は #1709 の側を採る。
  - 2026-12-25 追記（上の 2 行は着手の時点の記録）: `origin/main`（`d112a9eb`。#1709）を取り込み、入口は共通の関門 `reauth_gate` の `require_fresh` を直接呼ぶ形にした。
    `session_gate.rs` と `api_key.rs` は `origin/main` の内容で、可視性の変更は戻した。
- 再認証をしていなくても、ログインの `auth_time` が窓の内なら削除は通る。この扱いは `SESS-40`（検討中）による。陽性対照の試験もログインだけのセッションで成功を期待する。
- `keep_session` は `None`（操作中を含む全セッションが失効する）。残す形（`SESS-34`・検討中）は #1511 が入れる。
- `PKEY-26` は狭く扱った。削除を契約の失効で表し、成功の後は対象を有効に数えず、拒否の後は有効なまま残ることを模擬で見ただけである。
- 入口・型・module の名前と置き場は仮称（`LIB-15`）。crate 内で、本番の呼び出しは無い。

## 2. 範囲と担当

| 項目 | 担当 |
| --- | --- |
| 削除と失効の原子性の確かめ | #1509（2/6） |
| 通知の記録 | #1510（3/6） |
| 操作中のセッションを残す形（`SESS-34`） | #1511（4/6） |
| 削除した passkey でのログインの拒否 | #1512（5/6）・`TASK-201` |
| 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`） | `TASK-614`・#2248 |
| 専用のエラーの状態コードと文字列（`SESS-45`） | #1710 |
| 5 操作への配線 | #1711 |
| 窓の設定との結線と上限 | `TASK-237` |

## 3. 残り

- 最後の 1 つの削除を拒否しない。本番の経路へつなぐ前に `TASK-614`・#2248 が要る。
- 鮮度の判定から書き込みまでの間にセッションが失効する隙間は塞いでいない（#1711 で扱う想定で、確かめていない）。
- 読み出しの契約は「能動的な認証が無い」を表せず、外部ログインだけで確立したセッションが窓の内で通りうる。#1709 の側の扱い。
  - 2026-12-25 追記（上の行は取り込み前の記録で、今の契約には当たらない）: 読み出しの契約は認証時刻の無しを持ち、共通の関門が拒否する（`IDLK-24`）。
    模擬の保存先で、認証時刻の無い通常スコープのセッションが拒否されることを見た。どの入口が認証時刻の無しを保存するかは確かめていない。
- 拒否の監査の記録は置いていない。種類と担当は未確認で、足す場合は追跡先を確かめて利用者に伺う。

## 4. 流したコマンドと結果

保存先は〔モック〕で、実 DB・実ブラウザの確認ではない。

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 9 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib api_key` | 0 | 158 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test deprovision_call_site_scan` | 0 | 3 passed・0 failed |
| `make lint` | 0 | |
| `make build` | 0 | |
| `make test` | 0 | 6334 passed・0 failed |
| `make check` | 0 | この記録を置いた状態で流した |

変異の確認: 入口の鮮度の確認の呼び出しを一時的に外すと、`passkey_delete` の 9 件のうち 3 件（窓の超過・再認証・窓の不正）が失敗した。元に戻して上の結果を得た。

`security-auditor` の監査はしていない（実装の担当がサブエージェントを起動できないため、担当自身の OWASP の観点の確認だけ）。

2026-12-25 追記（上の表と文は取り込み前の base `61a3a545` の結果。`d112a9eb` を取り込んだ後に流し直した結果は次のとおり）:

| コマンド | 終了コード | 要約 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib passkey_delete` | 0 | 10 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib api_key` | 0 | 158 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test deprovision_call_site_scan` | 0 | 3 passed・0 failed |
| `make lint` | 0 | |
| `make build` | 0 | |
| `make test` | 0 | 6353 passed・0 failed |
| `make check` | 0 | この追記の前の状態で流した |

変異の確認: 入口の `require_fresh` を一時的に `resolve_session` に替えると、10 件のうち 4 件（窓の超過・再認証・窓の不正・認証時刻の無し）が失敗した。元に戻した。

2026-12-25 追記 2: その後 `origin/main`（`bccfc88a`。#7928）も取り込んだ。衝突は秘密値の型の一覧の 3 文書だけで、両側の行を残した。
取り込み後の `make lint`・`make build`・`make check` は終了コード 0、`make test` は 6354 passed・0 failed（`check` はこの追記を置いた状態で流した）。

## 5. `TASK-616` 6/8（#868）で変わった点

2026-12-25 追記（上の節は 1/6 の時点の記録）: `delete_passkey_with_session` は `revoke_credential_with_notice` を直接呼ばず、鮮度の確認の後に `ledger_append` の台帳先行の削除を通す（`AUDB-68`。経路の記録は TASK-616 の台帳の記録）。
持ち主の照合は台帳の追記の前に行い、他の本人と未知の credential は同じ拒否で、何も書かない。3 章の「最後の 1 つを拒否しない」残りはそのままで、並行の削除については TASK-616 の台帳の記録にある #2238 も要る。
