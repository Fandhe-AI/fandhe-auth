# TASK-302 `backchannel_logout_uri` の検査の記録

対象の行は `OCL-13`（検討中。この記録は確定にしない。`ACPT-7`）。置き場は今の `crates/core/src/client_registry/backchannel_logout.rs`。
予定の置き場の crate は無く、`LIB-15` の判定が記録されるまで足さない（`D-2026-12-03-20` の (4)(c)(ii)）。

## 1/4（#432）本番の URL 検査

- `load::load_registrations` が必ず呼ぶ。https だけを受け付け、http・他の scheme・解釈できない URL は拒否する（allow-list）。scheme は大文字小文字を区別しない。
- 解析は自前の最小限（`dpop/htu.rs` に倣う）。空白・制御文字・非 ASCII・不正な host・port を拒否する。名前解決も接続もしない（`HOST-7`）。
- userinfo つきは、#433 の専用の理由が入るまで「解釈できない URL」として拒否する（fail-closed）。
- 拒否の理由は値を持たない（`SECR-11`・`SECR-23`）。検査を外す設定は置かない（`DPOL-32`）。
- この段では開発の例外が無く、`http://localhost/...` も拒否される。

### 人の判断の待ち

- fragment の拒否（`OCL-13` に無いため入れていない）。
- 自前の解析の確認（`TASK-83`）。

## 2/4 userinfo の拒否（#433）

未着手。

## 3/4 開発構成（#434）

未着手。範囲は `D-2026-12-12-17` の (3)(c) に従う。

## 4/4 1 クライアント 1 件の制約・構成別の試験（#435）

未着手。許すネットワークの CIDR は `TASK-389`。
