# TASK-301 エージェント用クライアントの登録の記録

対象の行は `OCL-12`（検討中。この記録は確定にしない。`ACPT-7`）。根拠は `D-2026-10-16-14` の (10)。
置き場は今の `crates/core/src/client_registry/`。受け先の別 crate は `D-2026-12-03-20` の予定で、人の記録まで core に置く。

## 1/4（#1154）登録の入力 2 件

- 置いたもの: 試験専用（`#[cfg(test)]`）の入力 `agent_dpop_entry`・`agent_bearer_entry`（`client_registry/agent_clients.rs`）と、
  読み込みの試験（同 `tests.rs`）。入力は `load::load_registrations` だけを通す。
- 本番の値の持ち主は組込み先である（`AGCR-4`・`AGCR-6` の担当の分割）。本体に本番の値は置かない。値の決定は人が行う。

| 項目 | agent-dpop | agent-bearer |
| --- | --- | --- |
| client_type | public | public |
| redirect_uris | 空 | 空 |
| default_scopes | agent-test-a | agent-test-a |
| grantable_scopes | agent-test-a, agent-test-b | agent-test-a |
| token_lifetime_secs | 37 | 13 |
| declared_max_lifetime_secs | 74 | 26 |
| dpop_required | true | false |
| first_party_rp | false | false |

値はすべて試験の値で、要件の値ではない。2 件で値を変えたのは、後続の適用の試験が取り違えを見分けられるようにするため。

- `redirect_uris` は空: エージェントは認可コードの経路を使わない。仮の URI を置かない。
- 資格情報の項目は省略: public は持たない（`OCL-5`）。足すと `NotAllowedForPublic` で拒否されることを試験で確かめた。
- `first_party_rp` は偽。交換専用の scope は入れない（トークン交換は本体の範囲外。`D-2026-12-03-20`）。

### 人の判断・後続

- 登録の「有効期限」は `token_lifetime_secs`（`OCL-6`）と `declared_max_lifetime_secs`（`OCL-7`）だけ。
  refresh の寿命・登録の絶対期限（`AGCR-4`〜`AGCR-6`）と grant の種類は登録の項目に無い（関係式の検査は `TASK-424`）。
- `redirect_uris` を必須のまま空で受けるかは `TASK-296` の記録のとおり〔提案〕で、決めるのは人。
- `sector_identifier` の省略の扱い（`CLM-7`）は〔提案〕。
- 統合は 2/4（#1155）、適用の試験は 3/4（#1156）、証明の無い要求の拒否は 4/4（#1157）。
