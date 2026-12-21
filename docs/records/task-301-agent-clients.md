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
| stateless_verification_only | false | false |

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

## 2/4（#1155）他のクライアントと同じ読み込み

- 置いたもの: 試験専用の `client_registry/agent_clients/integration_tests.rs` の 10 件の試験。本番コード・公開 API・依存は足していない。
  - エージェント 2 件と、confidential 2 件・非エージェントの public 1 件を、同じ 1 回の `load_registrations` で読む（順序・種別・値）。
  - 非エージェントの結果は、エージェントを混ぜても単独のときと変わらない。エージェントの値は並びの位置によらない。
  - 同じ検査・同じ拒否を受ける: 宣言した上限の超過（全体を拒否し位置を返す）・共通の上限の超過・必須の項目の欠け・未知の項目（位置だけ）・`client_id` の重複。
  - エージェント専用の項目・経路が無い: 項目名は全て共通の一覧にあり、`agent_clients.rs` に独自の読み込み・検査・組み立てが無い（発見的な走査で、人のレビューの代わりにならない）。
- 「仕組み」は `load_registrations` と読んだ。`ClientRegistry` の契約は未実装で、使う箇所も無い。
- 〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。
- 残り: scope・有効期限・DPoP の適用は 3/4（#1156）、証明の無い要求の拒否は 4/4（#1157）。
- `load_registrations` への引数の追加（#7217）はこの時点で未マージ。マージ後は `integration_tests.rs` の `load` と `tests.rs` の `load` の呼び出しを合わせる。

## 3/4（#1156）登録のとおりの適用

- 置いたもの: 試験専用の `client_registry/agent_clients/apply_tests.rs` の 5 件の試験。本番コード・公開 API・依存は足していない。
  `integration_tests.rs` の `others()` の可視性を `pub(super)` にした（非エージェント 3 件の入力を共用するため）。
- 読み方: エージェント 2 件と非エージェント 3 件を 1 回の `load_registrations` で読み、その登録を適用する側へそのまま渡す。
  期待は試験側のリテラルの表（クライアントごとの既定の scope・追加できる scope・寿命・DPoP の要否）で持ち、不一致の件数が 0 であることと、比べた件数が表から計算した値と等しいことを確かめる。
  - scope: `grant_scope`（省略は既定にちょうど一致・明示は既定 ∪ 明示）と `check_registered`。他のクライアントの scope は `NotRegistered` で拒否される。
  - 有効期限: `issued_window` の `exp − iat` が登録の寿命と一致する（時刻 1,000 通り × 5 件。拒否 0 件）。
  - DPoP の要否: 登録が渡す `dpop_required()` が表のとおり（`agent-dpop` だけが真）。ここまでが 3/4 の範囲。
  - 入力の並びを逆にしても集計が変わらない。値を入れ替えた登録では不一致が 0 より大きくなる（集計が空振りしない対照）。
- 結線は未了: scope は #2937、寿命は TASK-284 で発行の経路へつなぐ。DPoP の「必須なら証明の無い要求を拒否する」判定は 4/4（#1157）で、証明の検証は `AGCR-11`〜`AGCR-24`（`TASK-431` の確認待ち）。
- 〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。値は試験の値で要件の値ではない。
- `load_registrations` への引数の追加（#7217）は未マージ。マージ後は `apply_tests.rs` の `load` も `integration_tests.rs`・`tests.rs` の `load` と合わせる。

## 4/4（#1157）証明の無い要求の拒否

- 置いたもの: 判定 1 つ（`client_registry/dpop_requirement.rs` の `require_dpop_proof`。crate 内）と、試験 2 ファイル（`dpop_requirement/tests.rs`・`agent_clients/proof_missing_tests.rs`）。公開 API・依存は足していない。
  - 規則: 登録の `dpop_required()` が真で証明が無ければ `ProofMissing` で拒否。それ以外は `Ok`。`client_id`・種別・grant の種類では分岐せず、交換にも refresh にも同じく掛かる。判定を飛ばす入口は置かない（`HOST-23`）。
  - `Ok` は証明の受理でも発行の許可でもない。証明が付いた要求は検証部（`AGCR-11`〜`AGCR-24`）を必ず通す。
- 読み方: core に発行の経路は無いので、「発行 0 件」は、DPoP 必須の登録で証明の無い要求を判定が全件拒否し `Ok` が 0 件であることとして示した。結線は `TASK-423`（#2871・#2873）。
- 切り分け: 証明の検証（`TASK-426`〜`TASK-428`・`TASK-777`、人の確認は `TASK-431`）には繋げていない。判定の module が `dpop` module を参照しないことを走査で確かめた（発見的で、人のレビューの代わりにならない）。
- 対外の種類（`AGCR-2` の `invalid_dpop_proof`）への写しはこの段に置かず、結線の段で行う。
- DPoP 不要の登録に証明が付いた場合の扱いは範囲外〔提案〕で、決めるのは人。
- 〔モック〕の単体試験で、`OCL-12` を確定にしない（`ACPT-7`）。値は試験の値で要件の値ではない。
- #7217 のマージ後は `proof_missing_tests.rs` と `dpop_requirement/tests.rs` の `load_registrations` の呼び出しも他の試験と合わせる。
