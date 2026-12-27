# TASK-815（残り）: 招待の検証を 1 つの関数にまとめた段の版と確かめ（#7982。2026-12-27）

中身と残る限界は [task-815-attempt-gate.md](task-815-attempt-gate.md) の末尾の追記。根拠は `HOST-26`・`D-2026-12-27-1` の (3)(f)。ここは事実の記録で、`HOST-26` を満たしたとは読まない（`ACPT-7`）。

## 版の上げと差分検査

意図した破壊的変更で、版を 0.0.8 から 0.0.9 へ上げた（`AGENTS.md` の 2026-12-25 の追記・`task-717-version-bump.md`）。差分検査は `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`（0.52.0）。

| base（`main`。0.0.8） | head | 結果 |
| --- | --- | --- |
| `8c97f7570f0806276974d81968dee6e262f7abc5` | `215cc57ef9c745f7384c2e6174279afa9ce2b2e0`（版を上げる前。0.0.8） | core は `check_invite_value`・`decide_invite_start` の削除（`function_missing`）と `InviteValueChecked`・`InviteStartAccepted` の削除（`struct_missing`）だけ。secret・db-tests・client・plugin-oidc は 0 件 |

- どれも意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた。上げた後の結果は PR 本文に書く（この記録は自分自身の head を書けない）。
- 道具が出さない破壊的変更: 契約テストの表 `lookup_cases` の追加（`LIB-12`）。
- 版を上げると CI の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。この低下を受け入れるかは人が判断する。

## 照会は必須のメソッド

レビューの指摘で、`InvitationStore::find_invitation` は既定の実装を持たない必須のメソッドに直し、走査（`crates/core/tests/db_contract_classify/contract_side.rs`）の「既定の実装が未対応を返す形」の許可を増やさない形にした（`invitation.rs` は 1 件のまま）。前例は `CredentialStore::register_additional_credential`。実装者はこのメソッドが無いとコンパイルできない。上の差分検査は、直す前の head の結果。

## 監査（AI による一次監査。安全の確定ではない。`CG-2`）

5 回行った。1〜3 回目の中（契約の表が誤った保存先の実装を見逃す形など）は直した。4 回目は高 0・中 0・低 2 で、低 2 件（消費の前に必ず照会していたこと、値の照合の軸の不足）も直した。5 回目（直しと `main` の取り込みの影響。head `215cc57ef9c745f7384c2e6174279afa9ce2b2e0`）は高 0・中 0・低 1。

残した低 1 件: 走査の G4 は、消した名前 `InviteLookup` だけを見る。別の名前の公開の trait は G1 が見る。
