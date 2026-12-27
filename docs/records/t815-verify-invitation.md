# TASK-815（残り）: 招待の検証を 1 つの関数にまとめた段の版と確かめ（#7982。2026-12-27）

中身と残る限界は [task-815-attempt-gate.md](task-815-attempt-gate.md) の末尾の追記。根拠は `HOST-26`・`D-2026-12-27-1` の (3)(f)。ここは事実の記録で、`HOST-26` を満たしたとは読まない（`ACPT-7`）。

## 版の上げと差分検査

意図した破壊的変更で、版を 0.0.9 から 0.0.10 へ上げた（`AGENTS.md` の 2026-12-25 の追記・`task-717-version-bump.md`）。初めは 0.0.8 から 0.0.9 へ上げていたが、先に #8109 が 0.0.9 で `main` に入ったので、取り込んで上げ直した。差分検査は `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`（0.52.0）。

| base（`main`） | head | 結果 |
| --- | --- | --- |
| `8c97f7570f0806276974d81968dee6e262f7abc5` | `215cc57ef9c745f7384c2e6174279afa9ce2b2e0`（版を上げる前。0.0.8） | core は `check_invite_value`・`decide_invite_start` の削除（`function_missing`）と `InviteValueChecked`・`InviteStartAccepted` の削除（`struct_missing`）だけ。secret・db-tests・client・plugin-oidc は 0 件 |
| `337c5a0e060a2ce13de345d2a1adc6f66ace30cd` | `2e4c28c6600530b5a40a122168df8b4b2024392e`（照会を必須のメソッドにし、`main` を取り込んだ後。0.0.9） | core は上の 4 件と、必須のメソッド `InvitationStore::find_invitation` の追加（`trait_method_added`）だけ。secret・db-tests・client・plugin-oidc は 0 件 |
| `0fe78218fbbca3a5185d967abe7defb6f7f4caec`（#8109 の後。0.0.9） | `8f8bf81e494621ba66790b1af1a57f6e919589d9`（`main` を取り込み、版が base と同じ 0.0.9 の状態） | 2 行目と同じ項目だけ |

- どれも意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に書いた。上げた後の結果は PR 本文に書く（この記録は自分自身の head を書けない）。
- 道具が出さない破壊的変更: 契約テストの表 `lookup_cases` の追加（`LIB-12`）。
- 版を上げると CI の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。この低下を受け入れるかは人が判断する。

## 照会は必須のメソッド

レビューの指摘で、`InvitationStore::find_invitation` は既定の実装を持たない必須のメソッドに直し、走査（`crates/core/tests/db_contract_classify/contract_side.rs`）の「既定の実装が未対応を返す形」の許可を増やさない形にした（`invitation.rs` は 1 件のまま）。前例は `CredentialStore::register_additional_credential`。実装者はこのメソッドが無いとコンパイルできない。上の差分検査は、1 行目が直す前、2・3 行目が直した後の結果。

## 監査（AI による一次監査。安全の確定ではない。`CG-2`）

5 回行った。1〜3 回目の中（契約の表が誤った保存先の実装を見逃す形など）は直した。4 回目は高 0・中 0・低 2 で、低 2 件（消費の前に必ず照会していたこと、値の照合の軸の不足）も直した。5 回目（直しと `main` の取り込みの影響。head `215cc57ef9c745f7384c2e6174279afa9ce2b2e0`）は高 0・中 0・低 1。

6 回目（照会を必須のメソッドにした直しと `main` の取り込み。head `2e4c28c6600530b5a40a122168df8b4b2024392e`）は高 0・中 0・低 2。trait の doc の破壊的変更の列挙に `find_invitation` が無いことは直した。必須であることを単独で見る `compile_fail` が無いことは残した（既定の実装で誤りを返す形に戻せば走査が、固定の答えを返す形にすれば `suite::invitation` が見つける）。

前から残した低 1 件: 走査の G4 は、消した名前 `InviteLookup` だけを見る。別の名前の公開の trait は G1 が見る。
