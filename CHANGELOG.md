# 変更記録

この repo の公開 crate の変更記録。形は [Keep a Changelog 1.1.0](https://keepachangelog.com/ja/1.1.0/) に沿う。

- `LIB-9` により、deprecated にした項目と削除した項目には、置き換え先と移行の手順を `Deprecated`・`Removed` の節に書く（`D-2026-12-18-4` の (3)(d)）。
- 公開した版はまだ無い。`LIB-9` は最初に公開した版から当てる（同 (3)(b)）。

## [Unreleased]

### Changed

- 破壊的変更（`LIB-12`）: `fandhe-auth-core` の `IdentityLinkStore` に必須メソッド `list_linked_identity_summaries` を追加した（`TASK-757` 1/6・`IDLK-18`）。
  既定の実装は置かない（`HOST-23`）。この trait を実装する側は、`&PrincipalId` を受けて `Vec<LinkedIdentitySummary>` を返す形で実装を足す。
  版は 0.0.0 から 0.0.1 に上げた（0.0.x の上げは cargo の読みで破壊的変更を許す）。
