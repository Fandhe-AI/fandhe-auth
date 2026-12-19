# 変更記録

この repo の公開 crate の変更記録。形は [Keep a Changelog 1.1.0](https://keepachangelog.com/ja/1.1.0/) に沿う。

- `LIB-9` により、deprecated にした項目と削除した項目には、置き換え先と移行の手順を `Deprecated`・`Removed` の節に書く（`D-2026-12-18-4` の (3)(d)）。
- 公開した版はまだ無い。`LIB-9` は最初に公開した版から当てる（同 (3)(b)）。

## [Unreleased]

### Added

- `fandhe-auth-core` に、連結の行が保存してよい項目を限る型 `StoredIdentityLink` を追加した（`TASK-757` 3/6・`IDLK-19`）。
  `LinkedIdentitySummary` に `from_stored` と、連結日時・最後のログインの時刻の getter を追加した（`new` の引数は変えず、時刻は `None`）。
  既存の実装はそのままコンパイルできる。
- `fandhe-auth-core` の `IdentityLinkStore` に `list_linked_identity_summaries` を追加した（`TASK-757` 1/6・`IDLK-18`）。
  既定の実装は `list_external_identities` の 1 件ごとに接続 ID だけの要約を作る（安全側。`HOST-23`）で、既存の実装はそのままコンパイルできる。
