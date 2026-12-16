# 段階 2 候補 crate と予定の置き場の表

`.claude/agents/implement/core-builder.md` から原文のまま移した部分（対象スコープの節の候補の名前の表（行 46〜52））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

| 候補の名前 | 役割 | 特に効く ID | 予定の置き場（仮の呼び名） |
|-----------|------|------------|--------------------------|
| `fandhe-auth-webauthn` | WebAuthn アダプタ | `webauthn-rs`（PoC で既定の options を確かめた版は 0.5.5。PKEY-4。固定の根拠は DPOL-4・DPOL-10）。state の期限は core が `now < expires_at` で判定 | `crate-passkey`（passkey の検証。F-pkey）。TOTP・コード・API Key の検証は `crate-amth` |
| `fandhe-auth-provider` | OIDC/OAuth Provider 層 | SIGN-1・SIGN-2・SIGN-6・SIGN-9・SIGN-10・SIGN-16・SIGN-17 | `crate-provider`（OIDC Provider・クライアント登録・クレーム・ローカルエージェントの認可。F-oidc・F-agent）。検証部は `fandhe-auth-client`（B-shared-types） |
| `fandhe-auth-keys` | 鍵管理 | 署名鍵は KEK で包む（SECR-5・SECR-6） | `crate-provider`（署名は (3)(c)、KeyStore と鍵の退役・切替は (3)(b)(iv)） |
| `fandhe-auth-types` | 共有型 | DPOL-39（I/O なし・wasm32 でビルド可） | `fandhe-auth-client` の共有型と検証部（B-shared-types）。`LIB-2` の client の依存の文との関係は未決（(5)(l)）で、決まるまで `LIB-2` の文のまま守る |
| `fandhe-auth-db-contract` | 領域ごとの契約 trait | db-builder の担当 | core の契約は誰もが使う store だけ。任意の別 crate だけが使う store の契約はその crate（B-store。`D-2026-12-03-20` の (3)(b)(iv)。`AUDB-9`〔WebAuthn の state の一度だけの消費と期限〕は state の共通の形の契約テストとして core に残る。`../../rules/db-layer.md`） |
