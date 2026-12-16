# 依存監査と deny.toml

`.claude/agents/implement/infra-builder.md` から原文のまま移した部分（実装の要点の「依存監査」「deny.toml」（行 62〜65））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

- **依存監査**: CI で advisories・bans・licenses・sources の 4 検査と `cargo-audit` を、例外を含まない厳格版の設定で実行し、全成功しない変更をマージさせない（DPOL-33〜35）。
  advisory DB は実行前に 1 回取得し、各実行は取得なし（`--disable-fetch`・`--no-fetch`）・`Cargo.lock` を書き換えない（`--locked`）で流す（DPOL-33）
- **deny.toml**: licenses 許可リスト（DPOL-22・DPOL-24）、bans の `rsa`・`openssl`・`native-tls`（DPOL-10・DPOL-11・DPOL-13・DPOL-18・DPOL-46。DPOL-12 は移管）、sources は crates.io のみ（DPOL-25）。
  TASK-2 の残り（`Cargo.toml` の license、`[licenses.private] ignore = false`）もここで扱う。例外の追加は理由・期限・範囲を付けた案に留め、承認は人（DPOL-20）
