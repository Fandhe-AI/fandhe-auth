# scope の候補（慣習）

`.claude/rules/conventional-commits.md` から原文のまま移した部分（「scope の候補」節）。「上の」「下の」などの位置の表現は、元の `conventional-commits.md` の節の順序（形式 → type の使い分け → scope の候補 → 慣習 → 破壊的変更 → フックの迂回禁止 → コミットの実行）で読む。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。

## scope の候補（慣習。フックは検証しない）

- crate のディレクトリ名（段階は〔提案〕で、`./coding-rust.md` の表が正）: 段階 1 は `core` `secret` `db-tests` `client` `plugin-oidc`（`D-2026-11-20-2`）。
  段階 2 は `backend` `frontend` `webauthn-wasm`。位置が未定のものは `webauthn` `provider` `keys` `db-contract` `types`。
  SAML 等の外部ログイン Plugin（段階 2）の crate の scope は、名前の決定後に足す（未定。決める人は利用者。追跡先の TASK・Q は spec に無い）。
  2026-12-03 の線引きで予定の任意の別 crate（Provider・passkey・方式。Web 向けの部品）の scope も、名前の決定後に足す（`D-2026-12-03-20` の (5)(d)）。
  仮の呼び名（`crate-provider` 等）を scope に使わない。それまでは変更する既存の crate の scope を使う。
  組込み先の担当の crate（`db-pg` `db-migrate` `db-fandhe` `server`）は作らない前提のため通常は使わない（scope 名は残す）
  試験専用の stub は `rp-stub` `console-stub`（仮称。TASK-7・TASK-8）、結合試験のハーネスは `it-harness`（仮称。TASK-10）、passkey の E2E のハーネスは `e2e-harness`（仮称。TASK-11）、計測・負荷のハーネスは `load-harness`（仮称。TASK-12）、依存選定の試し実装は `trial-deps`（仮称。TASK-4・#35）、最小の組込み先・メモリの代替アダプター・模擬 Plugin は `minimal-host`（仮称。TASK-716）、credential 登録の PostgreSQL 参照実装は `adapter-pg`（仮称。TASK-587・#714）、第三者の組込み先に見立てた crate は `third-party-host`（仮称。TASK-718）
- 既存の scope 名は消さない。ただし試験用の RP の stub は、利用者の回答（2026-12-05）で `rp-stub` に名前を変え、旧名は scope の候補から外した。作る前の crate の scope は、その crate を作る変更の中で足す
- それ以外: `skills`（外部取得スキルの更新）・`claude`（`.claude/` の agents・rules 等）・`ci`・`hooks`
  （`lefthook.yml`・`scripts/hooks/`）・`deps`（依存の更新）
- 複数 crate にまたがる場合は scope を省略する。新しい crate を足したら同じ変更で本リストに足す

次の節は、2026-12-25 に `.claude/rules/conventional-commits.md` から原文のまま移した（context 予算）。

## type の使い分け

| type | 用途 |
| --- | --- |
| `feat` | 振る舞いの追加（spec の振る舞い ID を満たす実装） |
| `fix` | 不具合の修正 |
| `docs` | 文書のみの変更（README・rustdoc のみ） |
| `style` | 振る舞いを変えない書式のみの変更（rustfmt・空白） |
| `refactor` | 振る舞いを変えない構造の変更 |
| `perf` | 性能の改善 |
| `test` | 試験の追加・修正のみ |
| `build` | Cargo 設定・依存・`deny.toml`・ビルド手順の変更 |
| `ci` | `.github/workflows/` の変更 |
| `chore` | 上記に当たらない補助的な変更（Makefile・scripts・`.claude/` の整備等） |
| `revert` | 取り消し |
