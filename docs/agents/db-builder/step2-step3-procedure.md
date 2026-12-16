# Step 2・Step 3 の手順と検証コマンド

`.claude/agents/implement/db-builder.md` から原文のまま移した部分（Step 2 の見出しから Step 3 のコマンドまで（行 68〜89））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

### Step 2: 契約 → 契約テストの構成の順に変える

1. 契約 trait に操作を足す（意味・前提・誤りをドキュメンテーションコメントに書く）
2. `db-tests` の構成（契約の操作だけを呼ぶ形。実装を差し替えられる形）を整える
3. 契約テストのケースが無い操作は、test-writer への依頼事項として報告に挙げる
4. 実装（PostgreSQL 等）・migration が要る事柄は、組込み先の担当として報告に挙げる

### Step 3: 検証する

コマンドは 1 つずつ実行する。cargo の入口と lint の設定、開発 DB の立て方は未定（TASK-3・TASK-5。TASK-5 は契約テスト用 PostgreSQL の Docker 構成まで）のため、決まるまでは次を使う。

```bash
make check
```

```bash
cargo build --workspace --locked
```

```bash
cargo test -p fandhe-auth-db-tests --locked
```
