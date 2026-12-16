# 検証コマンドと確認の範囲

`.claude/agents/implement/frontend-builder.md` から原文のまま移した部分（Step 3 の行 78〜95）。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

コマンドは 1 つずつ実行する。cargo の入口・wasm のビルド手順・lint の設定は未定（TASK-3）のため、決まるまでは次を使う。

```bash
make check
```

```bash
cargo build --workspace --locked
```

```bash
cargo tree --locked -p fandhe-auth-frontend -e normal,build --features "<本番で有効にする feature>" -i web-sys
```

`-e normal` だけでは build-dependencies が抜ける。`--all-features` は試験用の feature も有効にするため使わない（`../../rules/dependency-policy.md`）。

wasm32 のターゲットが導入済みなら `cargo build -p fandhe-auth-webauthn-wasm --target wasm32-unknown-unknown --locked` も実行する（未導入なら未実施と書く）。
ブラウザでの確認（PoC は Chrome・Firefox の仮想 authenticator のみ。Safari・実機は MS-9。CG-1 は旧構成の条件で、新構成の条件は CG2-1〜CG2-5）は実施した範囲だけを書く。
