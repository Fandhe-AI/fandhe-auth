# 禁止・制限のある crate の逆引き（Step 4）

`.claude/agents/quality/dependency-auditor.md` から原文のまま移した部分（Step 4 の本文全体（99〜126 行目））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。

```bash
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i rsa
```

```bash
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i openssl
```

```bash
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i native-tls
```

```bash
cargo tree --locked --workspace -e normal,build --target all --features "$PROD_FEATURES" -i reqwest
```

```bash
cargo tree --locked --workspace --exclude fandhe-auth-webauthn-wasm -e normal,build --target all --features "$SERVER_FEATURES" -i web-sys
```

`web-sys` は、持てる 1 crate（段階 2 のブラウザ側 WebAuthn モジュール `fandhe-auth-webauthn-wasm`）を `--exclude` で除いた workspace 全体で調べる（DPOL-40）。サーバー側の crate の選定を判断に任せない。`--exclude` の crate が workspace に無い（段階 2 の前）と cargo が誤りで止まる場合は、`--exclude` を外して同じコマンドを流す（除く対象が無いので全 crate が対象になる）。それでも `web-sys` が出たら検出ありとして書く。組込み先の本番バイナリのビルドでの確認は組込み先の担当で、この Agent は扱わない。

一致が無いときの出力は 2 通りある。(1) 対象が `Cargo.lock` に無いと `did not match any packages` の誤りで非 0 終了する。(2) 対象が `Cargo.lock` にあっても本番のグラフ（`-e normal,build`）に無いと、終了コード 0 で `nothing to print` を出す。終了コードだけで読まず、出力の文言で読む。「一致なし（absent）」と読むのは、(1) は stderr を取得でき、指定した `-i` の対象についての `did not match any packages` の診断だけのとき、(2) は終了コード 0 で、`nothing to print` の他に木の出力が無いとき。(2) を実行失敗と書かない。別の誤り・別の対象への診断・stderr 不明は「実行失敗」と書き、「検出なし」に集計しない。`--exclude` 等で絞り込んだ結果の 0 件は「filtered」と書き、absent と混ぜない（`../../rules/dependency-policy.md` と同じ）。
`openssl` は逆依存の根が webauthn-rs 系だけかを見る（DPOL-10・DPOL-11・DPOL-13。DPOL-12 は移管）。`rsa` は本番依存（RP 向け crate を含む）で 0 件か（DPOL-18・DPOL-21 は未評価。両方とも逆引きだけでは満たさない）、
`native-tls` は 0 件か（DPOL-46）、`reqwest` は本体の依存で 0 件か（HOST-7・HOST-9。`D-2026-11-20-4`（根拠は HOST-7 の期待欄）で HTTP クライアントの具象 crate は本体の依存に持たない。検討中・〔提案〕）、`web-sys` はサーバー側のビルドに入る crate で 0 件か（DPOL-40）を見る。`-e normal,build` は build-dependencies を含め、dev-dependencies を除く（`-e normal` だけでは build-dependencies が抜ける）。
試験だけの依存は呼び出し元が求めたときに `-e dev` で別に見る。
機械の検査は `reqwest` の名前だけで、他の具象 crate（`hyper` の client・`ureq` 等）はレビューで見る（名前の一覧は TASK-668 まで無い）。検査する名前の一覧は未定（TASK-668 で決める。`deny.toml` の bans へ足すかは利用者が決める）。
（→ 2026-12-12: 本体の 4 crate（`core`・`secret`・`db-tests`・`client`）の本番の依存には、`scripts/check-lib-deps.sh`（`make lib-deps`。`make lint` の末尾からも呼ぶ）が `reqwest`・`ureq`・`isahc`・`surf` の 4 名と `web-sys` も見る（完全一致の 5 行。`D-2026-12-12-1` の (3)(c)・`D-2026-12-12-3`・`D-2026-12-12-4`）。上の「`reqwest` の名前だけ」は workspace 全体の逆引きの機械の検査の話で、そのまま残る。上の文は記録した時点のもので、書き換えない）
