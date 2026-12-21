# TASK-322 許可する署名方式と typ の設定の必須の記録

`OCL-50`・`OCL-52`・`OCL-53` を扱う `TASK-322`（親 #1158）の記録の置き場。段ごとの節を各 issue が追記する。関連は `OCL-59`・`DPOL-21`・`SIGN-9`・`SIGN-10`。
この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`OCL-59` を満たしたとは言わない（未評価。`CG-2`）。
規則 1 の確認の記録にも、`LIB-15` の判定の記録にも当たらない。spec の本文は写さず ID で引く。

## 1/6 設定の必須を試験で固定（#1159）

### 1. 読み（記録者の読み。人が確かめる点）

- 「許可する署名方式と `typ` の設定の必須」は、`D-2026-12-12-14` の記録で `openidconnect` を使わない薄い検証部に渡す設定の必須と読む。
- 「client を作る経路」は、今の crate では `VerifierPolicy::new` と読む。client の型・設定の型は作らない（`TASK-320`・`TASK-324` の範囲）。
- 「`typ` の設定」は、必須の引数 `TokenKind` と読む。自由な文字列・リストにしない。種別ごとの固定（`SIGN-9`・`SIGN-10`）を保つ安全側の読み。

### 2. 経路の数え直し（`crates/client/src`、試験の外）

- `VerifierPolicy` を作る箇所は `VerifierPolicy::new` の 1 件。欄は非公開で、`Default`・`FromStr`・`From`・`TryFrom` の実装は 0 件。
- `AllowedAlg` の作り方は名前の完全一致 `from_exact_name` とリテラルの列挙子だけ。`none`・HS 系は表せない（`OCL-52`）。
- `allowed` が空なら `PolicyRejected::NoAllowedAlg`、`typ` は必須の `TokenKind` で 1 つに固定される。この仕組みは `TASK-672` 2/6（#340）で入っており、本段で本番のコードは変えていない。
- 子 module の `tests` は非公開の欄が見えるため、数の外とする。

### 3. 足した試験（`thin_verifier/tests/settings_required.rs`）

- 全ての `TokenKind` で空の許可リストは作れない。
- 許可できない名前だけの列（`none`・HS 系・小文字・空・末尾の空白）は許可リストが空になり作れない。有効な名前を含めば作れる。
- 全ての `TokenKind` で `typ` の無いヘッダは `TypMismatch`。自分の種別の `typ` だけを受ける。3 種の `typ` は空でなく互いに異なる。

### 4. 範囲外

- discovery との対照は 2/6、導く経路の走査は 3/6、機密クライアントの HS は 4/6、発行者の URL は 5/6・6/6。ポリシーの組み立ての経路は `TASK-324`。

### 5. 判定

- 読んだ spec の版: 手元の `c8be37ec` 時点の pin。実装の環境では spec 本体を読めていない。
- 判定者・日付・結果: （空。人が記入する）
