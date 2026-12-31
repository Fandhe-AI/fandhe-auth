# TASK-305 client secret によるクライアント認証の記録

値・名前は仮称で、設計の判断は Claude の案（人が後で改められる）。どの行も満たした・確定にする記録ではない（`ACPT-7`・`CG-2`）。

## 1/6（#3563）登録の形と argon2id のハッシュの保存

### 済んでいる範囲

登録が argon2id の PHC 文字列の形のハッシュだけを持ち、平文の列を持たないこと（`SECR-8`）は `TASK-507`（`task-507-client-secret.md`）で実装済み。この段では保存の本番コードを足さず、項目が 19 欄になった後も同じ試験が通ることを確かめた。

### 足したもの

- 登録の項目 `allow_post`（`Flag`。`OCL-19`）。一覧の末尾で、19 項目になった。`ClientRegistration` の欄と読み取りも足した。
- 真の値の拒否。`convert_and_check` が、項目名 `allow_post` と種類 `RejectedValue` で全体を拒否する。

### 設計の判断（Claude の案）

- 任意で、省略は偽。偽は `client_secret_post` を許さない側で、必須にすると受理していた登録がすべて拒否に変わる。
- 真はプロファイルによらず拒否する（`OCL-19`・`OPRV-43`・`OPRV-73`）。「適合性テストの構成」を選ぶ口は無く、profile・feature・cfg・環境変数を新しく作って通さない。
- 公開の列挙子は足さない。認証方式の列挙（`TokenEndpointAuthMethod`）と 3 通りの受理は変えない。
- `argon2` の crate は足さない（この段にハッシュの計算・照合は無い）。

### 検証

- `ocl19_*` の 3 件（`load_tests`）と公開の入口の 1 件（`tests/client_registry_load.rs`）。拒否を足す前は `ocl19_allow_post_true_*` の 2 件が失敗した（`cargo test -p fandhe-auth-core --locked --lib client_registry`。終了コード 101）。
- `make lint`・`make check`・`make test` は終了コード 0。`cargo semver-checks`（`fandhe-auth-core`、`--release-type patch`）は 235 件合格。`cargo-public-api` が無い環境のため `make api-diff` は流せていない。
- 結果は〔モック〕の範囲。監査用のサブエージェントはこの作業では起動しておらず、実装者の OWASP 観点の自己確認だけ。

### 人の判断事項

1. 2/6（#3564）の着手前: argon2id の照合に使う crate を本体の新しい依存に足すか（`DPOL-4`・`DPOL-47`・`SECR-8`）。
2. 4/6（#3566）の着手前: 「適合性テストの構成」をどう選び、そこで `allow_post` の真をどう受けるか。今の 2 つのプロファイルはどちらも受けない。実行時に選べる口を足す場合は、`DPOL-32` の許可済みの例外（3 件で固定。`D-2026-12-12-16` の (3)(b)）に当たるかも合わせて伺う。同じ検査を #3575（`TASK-273` 6/8）も受け入れ条件に持つ。
3. 項目名 `allow_post`（仮称）と、任意・省略は偽の扱いの確定。

2/6 以降の認証・照合・`client_secret_post` の受け付け・discovery は未実装。

引き継ぎ: 2/6 の検証は、先に `AttemptGate` に聞き、拒否なら進まない（`D-2026-12-31-3` の (3)(b)）。4/6 で真を受ける形を足すときも、自社 RP（`OPRV-43`・`OCL-29`）・public・`private_key_jwt` の登録の真は拒否のままにする（後の 2 つは Claude の案）。
