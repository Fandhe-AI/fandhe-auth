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

## 2/6（#3564）`client_secret_basic` の認証の規則

追記。上の 1/6 の文は記録した時点のもので、書き換えない。

### 条件の出所

- 先に `AttemptGate` に聞き、拒否なら進まない: issue #3564 の 2026-12-31 の追記（番号 230 の利用者の答え）。1 回の認証で聞くのを 1 回だけにするのは Claude の案。上の引き継ぎが引く `D-2026-12-31-3` の本文は確かめていない。
- 照合を口に頼む形・答えの 3 列挙・`argon2` を core に足さないことなど: 同じ issue の追記（番号 346。推奨で進めた分で、利用者が最後に確認する）。上の人の判断事項 1 は、この形で進めた。`LIB-15` の判定の記録ではない。

### 足したもの

- `client_registry/client_secret_auth`（crate 内）: 照合の口 `ClientSecretVerifyPort`、答え `ClientSecretVerdict`、`authenticate_client_secret_basic`。名前はすべて仮称。
- `AttemptKind::ClientAuthentication`（公開の `non_exhaustive` の列挙の末尾）。
- 自社 RP（`first_party_rp` が真）の登録は、`client_secret_basic` でも認証しない（`OCL-29`・`OCL-18`。push 前のレビュー指摘で追加。自社 RP をこの印で見分けるのは Claude の案）。secret を使わない登録と同じに扱う。読み込みは今もその構成を受理する（#3047）。
- 本番の呼び出し元は無い（トークンエンドポイントは未実装）。`Cargo.toml`・`Cargo.lock`・秘密値の取り出しの一覧は変えていない。
- `key_port_scan`（`SECR-9`）の固定の表に `ClientSecretVerifyPort` の 1 行を足した（見張る対象の追加で、走査の規則は変えていない）。この口に鍵は渡らない。渡すのは登録のハッシュと提示された secret で、返るのは 3 列挙だけ。

### 登録に無い `client_id` と secret を使わない登録の扱い（Claude の案）

- 読み込んだ登録のうち secret で認証できる（自社 RP でない）最初の 1 件のハッシュで口を 1 回呼び、答えは捨てる。本番のソースにハッシュのリテラルを置かず、計算の強さの値も決めずに済む。
- secret で認証できる登録が 0 件なら口を呼ばない。全ての要求が呼ばずに拒否されるので、`client_id` による違いは出ない。
- 残る差: 登録ごとの m・t・p の違いによる計算時間の差、登録の線形検索の時間差。口の実装が答えを使い回す・形で早く返すと差が出る（口の契約で禁じるが、型では縛れない）。時間は測っていない。

### 検証（〔モック〕）

- 正しい secret で認証と認可コードの交換が 100/100 成功。拒否と誤った secret では交換の呼び出しが 0 回（`exchange_tests`）。
- 誤った口・照合（常に一致・口を呼ばない・計算できないのに一致・代わりの答えを捨てない・対象が無いとき呼ばない）を検査で見つける（`tests`）。
- 入口を常に拒否にした骨組みでは 12 件中 10 件が失敗した（`cargo test -p fandhe-auth-core --locked --lib client_secret_auth`。終了コード 101。実装の後に差し替えて確かめた）。
- 本物の argon2 での確かめは未実施。
- `make lint`・`make check`・`make test-ci-1`・`make test-ci-2` は終了コード 0。`cargo semver-checks`（`fandhe-auth-core`、`--release-type patch`）は 235 件合格。`cargo-public-api` が無い環境のため `make api-diff` は流せていない。
- 監査用のサブエージェント（`security-auditor`）はこの作業では起動できず、実装者の OWASP 観点の自己確認だけ。
- 追記: その後の独立の監査（AI。対象 `782c827b3`）は、この差分の分が高 0・中 1・低 5。指摘を受けて直し、試験に確認を足した（前段に 1 回問うこと、近い綴りの `client_id` の拒否）。直した後は監査していない。

### 走査の表に足した行

`free_text_judgement_scan`（`HAPR-9`）の表に 2 行を足した。走査の規則は変えていない。

- `EXTERNAL`: `ClientSecretVerifyPort`（crate の中だけの port の trait）。
- `RAW_ARG_NAMES`: `authenticate_client_secret_basic` の `client_id`（分類 `ID`。登録との完全一致の検索にだけ使う）。

2 行を足すことは、利用者が 2027-01-01 に認めた（番号 358。緩める向き。所在は https://github.com/Fandhe-AI/fandhe-auth/issues/3564#issuecomment-8272971304 。判断は利用者で、書いたのは Claude）。

- 理由: 口の型は値を持たず、`client_id` は登録と完全に一致するかを調べるためだけに使う。
- 代償: 同じ名前が別の場所にできると見逃しうる。
- 範囲: この 2 行だけ。検査の規則は変えない。
- 見直しの契機（契機と日付は Claude の案）: 口か引数の名前・用途が変わったとき、`TASK-305` の 3/6 で本番へつなぐとき、または 2027-06-12 のどれか早いとき。

### 残り・引き継ぎ

- `Authorization: Basic` の復号と要求からの取り出し。core で行うと取り出しの箇所が増えるので、置き場を決める必要がある（受け手の候補は #3579・#3606）。
- 口は同期。argon2 の計算で非同期の実行器を塞がない呼び方は、結線の段で決める。
- 「計算できない」が続く障害は、1 種類の失敗からは見えない。監査・観測の段で扱う（`TASK-479`）。
- 口があること・前段に問うことは、前段の制限があることを示さない（`D-2026-12-03-20` の (4)(c)(i)）。
- `private_key_jwt` の認証も同じ `ClientAuthentication` を使うかと、名前の確定は未決。
- 401・`invalid_client`・`WWW-Authenticate`（#3606）、誤りの要求 100 件（#3565）、`client_secret_post`（#3566）、discovery（#3567）、接続点の確認（#3568）はこの段に無い。
- 口の実装に当てる契約テスト（空・長すぎる secret、読めないハッシュ、計算できないとき、答えの使い回し）は未作成。公開か結線の前に置く。長さの上限は、`client_id` によらず要求の取り出しの段で掛ける。
- 制限による拒否と認証の誤りは同じ失敗で返る。`THRT-21` の応答の形を本体が選ぶには見分けが要る。組込み先の口が持つ答えで見分けるか、crate 内だけで種類を分けるかを #3568 までに決める。
- 受け手が決めて試験する点: 複数の `Authorization`、本文の `client_secret`・assertion との併用の拒否、base64 の余り、最初の `:` での分割、分割の後のパーセント符号化の戻し、空の id・secret、長さの上限、本文の `client_id` との食い違い。認証の後は、提示された値でなく `AuthenticatedClient::registration()` の `client_id` を使う。
- 公開しない `minimal-host` の試験だけに `argon2` を足すことは、利用者が入れてよいと答えた（番号 347。所在は上と同じ）。この PR では入れず、別の PR で入れる。
