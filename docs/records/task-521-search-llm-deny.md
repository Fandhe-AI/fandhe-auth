# TASK-521 検索・LLM・回答検索のクライアントの禁止リストの記録

`TASK-521`（親 Issue #1677）の記録の置き場。根拠は `SECR-28`（認証コアと Provider 層の依存と呼び出しに検索・LLM・回答検索のクライアントが無いことを CI で調べる）。
関連は `HAPR-1`〜`HAPR-4`・`D-2026-10-15-8`・`D-2026-10-15-16`。1/4（Issue #1678）の節を埋め、2/4（#1679）以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/4 禁止する依存と呼び出しの一覧（#1678）

### 1. 目的と範囲

- 後続の検査の土台として、禁止する依存の名前と呼び出しの語の一覧、照合の決まり、対象の範囲の案を定める。一覧は `TASK-453`（依存の crate 名の拒否リスト）からも引ける形にし、二重に持たない前提とする（`HAPR-1`）。
- 範囲外: 検査スクリプト（#1679。`TASK-659` の `scripts/check-core-deps.sh`・`scripts/check-core-calls.sh` に載せる）、CI の結線（#1680）、0 件の記録（#1681）、`TASK-453` の走査。
- `DPOL-1` の 6 分類（`TASK-659`）とは別の観点で、`SECR-28` は検索・LLM・回答検索を見る。

### 2. 基準

- 実行時の base: `origin/main` の `409aff45`。
- spec の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`（`docs/spec`）。照合の材料は PoC-11 の手順 7（`results/fixed-before-run.md` の 5 節・`scripts/scan-deps.py`）と PoC-8 の S3。PoC の一覧の本文は写さない。
- `cargo 1.100.0`・`rustc 1.100.0`。
- 参照した script・試験の最終変更 commit: `scripts/check-lib-deps.sh` と `crates/core/tests/free_text_judgement_scan.rs` のうち新しい方が `76e88343`。

### 3. 対象の crate（〔提案〕。決めるのは人）

- 合否の案: `fandhe-auth-core`（推移の依存を含む。`fandhe-auth-secret` は木に入る）。本人確認・署名検証・passkey の検証・復旧と、今の発行側の処理が `core` にあるため。
- 参考の案: 本番 6 crate（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`。`TASK-456` の前例）と、`make lib-deps` の 4 crate。どれを合否にするかは未決。
- 独立した Provider の crate は今無い。足されたら、分類するまで合格にせず検査不能とする（#1679 への引き継ぎ）。

### 4. 禁止する依存の一覧（〔提案〕・暫定）

名前は crates.io の crate 名で、Claude の案。区分と行の集合は人が決める。

照合の決まり: 小文字化し、`-` と `_` を同一視する。完全一致と、語（部分文字列）の両方で照合する。語の当たりは 1 件ずつ理由を書き、偶然の一致も一致として数える（PoC-11 の数え方に揃える）。

| 区分 | 完全一致の名前 | 語（部分一致） |
| --- | --- | --- |
| LLM の API のクライアント | `openai`・`async-openai`・`openai-api-rs`・`anthropic`・`anthropic-sdk`・`async-anthropic`・`misanthropy`・`clust`・`ollama`・`ollama-rs`・`genai`・`rig-core`・`gemini-rust`・`google-generative-ai-rs`・`async-gemini`・`cohere-rust`・`groq-api-rust`・`vertexai`・`aws-sdk-bedrock`・`aws-sdk-bedrockruntime`・`aws-sdk-bedrockagentruntime` | `openai`・`anthropic`・`ollama`・`gemini`・`mistral`・`cohere`・`bedrock`・`vertexai`・`genai`・`perplexity` |
| ローカルの推論・モデルの実行・トークナイザ | `candle-core`・`candle-nn`・`candle-transformers`・`llama-cpp`・`llama-cpp-2`・`llama-cpp-sys-2`・`mistralrs`・`tokenizers`・`tiktoken-rs`・`hf-hub`・`ort`・`onnxruntime`・`tract-onnx`・`burn`・`tch`・`fastembed` | `candle`・`llama`・`huggingface`・`tiktoken`・`fastembed` |
| LLM のフレームワーク | `llm`・`llm-chain`・`llm-chain-openai`・`langchain-rust` | `llm`（語の境界つき。下の注）・`langchain`・`embedding` |
| 埋め込み・ベクトル検索・ベクトル DB | `qdrant-client`・`lancedb`・`pinecone-sdk`・`weaviate-community`・`chromadb`・`milvus-sdk-rust`・`faiss`・`hnsw`・`hnsw-rs`・`instant-distance`・`usearch`・`pgvector` | `qdrant`・`lancedb`・`pinecone`・`weaviate`・`chroma`・`milvus`・`faiss`・`hnsw`・`pgvector` |
| 全文検索のエンジン・検索サービスのクライアント | `tantivy`・`elasticsearch`・`opensearch`・`meilisearch-sdk`・`typesense`・`typesense-client`・`algolia`・`algoliasearch`・`sonic-channel` | `tantivy`・`elasticsearch`・`opensearch`・`meilisearch`・`typesense`・`algolia` |
| 回答検索・Web 検索の API | `tavily`・`serpapi`・`serper`・`perplexity`・`brave-search`・`exa`・`exa-py` | `tavily`・`serpapi` |

- 語 `llm` は部分文字列で照合すると `enrollment` のような語に当たる（本番 6 crate の `src` で 125 行・13 ファイルが `llm` を含む）。crate 名の語としては「`-`・`_` で区切った 1 語が `llm` に等しい」形に限る案とし、名前の部分文字列には使わない。呼び出しの語（5 節）も語の境界で照合する。
- 誤検出の恐れがある短い語は語にせず、完全一致だけにする。`ort`・`exa`・`burn`・`tch` は他の名前の一部に当たるため完全一致のみ。`bing` は語にしない（本番 6 crate の `src` で `bing` を含む 10 行は全て `probing`）。
- 既存の `FORBIDDEN`（`scripts/check-lib-deps.sh`）との重なり: `sdk` の `aws-sdk-` と `google-` の接頭辞、`host` の `fandhe-` の family（自社の vector DB を含む）、`http-client` の 4 行。重なる名前は既存の行で今も当たる。一覧を既存の表に足すか別に持つかは 8 節の 2 案から #1679 の計画で選ぶ。既存の行は緩めない（`AUDB-6`）。
- 網羅の照合: PoC-11 の 5 節の完全一致 51 件・語 29 件を上の決まりに通し、完全一致の 51 件は全てこの一覧の完全一致か語に当たり、語の 29 件は全てこの一覧の語に含まれる。当たらない名前は 0 件（`scan-deps.py` の抽出と同じ形で読んだ）。この一覧の行数は完全一致 69 件・語 35 件（語は区分をまたいで重なる `perplexity` を LLM の API の行にだけ置き、重複を除いた数）。

### 5. 禁止する呼び出しの一覧（〔提案〕・暫定）

- (a) 上の禁止の crate のパスを `use`・`extern crate`・パス式で参照すること。依存の一覧から導き、別の表にしない案。
- (b) LLM・AI の API を表す語は `TASK-456 8/8` の R3 の表（`crates/core/tests/free_text_judgement_scan.rs` の `LLM_WORDS_POC`・`LLM_WORDS_ADDED`）を正として引き、名前を二重に書かない。`prompt`・`completion` の許可表（OIDC の `prompt=login`・復旧の完了などの正当な使い方）も R3 のものを使う案。
- (c) R3 に無いものを足す案。検索・回答検索の語（上の 4 節の語のうち LLM・検索の API を指すもの）と、API のホスト名・パスの語（`api.openai.com`・`api.anthropic.com`・`generativelanguage.googleapis.com`・`bedrock-runtime`・`/v1/chat/completions`・`/v1/embeddings`）。OIDC・WebAuthn の正当な語（`prompt`・`completion` の一般の使い方）に当たる語は、許可表が要るものとして明記する。
- (d) ネットワークの直接の呼び出し（`check-core-calls.sh` の K4）と HTTP クライアントの crate（`http-client` の行）は `TASK-659` の検査にあり、本一覧と重なる。名前の一覧が見つけない経路（未知の crate 名、自作の HTTP で API を呼ぶ形）を補う層として置く。

### 6. 今の結果（事実だけ。判定の欄は空）

取得は全て `--locked`・読み取りだけ。stdout と stderr は分けて取り、`cargo tree` の終了コードが 0 かつ根の行があることを確かめた。名前は版と path を除いた先頭の名前だけで照合した。

| 対象 | コマンドの形 | 終了コード | 名前の件数 | 4 節の一覧との一致 |
| --- | --- | --- | --- | --- |
| (i) `fandhe-auth-core` | `cargo tree --locked -p fandhe-auth-core -e normal,build --target all --prefix none --format '{p}'` | 0 | 5 | 0 件 |
| (ii) 本番 6 crate（重複を除く。参考） | 同じ形を 6 crate に流した | 全て 0 | 9 | 0 件 |
| (iii) `Cargo.lock` の package 名（参考） | `name = ` の行 | - | 202（行数は 208） | 0 件 |

- 呼び出しの語（参考）: 本番 6 crate の `src` に対する `git grep -i -F` の行数は、`openai`・`anthropic`・`gemini`・`mistral`・`cohere`・`bedrock`・`huggingface`・`langchain`・`copilot`・`tavily`・`perplexity`・`serpapi`・`embedding`・`bedrock-runtime`・`api.openai.com`・`api.anthropic.com`・`generativelanguage.googleapis.com`・`chat/completions`・`v1/embeddings` がいずれも 0 行。
- 当たりのあった語（偶然の一致も一致として数える）: `llm` は 125 行・13 ファイル（部分文字列。`enrollment` 等の語の一部で、LLM の呼び出しではない）、`completion` は 90 行（`RecoveryCompletion`・`ExternalLoginCompletionRejected`・`completion_target` など認証の完了を表す識別子）、`prompt` は 29 行（OIDC の `prompt`・`PendingAuthzPrompt`）、`claude` は 15 行（`Claude` の語の参照）、`ai` は語として 10 行（AI・自動処理を作らないという旨のコメント）、`bing` は 10 行（全て `probing`）、`search` は 4 行（`binary_search` 系）。
- この走査はコメントと試験部を区別しない発見的な件数で、2/4 の道具の結果ではない。ソースの行の中身は書かない。

この範囲でこのコマンドが 0 件だった、という事実のみを記録する。`SECR-28` を満たしたとは書かない。

### 7. 限界

- 一覧に無い名前は見つけない。
- dev の依存と既定でない feature は見ない（`TASK-659` と同じ未決）。
- 依存の中の呼び出しと、組込み先の実装は見えない。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。

### 8. #1679 への引き継ぎ（Claude の案。決定ではない）

- 名前の正の置き場は 2 案から #1679 の計画で選ぶ。(A) `check-lib-deps.sh` の `FORBIDDEN` に区分（例: `llm`・`search`）を足し、語の形（例: `word`）を加える。この場合 `make lib-deps` の 4 crate にも効き、厳しくなる向き。(B) 別の表を持つ script を置き、`check-core-deps.sh` から呼ぶ。
- 置き場を決めたら、4 節の名前は表を正にして二重に持たない。
- 自己試験に、合成の一覧で語と完全一致の両方が検出されることと、`enrollment` のような偶然の語が語の境界で当たらないことを入れる。
- `TASK-453`（#3300・#3302）は同じ表を引く前提にする。

### 9. 未決（人が決める）

- 合否の crate の範囲（`core`・本番 6・4 crate。Provider の数え方を含む）。
- dev の依存と `--all-features` の扱い。
- 語の採否（誤検出の多い語。`llm` の境界つきの形）。
- PoC の拒否リストの名前を、公開の repo の一覧に含める形が spec の「まとまった転記」に当たるか（`TASK-456` は PoC-8 S3 の語を公開のコードに載せている）。
- `HAPR-1` の「走査の語の一覧は `DPOL-30` の一覧に従う」と、本一覧との関係。
- 判定: （人が記入）

## 2/4 TASK-659 の道具への搭載（#1679）

### 1. 目的と範囲

- 1/4 の禁止の一覧を、`TASK-659` の `scripts/check-core-deps.sh`（依存）と `scripts/check-core-calls.sh`（呼び出し。規則 K7）で照合できるようにした。2 本は既に `scripts/lint.sh`・`scripts/check.sh` から呼ばれ、`.github/` は変えていない。
- 範囲外: CI の結線の確かめ（#1680）、0 件の記録（#1681）、`TASK-453` の走査。

### 2. 表の置き場（案 (B)。〔提案〕・暫定。決めるのは人）

- `scripts/check-lib-deps.sh` の `FORBIDDEN` は変えず、新しいデータファイル `scripts/search-llm-deny.txt` を 2 本から読む。理由: 案 (A) は `make lib-deps` の 4 crate を合否に広げ、範囲は未決（下の 5 節）。`match_forbidden` は知らない kind を黙って無視するため、`word` を足すと `check-db-deps.sh` で黙った抜けを生む恐れがある。core-calls は Python で bash の配列を読めない。
- 行数: 完全一致 69・語 34・token 1（`llm`。語の境界つき。計 35）・literal 6。1/4 の 4 節の表は時点の記録で、以後はデータファイルを正とする。
- 照合は小文字化し `_` と `-` を同一視する。名前の 6 区分のどれかか literal が 0 行、知らない区分・kind、欄の違い、文字種の違反、表が無い・読めない・シンボリックリンクは検査不能（2）。検査を外す引数・環境変数は無い。

### 3. 検査の中身

- `check-core-deps.sh`: `fandhe-auth-core` の木の名前（既存の 1 回の `cargo tree`）を表と照合し、`violation: … [secr28:<区分>]` と `scan fandhe-auth-core (SECR-28): N` を出す。自己試験 C9〜C14（正規化・語・token の境界・短い完全一致だけの語・fixture の直接と推移・表の異常）を足した。
- `check-core-calls.sh`: 規則 K7 を足した。Cargo.toml の依存名（K5・未分類の判定より先）、`use` と式のパスの根、本番の文字列のうち literal の語を含むもの（出力は当たった語だけで、リテラルの本文は出さない）。workspace の member は分類の表（`MEMBER_CLASS`）に無ければ、glob も含めて検査不能にする（Provider の crate が足されたら分類するまで合格にしない）。既存の `K1=0 … K6=0` の期待は `K7=0` を足す形に直した。
- 識別子の LLM の語は `crates/core/tests/free_text_judgement_scan.rs`（R3）が正のままで、表には入れない。

### 4. 今の結果（事実だけ。判定の欄は空）

`make core-deps`・`make core-calls`・`make lib-deps`・`make db-deps`・`make lint`・`make check` は終了コード 0。`make test-hooks` は `# passed: 3556, failed: 0`。`fandhe-auth-core` の SECR-28 の当たりは 0 件、K7=0。引数付きの直接実行は 2 本とも 2。

### 5. 限界と未決（人が決める）

- 表に無い名前、dev の依存・既定でない feature、依存の中の呼び出し、組込み先の実装は見えない。発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。`SECR-28` を満たしたとは書かない。
- 合否の crate の範囲（今は core だけ。secret は core の木の中で見る）、`MEMBER_CLASS` の `outside-gate` の分類（Provider 層に当たるか）、語の採否、K7 の名前、データファイルの名前と置き場、PoC の拒否リストの名前を公開の repo に置く扱い、`HAPR-1` の「走査の語の一覧は `DPOL-30` の一覧に従う」との関係は未決。
- 陽性対照は part 12・24 の fixture で確かめた。実際の木への混入の確かめは #1680 に引き継ぐ。セキュリティ監査（`security-auditor`）は未実施。
- 判定: （人が記入）

## 3/4 CI での実行の確かめ（#1680）

### 1. 目的と範囲

- 2/4 で載せた依存の検査と呼び出しの検査（K7）が CI で実際に流れること、実際の木に禁止の名前・語を混ぜると検知されることを確かめ、事実だけを記録する。`.github/`・`scripts/`・`Makefile`・`crates/` は変えていない。
- 範囲外: 0 件の正式な記録（#1681）、`TASK-453` の走査、合否の範囲の判断（人が決める）。

### 2. 結線の経路

- `ci.yml` の `lint` ジョブ → `make lint` → `scripts/lint.sh` → `check-core-deps.sh`（依存）。
- `ci.yml` の `check` ジョブ → `make check` → `scripts/check.sh` → `check-core-calls.sh`（呼び出し。K7）。
- 行の一致は test-hooks の part 12（`lint.sh`）・part 24（`check.sh`）が固定している。required に登録されたチェックの名前は変えていない。

### 3. CI での実行

- main への push の run（`da6b1855`、run `50729114361`）は、この記録を書いた時点で pending だった。main の push での実行は未検証。
- 代わりに、2/4 の PR（#7335）の head（`6f5b2f81`）の `pull_request` の run `50728163341`（`ci-complete` を含む全ジョブが success、macOS の 2 ジョブは skipped）のログから、検査の行を抜き出した。
- `make lint (rustfmt + clippy + crate-deps)` ジョブ:
  - `[check-core-deps.sh] selftest ok (C1-C14)`
  - `[check-core-deps.sh] scan fandhe-auth-core (SECR-28): 0`
  - `[check-core-deps.sh] ok: no search/LLM/answer-search client in fandhe-auth-core (SECR-28)`
- `make check (editorconfig-checker + shellcheck)` ジョブ:
  - `[check-core-calls.sh] selftest ok`
  - `[check-core-calls.sh] core: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0 K7=0`（本番 153・test-only 174 ファイル）
  - `[check-core-calls.sh] I:secret: not scanned (cannot inspect: 1 error(s); informational, not in the gate; no rule counts)`（原因は `I:error: secret: Cargo.toml: unclassified-dependency serde`）
  - `[check-core-calls.sh] ok: no direct time, randomness, file or network call in fandhe-auth-core production source (heuristic; DPOL-1)`
- この PR 自身の CI の行は、見るまで未検証。

### 4. member ごとの走査範囲（事実だけ）

| member | 分類（`MEMBER_CLASS`） | 依存の照合（SECR-28） | 呼び出しの走査（K7） |
| --- | --- | --- | --- |
| `core` | `gate` | 対象（木の根） | 対象（合否に入る） |
| `secret` | `outside-gate` | core の木の中にあるので名前は照合される | `not scanned`（参考扱い。合否の外） |
| `plugin-oidc` | `outside-gate` | core の木に入らなければ対象外 | 走査の対象外 |
| `backend` | `outside-gate` | 同上 | 走査の対象外 |
| 残りの 10 member | `outside-gate` | 同上 | 走査の対象外 |

- 独立した Provider の crate は無い。Provider 層の実体（`client_registry`・`device_authorization`・`jws_issue`・`es256_sign`・`dpop`・`access_claims` など）は `crates/core/src` にあり、合否の対象に入っている。

### 5. 実際の木での陽性対照

使い捨ての worktree（`origin/main` の `da6b1855`）で流し、各ケースの後に戻した。コミットしていない。

| ケース | 混入の種類 | 道具 | 終了コード | 出た行（当たった語・区分だけ） |
| --- | --- | --- | --- | --- |
| (i) | `crates/core/src` の本番ファイルに、表の完全一致の名前を根にした `use` | `check-core-calls.sh` | 1 | K7 の違反 1 件（`qdrant_client`）。`K7=1` |
| (ii) | 同じ本番ファイルに、表の literal の語を含む文字列 | `check-core-calls.sh` | 1 | K7 の違反 1 件（`api.openai.com`）。`K7=1` |
| (iii) | 表の完全一致の名前を package 名に持つ空の path crate を、`crates/core/Cargo.toml` の依存に足す（`Cargo.lock` はオフラインで更新） | `check-core-deps.sh` | 1 | `violation: fandhe-auth-core -> qdrant-client [secr28:vector]` |

- 後始末: `git status --porcelain` が 0 行になるまで戻し、worktree と一時の crate を消した。

### 6. 受け入れ条件との対応（事実だけ）

- 認証コア（`crates/core`。今の Provider 層の実体を含む）は、CI の `lint`・`check` の両ジョブで合否の対象として走査され、実際の木への混入は 3 通りとも終了コード 1 で検知された。
- `secret` は依存の照合では core の木に入るが、呼び出しの走査では `not scanned`（`serde` の未分類）。`plugin-oidc`・`backend` などは呼び出しの走査の対象外。
- どの member を Provider 層として合否に入れるかは未決で、「Provider 層に対して実行される」の条件は今の構成では一部しか満たしていない。

### 7. 限界と未決（人が決める）

- 2/4 の 5 節の限界と未決はそのまま残る。発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。`SECR-28` を満たしたとは書かない。
- `secret` の `serde` の分類の欠けで K7 が掛からない件の扱い（`TASK-659` 側の分類の追加）。
- 合否の範囲を `crates/core` の外へ広げるか、`MEMBER_CLASS` の分類。
- main の push の run の確認、この PR の CI の確認は未検証。
- 判定: （人が記入）

## 4/4 検索・LLM を経由する経路が 0 件であることの記録（#1681）

### 1. 目的と範囲

- `SECR-28` の「検索・LLM を経由する経路が 0 件」を、2/4・3/4 の道具の今の結果として記録する。判定は人が行う（`ACPT-7`）。
- 範囲外: 合否の範囲の判断、`TASK-453` の走査、`TASK-659` 側の `serde` の分類、親 #1677 を閉じること。

### 2. 基準

- base: `origin/main` の `826dfeb9`。`docs/spec` の pin は `503b0ee`。`cargo 1.100.0`・`rustc 1.100.0`。
- 道具（`scripts/check-core-deps.sh`・`scripts/check-core-calls.sh`・`scripts/search-llm-deny.txt`）の最終変更は `da6b1855`（3/4 から変わっていない）。
- 禁止の表の行数は 2/4 の 2 節と一致した（完全一致 69・語 34・token 1・literal 6）。

### 3. 経路ごとの結果（新規に実行）

| 経路 | 道具 | コマンド | 終了コード | 件数 |
| --- | --- | --- | --- | --- |
| 依存の名前 | `check-core-deps.sh` | `make core-deps` | 0 | `scan fandhe-auth-core (SECR-28): 0` |
| `Cargo.toml` の依存名・`use`／パスの根・本番の文字列の literal | `check-core-calls.sh`（K7） | `make core-calls` | 0 | `K1`〜`K7` が全て 0（本番 153・test-only 176 ファイル） |
| 識別子の LLM の語 | `crates/core/tests/free_text_judgement_scan.rs`（R3） | `make test` の中 | 未実行 | 未検証（この記録では流していない） |

- `core-calls` は `I:secret: not scanned`（情報のみ、ゲート外）を出した。

### 4. 検出力

- 自己試験は通った（`core-deps` は `selftest ok (C1-C14)`、`core-calls` は `selftest ok`）。
- 実際の木への陽性対照 3 通り（終了コード 1）は 3/4 の 5 節の記録を引く。今回は流し直していない。

### 5. CI での実行

- main の push の `ci.yml` の run は、確認時点で成功したものが無かった（`826dfeb9` の run `50731132684` は pending、`973ddaee` の run `50730318278` は queued、直近の他は cancelled）。main の push での実行は未検証。
- 3/4 の 3 節の PR の run（`50728163341`）の記録は 3/4 に残る。この PR 自身の CI は未検証。

### 6. 受け入れ条件との対応（事実だけ）

- `crates/core`（今の Provider 層の実体を含む）では、検索・LLM を経由する経路は、実行した `check-core-deps.sh` と `check-core-calls.sh` の範囲で 0 件だった。この 0 件は R3（`free_text_judgement_scan.rs`）には当たらない。R3 は未実行で、0 件と確かめていない。
- `secret` は依存の照合では core の木に入るが、K7 では `not scanned`。`plugin-oidc`・`backend` ほかは呼び出しの走査の対象外。どの member を Provider 層とするかは未決。

### 7. 限界と未決（人が決める）

- 2/4 の 5 節・3/4 の 7 節の未決はそのまま残る（合否の crate の範囲、`MEMBER_CLASS`、dev の依存と既定でない feature、語の採否、`HAPR-1` と `DPOL-30` の一覧の関係、PoC の拒否リストの名前の公開の扱い）。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。`SECR-28` を満たしたとは書かない。AI のセキュリティ監査はこの記録の作成時点では未実施。

### 8. 判定

- 判定: （人が記入）
