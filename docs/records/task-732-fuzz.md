# TASK-732 (6/8): 不正入力の fuzz の記録

## 位置づけ

- 〔仮想〕の確認で、`PLG-11`・`PLG-12`・`PLG-15` を確定にしない（`ACPT-7`）。人のレビュー（`TASK-83`）の代わりにならない。
- `ACPT-38` の F-1〜F-6 の対象ではない。
- 置き場（`crates/trial-deps/fuzz`）・時間（対象ごとに 300 秒）・道具の当て方は Claude の案で、決めるのは人。
  本番の置き場と CI への常設は `TASK-117`。nightly は日付で固定しない（`D-2026-11-20-9`）。
- 新しい fuzz の workspace を作らなかった理由: `crates/trial-deps/fuzz` の `Cargo.lock` が CI の `deps-audit` と
  `scripts/check-license-exceptions.sh` などに名指しで扱われ、別の workspace を足すと CI と複数の scripts を変えることになるため。

## 対象と入力の定義

入力は `Unstructured`（`arbitrary`）でバイト列を分解する。性質は固定の文言の `assert!` で確かめ、値を panic の文言に出さない（`SECR-23`・`SECR-26`）。

| 対象 | 入口 | 入力の分解 | 確かめる性質 | ID |
| --- | --- | --- | --- | --- |
| `fuzz_targets/external_assertion_inputs.rs` | `ConnectionId`・`PluginId`・`AssertionIssuer`・`ExternalSubject` の `new`、`UntrustedExternalInput`、`ExternalIdentityKey`、`AuthEvidence` | 文字列 6 本、複製の旗、種別の `u8` 2 つ | newtype は空文字だけを拒否し正規化しない。`ExternalSubject` の `Debug` は固定。`UntrustedExternalInput` は値が往復し `Debug` が値に依らない。鍵は 3 要素の全てが一致するときだけ等しく、等しければ hash も等しい。鍵の `Debug` は値に依らない。`AuthEvidence` の種別が往復する | `PLG-11`・`PLG-12`・`IDLK-1`・`IDLK-18`・`SECR-11` |
| `fuzz_targets/plugin_registry_register.rs` | `PluginRegistry::register` | 最大 16 回の操作（識別子の新規か再使用、方式、出所、版、記述子の作り方） | 受理は模型（SAML 以外・許可の組・版の範囲・未登録）と一致する。受理なら 1 件増えて引ける。拒否なら登録簿が変わらず（上書き 0・削除 0）、誤りの種類が満たされない条件のどれかに当たる | `PLG-15`・`PLG-24`・`PLG-37` |

## 実行の命令

```bash
tmp="$(mktemp -d)"; mkdir "$tmp/c" "$tmp/a"
cd crates/trial-deps/fuzz
cargo +nightly fuzz run <対象> "$tmp/c" -- \
  -max_total_time=300 -timeout=10 -rss_limit_mb=2048 -artifact_prefix="$tmp/a/" > "$tmp/log" 2>&1
```

`-timeout=10`・`-rss_limit_mb=2048` は PoC（QP-3）の引数に揃えた案。corpus・artifacts・ログはリポジトリの外に置き、使い終えたら消した。

## 実行の記録

- 日付（UTC）: 2026-12-21
- `cargo +nightly --version`: cargo 1.102.0-nightly (f93c676e3 2026-11-15)
- `cargo fuzz --version`: cargo-fuzz 0.13.2

| 対象 | 指定 | 実行回数と秒数 | 終了コード | crash・timeout・OOM |
| --- | --- | --- | --- | --- |
| `external_assertion_inputs` | 300 秒 | Done 23873193 runs in 301 second(s) | 0 | 0 件 |
| `plugin_registry_register` | 300 秒 | Done 15530187 runs in 301 second(s) | 0 | 0 件 |

合否: 2 対象とも panic 0 件（artifacts は空）。

### 2026-12-21 の追記（c1b32c0d の修正の後）

上の 300 秒の記録（`external_assertion_inputs` の 23873193 回、`plugin_registry_register` の 15530187 回）は、`c1b32c0d` の修正の前のコードで流したものである。
`c1b32c0d` で `external_assertion_inputs` に `ConnectionId`・`PluginId`・`AssertionIssuer` の非正規化の確認を足したため、この対象を修正後のコードで回し直した。
`plugin_registry_register` は回し直していない（上の記録のまま、修正前のコードのもの）。

- 実行したコード: コミット `c1b32c0d`（作業ツリーに未コミットの差分なし）
- 日付（UTC）: 2026-12-21
- `cargo +nightly --version`・`cargo fuzz --version`: 上の記録と同じ（cargo 1.102.0-nightly (f93c676e3 2026-11-15)・cargo-fuzz 0.13.2）
- 条件: 上の「実行の命令」と同じ（`-max_total_time=300 -timeout=10 -rss_limit_mb=2048`、空の corpus から開始、corpus・artifacts・ログはリポジトリの外の一時ディレクトリに受け、終了後に消した）

| 対象 | 指定 | 実行回数と秒数 | 終了コード | crash・timeout・OOM | artifacts の件数 |
| --- | --- | --- | --- | --- | --- |
| `external_assertion_inputs` | 300 秒 | Done 24213622 runs in 301 second(s) | 0 | 0 件 | 0 件 |

事実の記録のみで、結果の判定はここに書かない（`ACPT-7`）。

### 2026-12-25 の追記（拒否時の誤り種の検査を締めた後）

`plugin_registry_register` の性質を変えた（#7362）。上の「対象と入力の定義」の表の誤りの種類の文は、記録した時点のもの。

- 欠陥（方式・出所・版・重複）が 1 つの入力では、誤りの種類がその欠陥のものと一致する。
- SAML には許可の組が無いため、出所の欠陥は登録できる方式のときだけ数える。SAML だけが欠陥なら、出所によらず `MethodNotRegistrable` だけを受ける。
- 欠陥が 2 つ以上の入力では、満たされない条件の誤りの種類のどれかであることを確かめる。1 つに決めない理由は、検査の順が spec に無いため。
  既存の試験は、`crates/core/tests/plugin_registry_negative.rs`・`plugin_registry.rs` の欠陥が複数の場合は誤りの種類を固定していないが、
  `plugin_descriptor_check.rs` の 1 件（重複と版の 2 欠陥）は、現在の実装に合わせて版の誤り（`UnsupportedContractVersion`）を期待している。

回し直しの条件と結果は次のとおり。

- 実行したコード: コミット `82459646`（作業ツリーに未コミットの差分なし）
- 日付（UTC）: 2026-12-25
- `cargo +nightly --version`: cargo 1.102.0-nightly (f93c676e3 2026-11-15)
- `cargo fuzz --version`: cargo-fuzz 0.13.2
- 条件: 上の「実行の命令」と同じ（空の corpus から開始し、corpus・artifacts・ログはリポジトリの外の一時ディレクトリに受けて、終了後に消した）

| 対象 | 指定 | 実行回数と秒数 | 終了コード | crash・timeout・OOM | artifacts の件数 |
| --- | --- | --- | --- | --- | --- |
| `plugin_registry_register` | 300 秒 | Done 8136336 runs in 301 second(s) | 0 | 0 件 | 0 件 |

検査が失敗することの確認として、`crates/core` の `register` を一時的に変えて 60 秒ずつ回した（変更はコミットせず戻した）。

| 変異 | 終了コード | 失敗した検査 |
| --- | --- | --- |
| 方式の検査と出所の検査の順を入れ替える | 非 0 | 欠陥が複数のときの検査 |
| SAML だけが欠陥のときに `SubjectSourceNotAllowed` を返す | 非 0 | 欠陥が 1 つのときの検査 |

事実の記録のみで、結果の判定はここに書かない（`ACPT-7`）。

## 限界

- `ExternalAssertion` そのものは `VerificationScope` が crate 外から作れないため対象外で、単体試験が持つ。
  完了の入口での照合の fuzz は `TASK-743`・`TASK-118`（`ACPT-39`）の判断に送る。
- 模型の（方式, 出所）の組は `plugin_registry` の提案を写したもので spec の値ではない。SAML の拒否は暫定（`D-2026-12-02-4` の (3)(d)）。
- CI に載せていない（`TASK-117`）。
- 入力のバイト列・crash の出力・corpus・artifacts はこの記録に書かない。

## 2026-12-25 の追記（8/8 の全体の確認）

使い方と全体の確認は `docs/records/task-732-usage.md`。そのとき 2 対象を回し直した。

- 実行したコード: コミット `b55f38a9`（作業ツリーに未コミットの差分なし）
- 日付（UTC）: 2026-12-25
- `cargo +nightly --version`・`cargo fuzz --version`: 上の記録と同じ（cargo 1.102.0-nightly (f93c676e3 2026-11-15)・cargo-fuzz 0.13.2）
- 条件: 上の「実行の命令」と同じ（`cargo +nightly fuzz build` の後、空の corpus から開始し、corpus・artifacts・ログはリポジトリの外の一時ディレクトリに受けて、終了後に消した）

| 対象 | 指定 | 実行回数と秒数 | 終了コード | crash・timeout・OOM | artifacts の件数 |
| --- | --- | --- | --- | --- | --- |
| `external_assertion_inputs` | 300 秒 | Done 11472051 runs in 301 second(s) | 0 | 0 件 | 0 件 |
| `plugin_registry_register` | 300 秒 | Done 13042757 runs in 301 second(s) | 0 | 0 件 | 0 件 |

事実の記録のみで、結果の判定はここに書かない（`ACPT-7`）。
