# TASK-516 秘密値の型の直列化の規則の記録

`TASK-516`（親 Issue #596）の記録の置き場。対象のビヘイビアは `SECR-17`（Must・検討中）。
1/4（Issue #597）の節を埋めた。2/4（#598）・3/4（#599）・4/4（#600）は各段で記入する。

この文書は案と材料の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`SECR-17` のステータスは検討中のまま変えない。案を書いたことを `SECR-17` を満たしたことと読まない（CG-2）。
spec の本文は写さず、ID で引く。

- 基準: `docs/spec` の pin は `9d9f12c`。基準のコミットは `05728a4`。
- 利用者の選択は、この文書では未記入である。「選ばれた」「承認された」と読める文を、この段では置かない。
（→ 2026-12-14: 利用者の選択は 8 節に記入した。上の文は記録した時点のもので、書き換えない。判定の欄と spec の行のステータスは変えていない。）

## 1/4 直列化の規則の案（#597）

### 1. 現状

- `crates/secret/src/lib.rs` の `SecretString` は `Serialize`・`Deserialize` とも実装しない。rustdoc は `Serialize` を持たないと書くが、
  `Serialize` を持たないことの `compile_fail` の例は無い（`Display` などの例はある）。`crates/secret` の依存は 0（dev も 0）。
- `crates/core` の依存は `fandhe-auth-secret` だけで、本体に serde の直列化の経路はまだ無い。
  `ClientRegistration`・`OutboundRequest`／`OutboundResponse`・`ConnectionSecrets` は doc で `Serialize` を実装しないと書く。
  `AuthEvent` は列挙子 0 の空の enum で、直列化は種別を足す段で決める。
- `serde`・`serde_json` は `Cargo.lock` にあるが、使うのは試験専用の crate だけ。`serde_json` の本体の crate への採用は別に利用者の確認が要る。
- `DPOL-41` は秘密値の型の crate の依存を小さなものに限ることを求める。`scripts/check-lib-deps.sh` の禁止の表に `serde` 系は無い。
  `scripts/check-secret-impl.sh` の S2 は外部の秘密値の crate への依存を失敗にするため、外の crate の採用は案に入れない。
- `SECR-17` を引く行: `HOST-4`（新しい秘密を持つ型を同じ試験に掛ける）・`HOST-20`（設定の型の `serde` 出力）・`ACPT-26`（対応 ID）。
  `HOST-10`・`HOST-13` は `AuthEvent` が秘密値を受け取る欄を持たない向きを求める。

### 2. 決める点

| 問い | 内容 |
|---|---|
| A | `Serialize` をどうするか |
| B | `Deserialize` をどう使えるようにするか |
| C | serde を本体の crate の依存に足すか。足すなら既定で無効の feature か、常時か |
| D | 3/4・4/4 の試験が使う `serde`／`serde_json` を `crates/secret` の dev 依存に置くか、試験専用の crate に置くか |

### 3. 問い A の案

| 案 | 形 | 良い点 | 注意点 |
|---|---|---|---|
| A1 | `Serialize` を実装しない（今の状態を規則にする） | 秘密値の欄を持つ型に `derive(Serialize)` するとコンパイルが落ち、混入に気付ける。`HOST-10` の「載せるコードはコンパイルで失敗」と同じ向き | 入れ物を直列化するには、欄に `skip_serializing` を付けるか、欄を持たない出力用の型が要る |
| A2 | 固定の文字列を出す `Serialize` を実装する | 入れ物の `derive(Serialize)` がそのまま通り、値は出ない | 誤って載せても気付けない。書き出したものを読み直すと固定の文字列が秘密値として入る。本体に serde が入る |
| A3 | A1 に加え、固定の文字列を出す補助関数を欄ごとに `serialize_with` で明示して使う | 既定は安全側のまま、「伏せた」印を出力に残したい箇所だけ選べる | 公開 API が 1 つ増える。本体に serde が入る。使う経路が今は無い |

### 4. 問い B の案

| 案 | 形 | 注意点 |
|---|---|---|
| B1 | 実装せず、受け取る側が `deserialize_with` の関数で `SecretString::new` に渡す | 依存は 0 のまま。受け取る側ごとに書くため、生の `String` の欄に流れやすい（`SECR-30`） |
| B2 | `fandhe-auth-secret` に既定で無効の `serde` feature を置き、`Deserialize` だけ実装する | 実装が 1 か所に揃う（`SECR-31`）。optional の依存が 1 つ増える |
| B3 | 常時 `Deserialize` を実装する | 全ての利用側に serde が入る |

B2・B3 の実装への注意: serde の型違いの誤りは受け取った値を文言に含む。下の実測の 3 を見よ。誤りの文言に入力の値を出さない実装と試験が要る（`SECR-11` と同じ考え方）。

### 5. 実測（使い捨ての crate。`serde` 1.0.230・`serde_json` 1.0.157・cargo 1.100.0）

確かめた範囲だけを書く。使い捨ての crate は repo の外に作り、確認後に消した。値はダミーである。

1. `Serialize` を持たない型を欄に持つ構造体への `derive(Serialize)` は、`the trait bound ... Serialize is not satisfied` でコンパイルが落ちた。 欄に `#[serde(skip_serializing)]` を付けると通った（A1）。
2. 固定の文字列を出す `Serialize` と、`String` から作る `Deserialize` を持つ型（A2）を JSON に書き出して読み直すと、読み直した値は固定の文字列だった。 書き出しの時点で値は出ないが、往復で別の値に置き換わる。
3. `derive` を使わず手書きの `Deserialize`（`String::deserialize` を呼ぶ）で、数値の入力を与えると、誤りの文言は `invalid type: integer ..., expected a string` で、入力の数値を含んだ。 入力の値が誤りの文言に出ることは確かめた。文字列の入力が同様に出るかは未確認。
4. 未確認: `serde` の既定の feature を切った形で手書きの実装が足りるか、`derive` なしの依存の木の大きさ。

### 6. 後続の段への影響

| 案の組 | 2/4（#598） | 3/4（#599） | 4/4（#600） |
|---|---|---|---|
| A1 | `Serialize` が無いことの `compile_fail` の例と、陽性対照を足す | 入れ物を serde で直列化できる形（`skip_serializing` か出力用の型）で、各経路の出力を調べる | 4 形式の照合は、`crates/secret/src/lib.rs` の試験内の `value_forms`・`matched_forms` を使える |
| A2・A3 | 固定の文字列の実装と、出力の試験を足す | 出力に値が出ないことと、往復の挙動を調べる | 同上 |
| B2・B3 | 手書きの `Deserialize` と、誤りの文言に値が出ない試験を足す | 外から受け取る値の読み込みを調べる | 同上 |

### 7. 推奨（Claude の案で、決定ではない）

A1 と B2 の組を推す。

- 混入をコンパイルで止められる（`HOST-10` と同じ向き）。
- 往復で固定の文字列が秘密値に化けない（実測の 2）。
- 本体のイベントの型は秘密値の欄を持たない向きなので（`HOST-10`・`HOST-13`）、A2 の利点は小さい。
- `Deserialize` を妨げない要求に 1 か所で答えられる。
- A1 を選ぶなら、2/4 で `Serialize` が無いことの `compile_fail` の例と陽性対照を足す。
- C は「既定で無効の feature」、D は「`crates/secret` の dev 依存」を案とする。どちらも本体の crate への採用で、利用者の確認と `dependency-policy.md` の確認の手順が要る。
- 外部の慣行は、原文を開いて確かめていないため、根拠に挙げない。

### 8. 利用者が選ぶ欄

| 問い | 選択 | 日付 | 記録先 |
|---|---|---|---|
| A | A1（`Serialize` を実装しない） | 2026-12-14 | この表（利用者の会話での選択を main が写した） |
| B | B2（`fandhe-auth-secret` に既定で無効の `serde` feature を置き、`Deserialize` だけ実装する） | 2026-12-14 | この表（利用者の会話での選択を main が写した） |
| C | 既定で無効の feature | 2026-12-14 | この表（利用者の会話での選択を main が写した） |
| D | `crates/secret` の dev 依存 | 2026-12-14 | この表（利用者の会話での選択を main が写した） |

この欄が埋まるまで 2/4（#598）に着手しない。推奨の案を決定とみなして実装しない。

2026-12-14 の追記: 上の表は、利用者が会話で推奨の組（A1・B2・C は既定で無効の feature・D は `crates/secret` の dev 依存）を選んだ答えを main が写したもの。spec の決定 ID は無い。

#### 依存の監査の licenses の例外（2026-12-14）

DPOL-20 に従い、理由・期限・対象を同じ場所に書く。2/4（#598）で依存を足す PR の中の同名の小節と同じ趣旨の受容の記録を、main にも置く。

- 決めた人と日付: 利用者、2026-12-14。会話での個別の選択「期限つきの例外で通す」（spec の決定 ID は無い）。AI のレビューの指摘（依存を足すには 5 検査すべての成功が要る。DPOL-34）への応えで、AI が例外を決めたのではない（DPOL-35）。
- 対象: `crates/secret` の optional の `serde` 1.0.230 と推移の `serde_core` 1.0.230、dev の `serde_json` 1.0.157 と推移の crate（`itoa`・`memchr`・`zmij`）。
- 例外の中身: licenses の検査だけを、`deny.toml` が無いため参考結果のまま通す。advisories・bans・sources・cargo-audit は例外にしない。
- 理由: `deny.toml` は TASK-668 で作る。この変更で新しい package は増えず（`Cargo.lock` に新しい `[[package]]` は無い）、既定のビルドに `serde` は入らない。
- 期限: TASK-668 で `deny.toml` を入れて licenses を照合し直したとき。照合に落ちたら、feature を外すか利用者に伺う。

## 2/4 規則の実装（#598）

8 節の選択（A1・B2・C・D）の形で実装した。確定ではなく、判定は人が記録する（ACPT-7・CG-2）。

- `Serialize` は実装しない（A1）。`Deserialize` は `serde` feature（既定で無効）で手書きの 1 実装（B2）。`derive` は使わない。
- 誤りは全て固定の英語の文言に置き換える。serde の型違いの誤りは入力の値を含むため、元の誤りは捨てる。
- 依存: `serde`（optional・`default-features = false`・`alloc` で足りた）。dev 依存は自分自身（`serde` feature つき）と `serde_json`。版は `Cargo.lock` の既存の版で、ほかの項は変えていない。
- 試験（`crates/secret/src/lib.rs`）: `serde_feature_is_enabled_in_tests`・`serialize_is_not_implemented`・`deserialize_accepts_json_string`・`deserialize_in_std_containers`・`deserialize_error_has_no_input_value`・`error_check_detects_value_in_serde_error`、隠した doctest `serialize_controls`（陽性対照 2 件と `compile_fail` 1 件）。
- 検証: `make lint`・`make check`・`make test`・`make test-hooks` が終了コード 0。`cargo tree -p fandhe-auth-secret -e features,normal,build --target all` は外部の依存 0 件。`--features serde` の clippy と `PROD_FEATURES=fandhe-auth-secret/serde` の `check-lib-deps.sh` も 0 件。
- 限界: 書式の層（`serde_json` 等）の誤りと作業領域の消去は型の外にある。入れ物の型の直列化は #599、4 形式の照合は #600。
- 依存の確認（2026-12-14、依存を足す手順の暫定版。結果は参考結果で、規約の合否ではない）:
  - `cargo deny --locked check --disable-fetch`: advisories ok・bans ok・sources ok・licenses FAILED（終了コード 4）。`deny.toml` が無く（TASK-668）、許可リストが空の既定の設定で全 crate が rejected になるため（56 件）、この変更に固有の失敗ではない。参考結果。
  - `cargo-audit audit --file Cargo.lock`（取得を兼ねる）: 終了コード 0、検出の表示なし。`cargo-audit audit --no-fetch` も終了コード 0。ただし `scripts/check-audit-config.sh no-fetch` は「advisory-db has changes」で非 0（取得後の DB に未追跡 1 件）で、手順の前提を満たさないため、`--no-fetch` の結果は参考にとどまる。
  - `git diff --exit-code Cargo.lock`: 差分なし（検査の実行による書き換えなし）。
  - 逆引き: `rsa` は `did not match any packages`（一致なし）。`serde` は `Cargo.lock` に既にあり、追加の新しい crate は無い（`serde 1.0.230` と `serde_json 1.0.157` は既存の版）。
  - 最小性: `serde` は optional・`default-features = false`・`alloc` だけ。feature 名は `serde` 1 つで、既定の build は依存 0。`--features serde` の本番の木は `serde` とその下回り（`serde_core`・`serde_derive`・`proc-macro2`・`quote`・`syn`・`unicode-ident`）。`derive` を使わない手書きの実装だが、`serde_derive` が木に入るかは `serde_core` 側の引き込みで、feature を切って小さくできるかは未確認。
    （→ 2026-12-14: `cargo tree --locked -p fandhe-auth-secret -e normal,build --features serde` の実測では、入るのは `serde` と `serde_core` だけで、`serde_derive` は入らない〔derive の feature を使わないため〕。上の文は記録した時点のもので、書き換えない。）
  - DB の取得日・版は記録していない（TASK-679）。
- 未評価: DPOL の 18・20・21・22・24・25・33・34（`deny.toml` が無く、設定の確認の手順も決まるまで合否にしない。上の結果は参考）。

### 依存の監査（2026-12-14）

`dependency-policy.md` の手順で流した結果（HEAD `8556c13`）。参考結果で、DPOL-18・20・21・22・24・25・33・34 の合否は判定していない。

| 検査 | 終了コード | 結果 |
|---|---|---|
| `cargo deny --locked check advisories --disable-fetch` | 0 | 検出なし（advisory 1641 件を取得） |
| `cargo deny --locked check bans` | 0 | 禁止の crate なし。警告 1（`getrandom` 0.2.17 と 0.4.3 の重複。この PR の前から） |
| `cargo deny --locked check sources` | 0 | 検出なし |
| `cargo deny --locked check licenses` | 4 | `deny.toml` が無く既定の空の許可リストで読むため全件 rejected（参考。照合は TASK-668 の後） |
| `scripts/check-audit-config.sh fetch` | 0 | 承認していない `audit.toml` なし |
| `rsa`・`openssl`・`native-tls`・`reqwest` の逆引き | — | どれも一致なし |

- 既定のビルドの `fandhe-auth-secret` の依存は 0。`--features serde` で入るのは `serde` 1.0.230 と `serde_core` 1.0.230 だけ（どちらも `MIT OR Apache-2.0`）。dev には `serde_json` 1.0.157 とその推移依存（`itoa`〔MIT OR Apache-2.0〕・`memchr`〔Unlicense OR MIT〕・`zmij`〔MIT〕）。
- `Cargo.lock` に新しい `[[package]]` は無い（serde 系は main に既にある）。
- 依存を足すことは、利用者の選択（2026-12-14。この記録の 8 節の B2・C・D）による。
- licenses は `deny.toml` が無いため、TASK-668 の後に照合する。
- 残る点: 手元の advisory-db に未追跡のファイルが 1 件あり、`--no-fetch` 側の検査は流せていない（この PR の変更とは別。TASK-679 の手順の整備で扱う）。
  （→ 2026-12-14: 手元の advisory-db の未追跡の下書きファイルを退避し、`scripts/check-audit-config.sh no-fetch` が result: ok、`cargo audit --no-fetch` が終了コード 0〔1641 件・106 依存・検出なし〕になった。上の文は記録した時点のもので、書き換えない。）

### licenses の検査の例外（2026-12-14）

DPOL-20 に従い、理由・期限・対象を同じ場所に書く。

- 決めた人と日付: 利用者、2026-12-14。会話での個別の選択「期限つきの例外で通す」（spec の決定 ID は無い）。AI のレビューの指摘（依存を足すには 5 検査すべての成功が要る。DPOL-34）への応えで、AI が例外を決めたのではない（DPOL-35）。
- 対象: `crates/secret` の optional の `serde` 1.0.230 と推移の `serde_core` 1.0.230、dev の `serde_json` 1.0.157 と推移の crate（`itoa`・`memchr`・`zmij`）。いずれも許可リストの想定のライセンス（`MIT OR Apache-2.0` 等）。
- 例外の中身: licenses の検査だけを、`deny.toml` が無いため参考結果のまま通す。advisories・bans・sources は検出なしで、例外にしない。
- 理由: `deny.toml` は TASK-668 で作る。この変更で新しい package は増えず（`Cargo.lock` に新しい `[[package]]` は無い）、既定のビルドに `serde` は入らない。
- 期限: TASK-668 で `deny.toml` を入れて licenses を照合し直したとき。照合に落ちたら、feature を外すか利用者に伺う。

（→ 2026-12-14: この受容の記録を main にも置いた（PR #6711。`docs/records/task-516-serialization.md` の 8 節の「依存の監査の licenses の例外」）。上の文は記録した時点のもので、書き換えない。）

## 3/4 各経路の試験（#599）

- 形: 試験専用の入れ物（`ResponseBody`・`LogRecord`・`AuditEntry`）に手書きの `Serialize` を置き、秘密の欄を書き出さない。入れ子は `AuditEntry` の `response` で確かめる。欄を持たない出力用の型は `AuditView`。陽性対照は `RawResponseBody`（生の値の欄を書き出す）。
- 置き場: `crates/secret/src/tests/serialize_paths.rs`（`serde` feature の試験だけ）。経路ごとの出力は `serialized_outputs` が (経路名, 出力) で返し、4/4 が照合を足せる。
- 手書きにした理由: dev の `serde` に `derive` が無く、足すと licenses の例外の対象外の crate（`serde_derive` など）が入る。derive を使う形は利用者の判断が要る。`Cargo.toml`・`Cargo.lock` は変えていない。
- 試験: `serialize_paths_write_expected_keys`・`serialized_outputs_cover_each_path`・`serialized_outputs_have_no_raw_value`・`serialized_outputs_are_same_for_values_of_different_length`・`raw_field_serialization_contains_value`。
- 限界: 本体の実際の応答・ログ・監査の型ではなく、試験専用の入れ物である。`HOST-20` の設定の型は対象外。4 形式の照合は 4/4（#600）。`SECR-17` を満たしたとは読まない（ACPT-7・CG-2）。

## 4/4 4 形式の照合（#600）

- 形: 照合は `crates/secret/src/lib.rs` の試験内の `match_values`（3 値。3 つ目は base64 と base64url を分ける）・`value_forms`（7 通り）・`matched_forms` を使う。3 値 × 7 経路（`serialized_outputs`）× 7 通りで、当たりが 0 件であることを確かめる。陽性対照は、手書きの既知解（10 件）を `RawResponseBody` の欄に入れ、`to_string`・`to_string_pretty`・`to_vec`・`to_value` の 4 つの入口を通した後も形ごとに検出できることを確かめる。`raw_field_serialization_contains_value` も 3 値に広げた。
- 試験: `serialized_outputs_match_no_value_form`・`matcher_detects_each_form_through_json`・`raw_field_serialization_contains_value`。`serialized_outputs_match_no_value_form` の失敗の文言は経路名と形の名前だけで、値を出さない（`matcher_detects_each_form_through_json` は既知解の符号化済みの文字列を出す。値ではない）。
- 限界: 照合は JSON の文字列への部分一致で、`"`・`\`・制御文字・非 ASCII を含む値はエスケープされて `raw` の照合をすり抜けうる（今の試験値はエスケープ不要の文字だけ）。対象は試験専用の入れ物で、本体の実際の応答・ログ・監査の型ではない。書式は JSON（`serde_json`）だけ。値は固定のダミーで、乱数・100 試行の形（`HOST-4`・`ACPT-26`）ではない。`SECR-17` を満たしたとは読まない（ACPT-7・CG-2）。
- 検証: `make lint`・`make test`・`make check` はいずれも終了コード 0。`cargo test -p fandhe-auth-secret --locked` で新しい試験が走り 36 件合格。手元で `ResponseBody` が `presented` を書き出す変更を一時的に入れると `serialized_outputs_match_no_value_form` が落ちることを確かめ、戻した（コミットしていない）。`Cargo.toml`・`Cargo.lock` は変えていない。

## 判定

（人が記入する。）
