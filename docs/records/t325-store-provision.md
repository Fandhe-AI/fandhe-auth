# TASK-325: 保存の口の契約ケースを組込み先に渡す形の案（#8029）

**案であり、決定ではない。** 選ぶ・判定する・「確定」に変えるのは人（利用者）で、ここでは行わない（ACPT-7）。名前と形はすべて仮で、公開 API は足していない。「Claude の案」「Claude の読み」は利用者の決定ではない。spec は ID で引き、本文は写さない。

ケースの中身・対照・見ないものは `t325-store-contract.md`、型の doc の義務との対応は `t325-store-obligations.md` にある。

## 1. 目的・範囲・基準

`client` の保存の口 `SessionTokenStore`・`SessionLock` の条件（原子性・世代・送信前の印・インスタンス間の共有）を守るのは組込み先の実装である。契約ケース 29 件は `crates/client/tests/refresh_compare/entry/store_contract/` にあり、組込み先が自分の実装に流す手段が無い。ここでは渡す形と置き場を比べる。

- 基準: `c16c4c0f`。spec は pin の `70fde470` を GitHub の API で読んだ（作業ツリーの submodule は未取得）。調べた日は 2026-12-26。
- 行の全体を読んだ ID: `OCL-56`・`AUDB-19`・`AUDB-20`・`LIB-2`・`LIB-12`・`LIB-15`・`LIB-16`・`DPOL-31`。
- 一部だけ読んだ ID（長い行を途中で切って読んだ）: `LIB-11`・`LIB-14`・`DPOL-7`・`DPOL-28`・`DPOL-30`・`DPOL-32`・`AUDB-6`、決定 `D-2026-12-24-8`・`D-2026-12-24-9`・`D-2026-12-24-10`・`D-2026-12-25-1`。

## 2. 今の形と、そのまま渡せない理由

| 項目 | 今の形 | 渡すときに困る点 |
|---|---|---|
| 境界 | ケースは `SessionTokenStore<u32> + RecordProbe` に総称。`RecordProbe` は試験の中だけの口（`revoke`・`login_again`・`pass_time`・`second_instance`・`fresh`・`snapshot`）で、全て同期 | 公開の trait が要る。実際の保存先の操作は非同期で失敗しうる |
| key と値 | key は `u32` の固定の値。refresh は連番の数字を `SecretString` にした合成値 | 組込み先の key の型に合わない |
| 駆動 | `Waker::noop()` で続けて poll し、1,000 回で panic する | 非同期ランタイムが要る実装は進まないか、動かない |
| 待ちの判定 | poll の回数で「待っている」「終わらない」を決める | 通信の待ちと排他の待ちを区別できない（下） |
| 結果 | 合格・不合格・確かめられないの 3 値 | `db-tests` の `suite::Report` には 3 つ目の区分が無い |
| 依存する部品 | 試験の `frame.rs`（`block_on`・`join_all`）・`provider.rs`（`RefreshId`）・`entry.rs`（`KEY`・`secret` など） | ケースと一緒に切り出す必要がある |
| 秘密値 | `RefreshId::from_secret` が `SecretString::expose` を呼ぶ | どの `src/` に移しても `scripts/secret-expose-list.txt` に行が増え、人の承認が要る |

### 2.1 待ちの判定は、実際の保存先で偽の合格になりうる

`exclusion` と `shared exclusion` は「2 つ目の取得が 16 回の poll で終わらない」ことを排他の証拠にする。実際の通信では、排他が無くても 16 回の連続した poll の間に応答は返らないので、**排他しない実装がこの検査を通りうる**。後の検査で落ちるかは、応答の時点しだいである。保持中の 4 件は逆に、応答を待つだけで「確かめられない」になりうる。駆動を差し替えるだけでは足りず、待ちの判定の作り直しが要る（いずれも Claude の読み。実際の保存先では流していない）。

### 2.2 future に `Send` の約束が無い

`core` の保存の契約の trait は、返す future に `+ Send` を付けている。`client` の `SessionTokenStore`・`SessionLock` は付けていない。一方、`db-tests` の `runner::CaseFuture` は `Send` を求める。総称のままこの 2 つは組み合わせられない（8 章の最小の例で確かめた）。`db-tests` の実行の枠をそのまま使うには、公開の trait への `+ Send`（実装者にとって互換を壊す変更）が要る。

## 3. 守る下限（どの案でも）

- 期待を緩めない。0 件や「確かめられない」を合格と読ませない（`AUDB-6`）。
- 検証を外す feature・環境変数・設定を作らない（`DPOL-30`〜`DPOL-32`）。
- 本体に非同期ランタイム・DB ドライバーを足さない（`LIB-2`）。`client` からサーバー側への依存は 0 件のまま（`LIB-16`）。
- 不合格の理由と報告に、key・refresh・接続文字列を出さない。値は合成値だけを使う。
- わざと壊した包み（74 種類）は公開せず、本体の試験に残す（`D-2026-12-24-8` の (3)(c) にならう。この口に当てるのは Claude の読み）。
- 記録を動かす口（`RecordProbe` 相当）は、組込み先の試験用の包みの型だけに実装し、本番の型には実装しない。
- 見ない範囲は、組込み先の手順に書く（`D-2026-12-25-1` の (3)(c) にならう。Claude の読み）。

## 4. 置き場の比較

| 案 | 内容 | 依存の許可表 | `LIB-14`・`LIB-15` | 主な代償 |
|---|---|---|---|---|
| P1 | `client` に常に公開する試験用の module | 変更なし | crate は増えない | 試験用のコードが本番の依存に必ず入る。5 章の確かめができないので推さない |
| P2 | `client` に既定で無効の feature | 変更なし | crate は増えない | 下の 4.1 |
| P3 | `db-tests` に足す | `db-tests` → `client` の通常の辺が要る | crate は増えない | 下の 4.2 |
| P4 | 別の crate（`client`・`secret` に依存） | 新しい行が要る | `LIB-15` の判定の記録が先。段階の扱いも決める | 下の 4.3 |
| P5（参考） | ケースのソースを渡し、組込み先が写す | 変更なし | 該当なし | 版の追随と抜けを確かめられない。`LIB-11` の「流すだけで合否を得られる」に合わない |

### 4.1 P2 の代償

- `.claude/rules/dependency-policy.md` は、本番に現れない試験用の仕組みの例外を 2 つに限る。3 つ目を足す形になる。
- `DPOL-28` は、試験用の分岐の feature 定義と `cfg(feature …)` が 0 件であることを期待する。この期待とぶつかりうる（Claude の読み）。
- 依存のどれかが通常の辺で有効にすると、feature の統一で本番に入る。
- `client` は `scripts/check-test-paths.sh` の合否の対象で、`test`・`mock`・`fake`・`stub` などの語を持つ feature 名は不合格になる。走査は緩めない。語を避けた名前にすると走査に見えなくなるので、人のレビューが要る。

### 4.2 P3 の代償

- `client` の試験から `db-tests` を使う逆の辺は、dev でも置けない。`check-crate-deps.sh` の許可表（`LIB-16`）と、`check-db-deps.sh` の `fandhe-auth-db-` の接頭辞の行の 2 つが不合格にする。模擬・対照・自己試験は `db-tests` の側へ移すか、二重に持つ。
- RP だけの組込み先も、試験の依存で `core` を引く。保存先だけの組込み先も `client` を引く。
- `scripts/check-db-contract.sh` の W1 は `crates/db-tests/` の全 `*.rs` で `BEGIN` などを数える。`store_contract.rs`・`controls.rs` の定数名（`BEGIN`・`INTERLEAVED_BEGIN`・`BEGIN_IS_UNIQUE`・`BEGIN_PER_KEY` など）は名前を変える必要がある。
- 第三者役の `third-party-host` でこの口を流すなら、`client` への辺も要る（今は通常が `core`・`secret`、dev が `db-tests`）。

### 4.3 P4 の代償と `LIB-15` の材料

維持・公開・版をそろえる crate が増える。`client` の試験が新しい crate を dev で使えれば、対照を今の場所に残せるが、試していない（未検証）。

| `LIB-15` の基準 | 材料 | 判定（人が記入） |
|---|---|---|
| (1) 2 つ以上の利用側、または安全の境界 | 利用側は組込み先の保存の実装で、今は模擬だけ。試験用のコードを本番から分ける境界になる | |
| (2) 契約が安定し、置き換えを確かめられる | ケースと対照はある。#8051・#8052 が未完了で、口が変わりうる | |
| (3) DB・組織モデル・配備に依存しない | ケースは 2 つの trait と記録を動かす口だけを使う | |
| (4) 暗号を自作しない | ケースに暗号の処理は無い | |

### 4.4 一緒に直す走査と表

スクリプトの冒頭や一覧で確かめた範囲で、実際に変えて流してはいない。

| 対象 | P1・P2 | P3 | P4 |
|---|---|---|---|
| `secret-expose-list.txt`（全メンバーの `src/`） | 要る | 要る | 要る |
| `lib-api-classes.txt`（本体の 4 crate の公開 API） | `client` の行 | `db-tests` の行 | 対象に入れるかを決める |
| `check-db-contract.sh`（W1） | 当たらない | 名前の直し | 当たらない |
| `check-crate-deps.sh`・`coding-rust.md` の crate の表・`publish` の形 | 変えない | 辺を足す | 行を足す |
| `check-db-deps.sh` の区分の表、`check-test-paths.sh` と `prod_feature_scan.rs` のメンバーの一覧 | 変えない | 変えない | 新しいメンバーを区分する |
| `client` の既定の feature の検査 | P2 は新しく要る | 不要 | 不要 |

### 4.5 Claude の案（決定ではない）

**P3。** 契約テストの置き場と取得の形（`D-2026-12-24-8` の (3)(a)・`D-2026-12-25-1` の (3)(a)）がそろい、本番に入らないことを crate の有無で示せて、crate を増やさないためである。`D-2026-12-24-8` が挙げる 3 種類（保存先・Plugin・依存ポート）と `LIB-12` に RP の保存の口は無いので、**当てはまるとは決まっていない**（先例として扱う）。RP だけの組込み先が `core` を引くことや、対照を移す量を重くみるなら P4 になる。

## 5. 本番のビルドに試験用のコードが入らないことの確かめ方

組込み先が、本番の組み立ての crate ごとに流す。本番と同じ feature、全 target、通常とビルドの依存で 0 件を確かめる（`D-2026-12-24-9`・`D-2026-12-24-10` の (3)(a)）。`--all-features` は使わない。

```bash
# P3・P4: 契約テストの crate が 0 件（P4 は crate 名を置き換える）
out="$(cargo tree --locked -p "$PROD_CRATE" -e normal,build --target all --features "$PROD_FEATURES" --prefix none)" || exit 2
printf '%s\n' "$out" | grep -c '^fandhe-auth-db-tests ' # 合格は 0（grep の終了コードは 1）

# P2: client の当該 feature が 0 件（FEATURE は仮の名前）
out="$(cargo tree --locked -p "$PROD_CRATE" -e features,normal,build --target all --features "$PROD_FEATURES" --prefix none)" || exit 2
printf '%s\n' "$out" | grep -c "^fandhe-auth-client feature \"$FEATURE\""
```

- `cargo tree` の失敗を 0 件と読まないよう、終了コードを先に確かめる。
- 陰性対照: 試験の依存を一時的に通常の依存に置き、1 件以上になることを確かめてから戻す。
- P1 はこの方法で区別できない。P2 の形は、対象の feature がまだ無いので**未検証**（出力の行の形だけ 8 章で確かめた）。P4 の crate もまだ無いので未検証。
- 本体の側: P3・P4 は `make crate-deps`・`make lib-deps`。P2 は `client` の既定の feature の集合の検査が要る。
- 限界: 組込み先が CI に入れなければ効かない。別名の再公開やソースの写しは見えない。手順の本文は #5240 の文書とそろえる。

## 6. 渡す形

### 6.1 2 つの口（同じ記録を指す 2 インスタンス）

| 案 | 形（仮） | 長所 | 代償 |
|---|---|---|---|
| I1 | 今の `second_instance(&self) -> Self` | ケースの変更が小さい | 複製を返すと共有のケースが何も見なくなり、型で防げない |
| I2 | 試験用の環境の trait が、新しい記録を作る口と、その記録を指す口を開く操作を分けて持つ | 「同じ記録・別のインスタンス」が形に出る。3 つ以上も開ける | ケースの書き換えが要る。lock や写しの共有は型で防げない |
| I3 | 組込み先が口を 2 つ組で渡す | 単純 | 総当たりは組ごとに新しい記録が要るので、組を作る関数が別に要る |

Claude の案（決定ではない）は **I2**。形の例（コンパイルしていない）:

```rust
pub trait StoreEnvironment {
    type Store: SessionTokenStore<Self::Key>;
    type Key;
    type Record;
    // 有効で印が無い新しい記録を作る。
    async fn new_record(&self) -> Result<Self::Record, ProbeFailed>;
    // 同じ記録を指す、別のインスタンスの口を開く。
    async fn open(&self, record: &Self::Record) -> Result<(Self::Store, Self::Key), ProbeFailed>;
}
```

どの形でも書く条件:

- 2 つの口は、接続の束・写し・lock の表を共有せずに作る。1 つの口の `clone` を返さない。共有するのは保存先（DB・共有キャッシュ）だけにする。これは型では確かめられないので、組込み先の手順の確認項目にする。
- 同じプロセスの 2 つの口は、別のプロセスの証拠にならない。別のプロセスは、`db-tests` の `contract/pairwise_id/race.rs`（実装側の試験が起動し、部品は件数と勝者の番号を受ける）が先例になる。

記録を動かす口についても、次を決める必要がある。

- `revoke`・`login_again`・`snapshot`・`pass_time` を、非同期で失敗を返せる形にする（今は同期）。
- key を組込み先の型にするなら、`KEY`・`SECOND_KEY`・`ABSENT_KEY` にあたる値を作る口が要る。
- 時間を進められない実装の `marks over time`・`held mark over time` は、合格でなく「確かめられない」と数える（Claude の案）。

### 6.2 駆動の形

| 案 | 内容 | 代償 |
|---|---|---|
| R1 | ケースを非同期にし、呼び出し側のランタイムで進める | `runner` と同じ `Send` の形なら trait に `+ Send` が要る（2.2）。`Send` を求めない別の枠なら要らないが、`db-tests` の枠と分かれる |
| R2 | 組込み先が、future を完了まで進める関数と、上限の時間まで進める関数を渡す | 呼んだスレッドで進めるので `Send` は要らない（試していない）。上限の時間は組込み先の環境に依存する |
| R3 | 実際の保存先で流す組と、手で poll する組に分ける。後者は模擬専用 | 後者は実際の保存先では見ない範囲になる |

Claude の案（決定ではない）は **R2 と R3 の組み合わせ**。順の呼び出しは R2 で流し、割り込みの総当たり 3 件は模擬専用にして「見ない範囲」に出す。上限の時間で待ちを判定しても、遅い実装は排他が無くても「待っている」に見えるので、排他の確かめは確率的なままになる。

| 群（件数） | 実際の保存先で流すときの意味 |
|---|---|
| 順の呼び出しで判定する（16） | 意味がある。`marks over time` は `pass_time` しだい。`unwinding` は巻き戻しで `Guard` を落とす形の作り直しが要る |
| 2 つの同時の呼び出し（2。`begin is unique`・`store is unique`） | 同時になるかはランタイムと接続しだいで、1 回の合格は原子性の証拠にならない |
| 待ちを判定する（2。`exclusion`・`shared exclusion`）と保持中（4） | 時間の上限での作り直しが要る（2.1） |
| 割り込みの総当たり（3） | poll の回数は保存先の手順の区切りに対応しない。模擬専用（R3） |
| 模型との照合（2） | 意味があるが、6,435 通りと 9,455 通りを新しい記録で流すので、時間の問題になりうる（測っていない） |

### 6.3 報告の形（Claude の案）

全部を流す入口を部品の側が持つ。不合格と 0 件は試験の失敗にする。「確かめられない」は件数と名前を必ず出し、合格と区別する。`db-tests` に置く場合は、今の `Report` にこの区分が無いので、足すか別の型にする。

## 7. 伺う点

決める人は全て利用者。判定・答えの欄は空ける。#8029 はこの文書の PR で閉じる想定なので、残りの追跡先は open の親 #1457（`TASK-325`）とする。

| # | 伺う点 | 選択肢 | Claude の案 | 追跡先 | 答え |
|---|---|---|---|---|---|
| S1 | 置き場 | P1〜P5 | P3 | #1457（決定の後に実装の issue） | |
| S2 | `D-2026-12-24-8` の形をこの口にも当てるか | 当てる／当てない | 当てる | #1457 | |
| S3 | 依存の許可表の変更（第三者役の辺を含む） | 認める／認めない | S1 に従う | #1457 | |
| S4 | 2 つの口の渡し方 | I1〜I3 | I2 | #1457 | |
| S5 | 駆動の形、`Send` の扱い、実際の保存先で流す範囲 | R1〜R3 | R2 と R3。trait は変えない | #1457 | |
| S6 | 「確かめられない」の扱い | 失敗にする／警告にとどめる／組込み先の宣言を求める | 失敗にする | #1457 | |
| S7 | 別のプロセスの確認を最初の範囲に含めるか | 含める／後にする | 後にして、見ない範囲に書く | #1457 | |
| S8 | 公開の名前 | 仮のまま／決める | 仮のまま | #1457 | |
| S9 | 本番に入らないことの手順の置き場 | #5240 の文書に足す／別に置く | 足す | #5240 | |

## 8. 確かめたことと、していないこと

2026-12-26、`c16c4c0f`、rustc 1.100.0。`cargo tree` は `--locked --target all --prefix none` を付けた。

| 流したもの | 終了コード | `fandhe-auth-db-tests` の行 |
|---|---|---|
| `third-party-host` の `-e normal,build` | 0 | 0 |
| `third-party-host` の `-e normal,build,dev` | 0 | 1 |
| `db-tests` 自身の `-e normal,build`（根の行） | 0 | 1 |
| 陰性対照: `third-party-host` の dev の辺を一時的に通常の依存へ移し、`-e normal,build`（戻した後の差分は無い） | 0 | 1 |

- `-e features` の出力の行の形（`<crate> feature "<名前>"`）は、`client` の木の `fandhe-auth-secret feature "default"` の行で確かめた。
- `Send` の最小の例（本体のコードではない単独のファイル）: `fn read(&self) -> impl Future<Output = u64>;` を持つ trait の総称の型から `Pin<Box<dyn Future + Send>>` を作ると「future cannot be sent between threads safely」で失敗し、`Send` を外すと通る。

していないこと: ケースの移設、公開 API・許可表・走査の変更。実際の保存先でケースを流すこと。これは `OCL-56`・`AUDB-20`・`LIB-11`・`LIB-12` を満たしたという記録ではなく、どれも確定にしない。実装の issue は、答えの後に要る（この段では起票していない）。
