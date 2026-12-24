# TASK-737 Plugin の引数の範囲の検査の記録

`TASK-737`（親 Issue #5414）の記録の置き場。対象のビヘイビアは `PLG-20`〜`PLG-22`（Must・検討中）。
1/6（Issue #5415）・2/6・3/6（Issue #5417）・4/6（Issue #5418）・5/6（Issue #5419）・6/6（Issue #5420）の節を埋めた。

この文書は検査の観点の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`PLG-20`〜`PLG-22` のステータスは検討中のまま変えない。spec の本文・疑似コード・PoC のシグネチャは逐語で写さず、ID と仮称の型名で引く。

- 基準: `docs/spec` の pin は `5f97f38`。
- 前提: `ExternalLoginPlugin` の trait はこの repo にまだ無い（`crates/core` は受け渡しの型・trait の名前を未決としている）。
  名前は仮称のまま採り、最終の名前は実装の TASK で付ける（`D-2026-11-21-9` の (4)(n)）。
- 引数の形の材料は 2 つある。(A) は `01-brainstorm.md` の「主要な契約」（`A-2026-10-30-3`）の疑似コード。
  (B) は PoC の `03-poc/library-boundary-remediation/crates/core/src/external.rs` の trait と `PluginCtx`（PoC-15 の是正〔`D-2026-11-01-3`〕。Plugin 側は PoC-16 由来。〔モック〕の範囲で確定の根拠にしない）。

## 1/6 メソッドごとの引数の一覧と検査の観点（#5415）

### 1. 許す引数と数える対象（`PLG-20`）

許す引数は次の 6 種に限る: 当該の接続の設定（`ConnectionConfig`）・当該の流れの束縛（`FlowBinding`）・当該の接続の秘密（`ConnectionSecrets`）・
当該の接続の許可リストで絞った `OutboundHttp`・`Clock`・`Rng`。

数える対象（該当 0 件が期待）は 5 種: ストレージ・`SecretProvider` 全体・`HostDeps` 全体・他の接続の設定・DB のハンドル。
加えて、他の接続の秘密・秘密の保管全体・組込み先の DB 全体へ届く経路が 0 件であること（`PLG-20`・`HOST-3`）。

### 2. メソッドごとの引数の一覧

行は役割で書く。括弧内は各案の仮称。「6 種の外」は `PLG-20` の 6 種のどれにも当たらない引数。

| メソッド（役割） | 引数 | 6 種との対応 | (A) | (B) |
| --- | --- | --- | --- | --- |
| 記述子を返す（`descriptor`） | `self` のみ | 引数なし | あり | あり |
| 開始（A: `authorization_request`、B: `begin`） | 接続の設定 | 設定 | あり | あり |
| 同上 | 流れの束縛（B は開始用の `BeginBinding`） | 束縛 | あり | あり |
| 同上 | 接続の秘密 | 秘密 | あり | なし |
| 同上 | 乱数 | `Rng` | 直接の引数 | `PluginCtx` の欄 |
| 同上 | `PluginCtx`（B） | 外向き通信・時刻・乱数を束ねる型 | なし | あり |
| 完了（A: `verify_callback`、B: `complete`） | 接続の設定 | 設定 | あり | あり |
| 同上 | 流れの束縛（B は完了用の `CompleteBinding`） | 束縛 | あり | あり |
| 同上 | コールバックの入力（`CallbackInput`） | 6 種の外 | あり | あり |
| 同上 | 接続の秘密 | 秘密 | あり | あり |
| 同上 | 外向き通信の口 | 許可リストで絞った `OutboundHttp` | 直接の引数 | `PluginCtx` の欄 |
| 同上 | 時刻 | `Clock` | 直接の引数 | `PluginCtx` の欄 |
| 同上 | `PluginCtx`（B） | 外向き通信・時刻・乱数を束ねる型 | なし | あり |

(B) の `PluginCtx` には 6 種の外の欄（時刻のずれの許容値・応答の大きさの上限・検証の範囲）もある。

### 3. 食い違いと人が決める点（決めずに論点だけ置く）

- (a) メソッドの名前は (A) と (B) で違う。決めるのは実装の TASK（`D-2026-11-21-9` の D14）。
- (b) 束縛の型は、spec が 1 つの流れの束縛とするのに対し、(B) は開始用と完了用の 2 つに分けている。
- (c) コールバックの入力は完了の検証に要るが、`PLG-20` の 6 種に入っていない。6 種に足すか、流れの束縛の一部と読むかは spec の判断になる。
  spec の欠けの候補として利用者に知らせる（`docs/spec` はこの repo で直さない）。
- (d) (B) の開始は接続の秘密を受けない。開始で秘密が要るかは方式によって違う（書き手の読み）。
- (e) (B) の `PluginCtx` に 6 種の外の値が入っている。設定値（`HOST-17`）として 6 種に足すか、接続の設定に含めるかは人が決める。(c) と同じく spec の欠けの候補。
- (f) I/O を伴う口を `async fn` にすることは `D-2026-11-21-8` の D6 で決まっている。ただし D6 の対象は依存ポートで、
  Plugin の trait に及ぶかは原文から読めない（書き手の読み）。`dyn` の取り方は D7 により `TASK-714` で選ぶ。
  引数の範囲の判定には影響しない（書き手の読み）。
- (g) nonce の生成の担当は未決（`Q-2026-10-30-12`）。暫定案では流れの束縛が nonce を運ぶ（`PLG-7`）。
- (h) (B) では、完了の `PluginCtx` から乱数に届き、開始の `PluginCtx` から外向き通信と時刻に届く。
  (A) では完了は乱数を、開始は外向き通信と時刻を受けない。(B) は両方に `PluginCtx` を渡すため、(A) より届く範囲が広い
  （`PLG-20` の引数の範囲に関わる）。広さを許すかは人が決める。

### 4. 引数が当該の接続と流れに限られているかを確かめる観点

2/6（#5416）で検査に起こす前提の観点。

1. シグネチャの走査: 全メソッドで、数える 5 種の引数が 0 件であること（`PLG-20` の操作）。
2. 包む型を通じた到達: `PluginCtx` 相当・束縛・接続の設定の欄をたどり、5 種や他の接続の値に届く欄が無いこと。
  PoC の走査は trait の本文の文字列照合のため、型の欄から届く経路を見落とす。型の欄まで見る形が要る（書き手の読み）。
  公開 API に、秘密の保管全体や DB 全体への参照を渡す型が 0 件であること（`HOST-3`）。
3. 秘密が接続ごとであること: 接続の秘密は単一の接続の ID から作られ、秘密の提供の口そのもの・鍵の材料の口を Plugin に渡さないこと
  （`HOST-3`・`HOST-4`・`D-2026-11-21-8`）。保持は 1 回の呼び出しの間だけであること（書き手の読み。`HOST-6` は本体が主語）。
4. 外向き通信が接続ごとであること: 渡す口がその接続の許可リストで絞られていること（`HOST-8`）。
  Plugin が `OutboundHttp` を介さない通信手段を持たないこと（`HOST-9`・`PLG-22`）。
5. 流れの束縛が当該の流れだけを運ぶこと: 他の流れの state・nonce・検証子を含めないこと（nonce は `PLG-7`。state・検証子に関する部分は書き手の読み）。
6. 他の接続の秘密を取れないこと: 模擬 Plugin に他の接続の秘密を要求させ、取得が 0 件であること（`PLG-20` の操作と期待。試験は 2/6）。
7. 状態を持たないこと（`PLG-21`）は 3/6、信頼の範囲（`PLG-22`。型による絞り込みは誤りを防ぐためで隔離の保証ではない）は 5/6 の観点とする。

### 5. 申し送り

- trait が repo にまだ無いため、2/6 の走査は trait の定義を待つ。定義の受け先の候補は `TASK-738` の骨組み（#5422）などで、決めるのは人。
- 3(c)・3(e) は spec の欠けの候補。直す場合は `Fandhe-AI/fandhe-auth-spec` への変更になり、利用者の指示を待つ。
- 判定は書かない（判定は人が行う）。

## 2/6 引数の範囲の検査（#5416）

2/6 の時点の spec の pin は `9d9f12c`。判定は書かない（判定は人が行う）。

### 足したもの

- `scripts/check-plugin-args.sh` と `make plugin-args`（名前は暫定）。`make check`・CI へは結線していない（結線するかは人が決める）。
- 照合は 5 種の禁止リストだけで、6 種の許可リストは作っていない。`CallbackInput` は禁止の語に当たらない型として通り、3(c) の人の判断待ちを既成事実にしていない。
- 規則: P0 対象の特定（`ExternalLoginPlugin` がちょうど 1 件で `{}` が対応する）・P1 trait の範囲（見出し・generics・where・関連型・supertrait を含む）の禁止の語・
  P2 trait の範囲に現れる型の定義の本体を深さ 6 までたどる（観点 2。上限超えは検査不能）・P3 `crates/plugin-*/` の `*.rs` の F2・F3・登録簿・DB の契約の参照（観点 2・3 の参照。`HOST-3`）。
- 終了コード: 自己試験の失敗 1（本走査をしない）、違反あり 1、検査不能 2、なし 0。
- 自己試験（実行のたびに先に流す）: S1 陽性対照（6 種だけ → 0）、S2〜S6 の 5 種を 1 つずつ（→ P1）、S7・S8・S18 包む型の欄（→ P2）、S9 generic・関連型・supertrait・where（→ P1）、
  S10 コメントの除外、S11 `CallbackInput` を判定しない、S12〜S14 trait 無し・2 件・不対応（→ 2）、S15 plugin crate の参照（→ P3）、S16 P3 の合格だけで 0 にしない（→ 2）、S17 深さの上限（→ 2）、S5c・S5d 参照要素のスライス（→ P1）、S19 `use ... as` の別名（→ P1）、S20・S21 包む型の別名と連鎖（→ P2）、S22 別名の連鎖が上限を超える（→ 2）、S23・S24 別名の宣言順によらず禁止の語を見る（→ P1）、S25 別モジュールの同名の別名で追跡先を上書きしない（→ P2）。

### 実木の結果

- 実行して確かめた結果: 自己試験は通り、P0 で「trait が見つからない」検査不能（終了コード 2）。P3 の違反は 0 件。
- `ExternalLoginPlugin` が repo にまだ無いため、`PLG-20` の引数の範囲の合否は**未検証**。0 を返す形にはしていない。
- 使い捨ての写しで F3 の語を外すと、自己試験 S4・S9a が落ちる（終了コード 1）ことを手で確かめた。

### 限界

- 行ごとの発見的な走査で、ブロックコメント・文字列・マクロが作る型・外部 crate の型の中身は見ない。誤検出は安全側で、名前を変えて直す（例外の許可リストは作らない）。
- 悪意のある Plugin からの隔離は保証しない（`PLG-22`）。

### 申し送り

- trait が定義されたら、この script を実木で流し直す（6/6 #5420 の実行と記録の対象）。
- 「模擬 Plugin に他の接続の秘密を要求させる」試験（`PLG-20` の操作の後半）は trait を要するため保留。追跡は親の #5414。
- 3(c)・3(e)・3(h) は人の判断待ちのまま。実質の前提（trait の定義・`TASK-714` の dyn の選定）は #5416 の前提の欄に載っていない。

## 3/6 状態を持たないことの試験（#5417）

3/6 の時点の spec の pin は `9d9f12c`。判定は書かない（判定は人が行う）。

### 足したもの

- `crates/core/tests/plugin_stateless.rs`（新規 1 ファイル。依存・公開 API・script・CI は変えていない）。
  - 模擬 Plugin（欄なし）と模擬の外向き通信を、試験内の非公開の型で持つ。trait は作らない（契約の形は人の判断待ち）。
  - `count_mismatches`: 同じインスタンスで入力を `rounds` 回流し、期待と違った回数を返す（panic しない）。4/6 が変異を渡す口。
  - 振る舞いの試験（`plg_21_*`）: 同じ入力で同じ結果、2 接続の 100 往復（A 始まり・B 始まり）で不一致 0 件、使った後のインスタンスと新しいインスタンスの一致、失敗を挟んでも結果が変わらない。
  - 走査の試験: `plugin-*` crate の `src` 配下の `*.rs` で、可変状態・ファイル・DB の語が 0 件。陽性・陰性の対照つき。対象が 0 件・`*.rs` が 0 件・読めないときは失敗にする。

### 実木の結果

- `cargo test -p fandhe-auth-core --test plugin_stateless --locked`: 9 件合格。走査の実木は 0 件。
- `plugin-oidc` に今は実装が無いので、走査の 0 件を合格の根拠として読まない。

### 限界

- 模擬の合格は照合の仕組みが動くことの確認〔モック〕で、実物の Plugin の `PLG-21` は未検証。`PLG-21` は検討中のまま。
- 走査は語の照合で、ブロックコメント・マクロ生成・外部 crate 内の状態は見えない。ローカル変数の `Mutex` も数える（安全側の誤検出）。
- キャッシュ（JWKS など）を持つ Plugin が無いため、接続ごとの分離・期限・誤った鍵の再利用の条件は未確認。期限の値は未決で置かない。キャッシュを足すと走査に当たる。そのときの扱いは人が決める。
- 100 回は `PLG-21` の操作の回数で、要件の値ではない。

### 申し送り

- 4/6（#5418）は `count_mismatches` と走査の関数 `scan` に変異を渡し、検知（1 件以上）を確かめる。
- trait が決まったら、模擬を実物の Plugin に差し替えて流し直す（6/6 #5420。契約テストは `TASK-745`）。

## 4/6 変異による検査の確認（#5418）

4/6 の時点の spec の pin は `9d9f12c`（冒頭の基準の `5f97f38` は前提の節の時点で、節ごとに着手時点の値を書く）。判定は書かない（判定は人が行う）。

### 足したもの

- `crates/core/tests/plugin_stateless/mutations.rs`（新規。`plugin_stateless.rs` の末尾から `#[path]` で読む。新しい試験バイナリ・依存・公開 API・script・CI は変えていない）。
  状態を持つ模擬 Plugin（変異）を 7 つ、基準（状態なし）を 1 つ持つ。trait は作らない。実行するコードと走査するソースは、同じマクロの本体から作る。
- 手順は 4 つ（新しいインスタンスで流す）: 単独（A の開始と完了を 1 回）・順次 100 回（A 開始・A 完了・B 開始・B 完了）・
  互い違い 100 回（A 開始・B 開始・A 完了・B 完了）・失敗を挟む 100 回（A を誤った issuer で完了・B の完了・A の完了）。期待はリテラルの表で持つ。
- `plugin_stateless.rs` の走査の語に `Once`・`mpsc` を足した（15 語から 17 語。検査を強める向きだけ）。
  `Once` の変異は、足す前は走査を抜けて試験が落ちた（`once_flag: 走査が Once を数えない`。終了コード 101）。
- 試験（`plg_21_*`）: 変異の表（基準は全手順 0 件・走査 0 件、各変異は単独 0 件・狙う手順で `rounds - 1` 件以上・期待の語を走査が数える）、
  開始と完了の互い違いが要ること、走査だけの形（ファイル・DB・`static mut`）。

### 実行した結果

`cargo test -p fandhe-auth-core --test plugin_stateless --locked -- --nocapture`: 12 件合格（失敗 0）。`--nocapture` の出力（名前・件数・語だけ）:

```
stateless        solo=0 sequential=0 alternating=0 failure=0 scan={}
last_begin       solo=0 sequential=0 alternating=100 failure=0 scan={"RefCell"}
first_issuer     solo=0 sequential=100 alternating=100 failure=200 scan={"OnceCell"}
sticky_failure   solo=0 sequential=0 alternating=0 failure=299 scan={"Cell"}
static_counter   solo=0 sequential=200 alternating=200 failure=200 scan={"AtomicU32"}
thread_local     solo=0 sequential=0 alternating=100 failure=100 scan={"RefCell", "thread_local"}
once_flag        solo=0 sequential=200 alternating=200 failure=200 scan={"Once"}
keyed_cache      solo=0 sequential=0 alternating=0 failure=0 scan={"Mutex"}
file             scan=3
db               scan=1
static_mut       scan=1
```

同じ試験を 6 回流し、件数は毎回同じだった（行の出る順だけが並列で入れ替わる）。

### 変異と検知した検査

| 変異 | 振る舞いの照合 | 走査 |
| --- | --- | --- |
| 直前の開始の issuer を完了で使う | 互い違いで検知。順次では 0 件 | `RefCell` |
| 最初の接続の issuer を使い回す | 順次・互い違い・失敗で検知 | `OnceCell` |
| 失敗の後ずっと失敗する | 失敗を挟む手順で検知 | `Cell` |
| プロセス全体の静的な計数 | 順次以降で検知 | `AtomicU32` |
| スレッドローカルに直前の開始を残す | 互い違い・失敗で検知。順次では 0 件 | `thread_local`・`RefCell` |
| `Once` の旗 | 順次以降で検知 | `Once`（語を足した後） |
| 接続ごとのキャッシュ（結果は正しい） | 検知しない（全て 0 件） | `Mutex` |
| ファイル・DB・`static mut`（実行しない） | なし | 3 形とも検知 |

### 検査を弱めたときの確認

使い捨てで検査を弱め、試験が落ちることを確かめた（終了コードはすべて 101。その後、元に戻した）。

- `count_mismatches` が常に 0 を返す: 4 件が失敗（変異の表・互い違い・既存の 2 件の陽性対照）。
- `scan` が常に空を返す: 3 件が失敗（変異の表・走査だけの形・語ごとの陽性対照）。
- 互い違いの手順を順次に変える: 2 件が失敗（変異の表・互い違いが要ることの試験）。
- `crates/plugin-oidc/src/lib.rs` に静的な `AtomicU32` を 1 行足す: `plg_21_plugin_sources_have_no_persistent_state` が失敗（実木の走査の結線の確認）。

### 限界

- 〔モック〕の確認で、実物の Plugin の `PLG-21` は未検証。`PLG-21` は検討中のまま。
- 走査は語の照合で、一覧に無い型・ブロックコメント・マクロ生成・外部 crate 内の状態は見えない。`&mut self` と普通の欄だけで持つ状態は語に当たらず、
  今の照合は `&P` を取るので渡せない。100 回を超えてから効く状態も見えない。
- 接続ごとのキャッシュは振る舞いでは見えず、走査だけが検知する。期限・誤った鍵の再利用は未確認のまま（期限の値は未決で置かない）。
- 静的・スレッドローカルの変異は実行順で件数が変わるため、1 つの試験からだけ使う。

### 申し送り

- trait が決まったら、この手順（開始と完了の互い違いを含む）を実物の Plugin に流し直す（6/6 #5420。契約テストは `TASK-745`）。
- `make plugin-args` は trait が無いため検査不能（終了コード 2）のままで、この段の合否には使わない。

## 5/6 信頼の範囲の文書（#5419）

5/6 の時点の spec の pin は `9d9f12c`。この環境では `docs/spec` を取得できず、`PLG-22` の原文は読み直していない（ID で引くだけ）。判定は書かない（判定は人が行う）。

### 足したもの

- 書いた場所（文書と doc コメントだけ。公開 API・依存・script・CI は変えていない）:
  - `crates/core/src/plugin_registry.rs`: module doc に「信頼の範囲」の段落、`register` の doc に 1 行
  - `crates/plugin-oidc/src/lib.rs`: module doc に 2 行
  - `README.md`: 「外部ログイン Plugin の信頼の範囲」の節
- 既に書いてあった場所（今回は変えていない）: `crates/core/src/external_assertion.rs` の冒頭、`crates/core/src/outbound_http.rs` の `OutboundHttp` の doc。

### 書いたことと `PLG-22` の対応

- 信頼済みコードとして同じプロセスで動く: 3 か所とも明記。
- 型・trait で絞るのは誤りを防ぐため、隔離にはならない: 3 か所とも明記。
- 守る手段は本体と同じ依存監査・レビューと契約テスト、未合格の Plugin を本番に登録しないのは組込み先の責務: 登録簿の module doc と README。
- 別プロセスの隔離は別の設計（`PLG-35`）: README。
- 契約テストと依存監査の設定・結線が未提供であること: README に明記（`TASK-745`・`TASK-668`・`TASK-680`）。

### 確認した結果

- `git grep -n -i '隔離\|サンドボックス\|sandbox\|isolat'`（`docs/spec` を除く）の該当は、隔離を否定する文（上の 3 か所と既存の 2 か所、この記録の 1/6・4/6 の節）、
  別設計だと述べる README の 1 文、無関係な Chrome の起動 flag（`docs/harness/e2e.md`）だけ。隔離を保証する文は 0 件。

- `make plugin-args` は変更前後とも違反 3 件（`crates/plugin-oidc/tests/mock_third_plugin.rs` の P3）・検査不能 1 件で終了コード 1。この段の変更とは無関係で、`PLG-20` は未検証のまま。

### 限界

- 語の照合で、言い換えは見えない。文書があることは `PLG-22` を満たしたことを意味せず、ステータスは検討中のまま。
- 依存監査（`TASK-668`・`TASK-680`）と契約テスト（`TASK-745`）の部分は未検証（まだ無い）。

### 申し送り

- trait を定義するときに、その doc にも同じ趣旨を書く。文書の走査を script にするかは人が決める。
- 6/6（#5420）で検査を流し直す。

## 6/6 実行と記録（#5420）

6/6 の時点の spec の pin は `9d9f12c`。この環境では `docs/spec` を取得できず、原文は読み直していない（ID で引くだけ）。
基準は `origin/main` の `1c4504d`、`cargo 1.100.0`・`rustc 1.100.0`、実行日は 2026-12-14。
検査はどれも発見的で、人のレビュー（`TASK-83`）の代わりにならない。結果は上の時点のもので、判定は書かない（判定は人が行う）。
`PLG-20`〜`PLG-22` のステータスは検討中のまま変えない。1/6〜5/6 の節は時点の記録なので書き換えない。

### 検査の一覧と流し方

| 対象 | コマンド | 見るもの | 見ないもの（限界） |
| --- | --- | --- | --- |
| `PLG-20` | `scripts/check-plugin-args.sh`（直接実行）。`make plugin-args` は同じ script を呼ぶ | 自己試験の後に P0〜P3 を数える。終了コード 0 は違反も検査不能も無い、1 は違反あり、2 は検査不能 | 行ごとの走査で、ブロックコメント・文字列・マクロが作る型・外部 crate の型の中身は見ない。`make check`・CI へは結線していない |
| `PLG-21` | `cargo test -p fandhe-auth-core --test plugin_stateless --locked -- --nocapture`（`make test` にも入る） | 模擬 Plugin の同一入力・接続の交互・失敗後の照合、変異の検知、`plugin-*` の `src` の走査 | 実物の Plugin は対象外（`TASK-745`）。キャッシュなど状態を持つ実装の扱いは人が決める |
| `PLG-22` | `git grep -n -i '隔離\|サンドボックス\|sandbox\|isolat' -- . ':!docs/spec'` | 隔離を保証する文が無いこと（語の照合を目で分類する）。文書の置き場は `README.md` の「外部ログイン Plugin の信頼の範囲」、`plugin_registry.rs`・`plugin-oidc/src/lib.rs` の module doc | 言い換えは見えない。script・CI への結線は無い。依存監査（`TASK-668`・`TASK-680`）は未提供で未検証 |

- `make` 経由では script の終了コード 1 も 2 も `make` の終了コード 2 になり、見分けられない。1 と 2 を見分けるには直接実行する。
- 違反（P3）があると、検査不能の行（`I P0`）は出力にあるが終了コードには出ない（終了コード 1 に隠れる）。出力の `I` の行を別に読む。
- 自己試験は本走査の前に毎回流れる。落ちると本走査をしない。

### 変えるときの手順

緩める向きの変更（対象を狭める・許可リストを足す・語を減らす）は、人に伺ってから行う。

- trait を定義したとき: `scripts/check-plugin-args.sh` を実木で流し直して P0 の検査不能が解けるかを見る。模擬を実物に差し替え、doc に信頼の範囲を書く。
- Plugin の crate・ソースを足したとき: `plugin-args`・`plugin_stateless`・語の照合を流し直す。
- Plugin に状態（キャッシュなど）を足したいとき: `plugin_stateless` の走査に当たる。扱いは人が決める（検査を外して通さない）。
- 禁止の語を足す・減らすとき: 足すなら自己試験と対照も足す。

### 結果

| # | コマンド | 終了コード | 件数と要点 |
| --- | --- | --- | --- |
| a | `scripts/check-plugin-args.sh` | 1 | 自己試験は通った。違反（P3）13 件、検査不能 1 件（P0。`ExternalLoginPlugin` の trait が repo に無い）。`summary: violations=13 inconclusive=1` |
| b | `make plugin-args` | 2 | 同じ出力。`make` が script の 1 を 2 にする |
| c | `plugin_stateless` | 0 | 12 件合格・失敗 0・ignored 0 |
| d | `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 | 合格 7 件（2 + 5）・失敗 0 |
| e | 語の照合 | - | 下の分類のとおり |
| f1 | `make check` | 0 | 暗号の自作の走査は違反 0 |
| f2 | `make lint` | 0 | 本体の禁止の依存は 0 件 |
| f3 | `make build` | 0 | - |
| f4 | `make test` | 0 | 合格 1318・失敗 0・ignored 17 |
| f5 | `make test-hooks` | 0 | `passed: 1997, failed: 0` |
| f6 | `make secret-scan` | 0 | 0 件（追跡 2511 ファイル） |

- a の P3 のファイル別: `crates/plugin-oidc/tests/mock_third_plugin.rs` が 3 件、`crates/plugin-oidc/tests/third_plugin_no_core_branch.rs` が 10 件。
- c の変異の表（名前と語だけ）: `stateless` は全列 0・走査 0。`last_begin`（`RefCell`）・`first_issuer`（`OnceCell`）・`sticky_failure`（`Cell`）・`static_counter`（`AtomicU32`）・`thread_local`（`RefCell`・`thread_local`）・`once_flag`（`Once`）は試験の列か走査のどちらかで検知。
  `keyed_cache`（`Mutex`）は試験の列が全て 0 で、走査だけが検知した。
- e の分類: 隔離を否定する文（`README.md` 2 件・`external_assertion.rs`・`outbound_http.rs`・`plugin_registry.rs`・`plugin-oidc/src/lib.rs`・`check-plugin-args.sh` 冒頭・この記録の各節）、
  `AGENTS.md` の観点（隔離を能力として保証すると書くことを止める側）、無関係なもの（`.gitignore` の worktree 配置先・`docs/harness/e2e.md` の Chrome の flag・`scripts/` の検査の子環境の隔離）。隔離を保証する文は 0 件。
  5/6 の後に増えた文は上の 5/6 の分類に含まれる。
- `cargo deny`・`cargo audit` は `deny.toml` と結線が未提供のため流していない。`PLG-22` の依存監査の部分は未検証。

### 受け入れ条件との対応

- 検査が全部通ること: **未達**。`plugin-args` は違反 13 件・検査不能 1 件で、`PLG-20` の引数の範囲の合否は未検証のまま。ほかの検査（c〜f）は上の表のとおり終了コード 0。
  検査を通すための変更（対象を絞る・許可リストを足す・試験を移す）はしていない。
- 結果の出力を残すこと: 上の「結果」の表と a・c の出力の要点。
- 使い方の文書があること: 上の「検査の一覧と流し方」「変えるときの手順」。

### 2/6・5/6 からの変化

- 2/6 の時点の P3 は 0 件、5/6 の時点は 3 件だった。今回は 13 件で、増えた分は `crates/plugin-oidc/tests/third_plugin_no_core_branch.rs`（Issue #6617 の試験）と
  `mock_third_plugin.rs` の `TASK-738` の試験（Issue #6602）が、組込み先の役として登録簿・接続の照合を使うようになったことに伴う。P3 は `crates/plugin-*/` の全 `*.rs` を数え、`tests/` も対象になる。
- 書き手の読み: P3 は、組込み先の役をする試験と Plugin の実装を区別しない。誤検出だとは断定しない。

### 残り（人が決める・後続）

- P3 が Plugin の crate の `tests/` を数える扱い。案は並べるだけで選ばない: 今のまま残す／試験の置き場を変える（`crate-deps` の許可表の確認が要る）／P3 の対象を見直す（検査を緩める向き）。
- trait の定義と、`PLG-20` の操作の後半（模擬 Plugin に他の接続の秘密を要求させる試験）。追跡は #5414。`dyn` の選定は `TASK-714`。
- 1/6 の 3(c)・3(e)・3(h)、`plugin-args` の結線と名前、`PLG-22` の文書の走査を script にするか。
- 実物の Plugin での `PLG-21`（`TASK-745`）、依存監査（`TASK-668`・`TASK-680`）、キャッシュの条件。
- この Issue（#5420）がマージで閉じても、上の未達は解消しない。残りの追跡先は親 #5414。

### 判定の欄（人が記入）

| 項目 | 判定 |
| --- | --- |
| 検査の手順 | 未記入 |
| 結果 | 未記入 |
| P3 の `tests/` の扱い | 未記入 |

## 追記 2026-12-24 状態を持たない検査の例外（#5715）

上の各節は記録した時点のもので、書き換えない。判定は書かない（判定は人が行う）。

- 利用者の決定（Issue #5715 の 2026-12-24 のコメント）: 鍵の一覧を保持するファイル 1 つとその試験で使う `Mutex`・`AtomicU64` の 2 種類だけを、
  `plg_21_plugin_sources_have_no_persistent_state` の例外にする。ほかのファイル・ほかの語には広げない。
- 当て方: `crates/core/tests/plugin_stateless.rs` の `ALLOWED` に、`crates/` からの相対パスと語の組を 4 つ置く（`plugin-oidc/src/jwks/cache.rs` と
  `plugin-oidc/src/jwks/cache/tests.rs`）。完全一致で、ワイルドカードは無い。
- 代償: この 2 ファイルの中で同じ型の余計な状態が増えても、この検査では見つけられない。
- 試験: `plg_21_state_exception_is_limited_to_path_and_word`（合成の例で、別のパス・別の語は数える）と
  `plg_21_state_exception_is_still_used`（実木で使われない例外が残ると落ちる）。
- 例外の 2 ファイルでは、`static`（寿命の `'static` を除く）も 0 件とする（同じ試験が確かめる）。
- 結線の前に決めること（`PLG-21`・`PLG-31`）: 先頭の取得の future が破棄されると待つ側が全て失敗し、30 秒は取得しない。
  待つ側へ取得を引き継ぐか、取得を要求の寿命から切り離すことを契約に書くか。動きは変えていない。
- キャッシュの分離・期限・取り直しの試験は `plugin-oidc/src/jwks/cache/tests.rs`〔モック〕。`PLG-21` は検討中のまま。
