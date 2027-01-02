# TASK-538 loopback の http で `__Host-` の `state` の Cookie が使えるかの記録（#1988。2026-12-31）

`CSRF-49`・`OCL-49`（どちらも検討中）の材料。結果は〔仮想〕（http の loopback、試験用の受付）で、https・実機・Safari には言えない。
`client` の開始・照合のコードはブラウザで動いていない。扱いの採否・値の確定・判定は人が行う（`ACPT-7`・`ACPT-8`）。
試験があることを、満たしたことと読まない（`CG-2`）。

## 結果

流せたのは Firefox だけで、**Chrome と Safari は未実施**。受け入れ条件の「ブラウザごとの結果」は満たせていない。
（→ 2027-01-02: Chrome も流した。下の「Chrome の結果（2027-01-02）」を見る。下の表の Chrome の欄は 2026-12-31 の時点のもの。Safari は未実施のままで、
受け入れ条件の「ブラウザごとの結果」が揃ったとは書かない。満たしたかの判定は人が行う。）

| host の形（`host_kind`） | origin | Firefox 158 | Chrome | Safari |
| --- | --- | --- | --- | --- |
| `localhost` | `http://localhost:<port>` | 保存・送信 10/10、消去 10/10、対照 0/10 | 未実施 | 未実施 |
| `ipv4_literal` | `http://127.0.0.1:<port>` | 保存・送信 10/10、消去 10/10、対照 0/10 | 未実施 | 未実施 |
| `sub_localhost` | `http://rp.localhost:<port>` | 保存・送信 10/10、消去 10/10、対照 0/10 | 未実施 | 未実施 |
| `ipv6_literal` | `http://[::1]:<port>` | 保存・送信 10/10、消去 10/10、対照 0/10 | 未実施 | 未実施 |

4 つの記録はすべて `invalid_runs: 0`・`completed: true`・`not_sent: 0`・`remaining_after_clear: 0`・`control_sent: 0` で、終了コード 0。

- 「保存・送信」は、発行の後の要求に主の Cookie が正しい値で付いた回。「消去」は、そのうち消去の行の後の要求に付かなかった回。
- 「対照」は、`__Host-` の名前で `Path=/probe` にした Cookie が `/probe` の要求に付いた回。
- 主の Cookie の属性は client の対照表の `Lax` の行のまま（`Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`）。

### 未実施の理由

- Chrome: ホストの `chromedriver`（snap の `chromium.chromedriver`）が `--version` の段で `cannot track application process` を出して
  起動しない。利用者の systemd の user manager にも接続できなかった（`Connection refused`。起動しない原因との関係は未確認）。
  環境の復旧、`sudo`、`--no-sandbox` などの検証を緩める指定は試していない。
  （→ 2027-01-02: 上は 2026-12-31 の時点のもの。ホストの計算機を再起動した後は起動し、Chrome の 4 つの host の形を流した。
  起動しなかった原因は調べていない。）
- Safari・実機: ハーネスの `Browser` に変種が無い。確かめる手順は `ACPT-9` と `docs/real-device/preparation.md`。

## 版・コード・コマンド・環境

| 対象 | 版 | 照合 |
| --- | --- | --- |
| Firefox | 158.0.1 | ローカルに残っていたイメージ `fandhe-auth-e2e-ff:1987` の中の版を確かめた。**配布物の照合はこの作業ではしていない** |
| geckodriver | 0.37.1 | 同上 |
| Rust | rustc 1.100.0（コンテナの中） | 同上 |

コードはコミット `bf24efb03640a79854a95358eb2c07caf5baf000`（作業ツリーを読み取り専用で渡した）。host の形ごとに 1 回ずつ流した。
計測の後に、無効の条件を 1 つ足した（1 回目に無く、消去の後に付いた回）。足した後のコードでは流し直していない。
今回の 4 つの結果は `not_sent: 0` で、どれもこの条件に当たらない。
末尾の `<kind>` は表の `host_kind`。

```bash
cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test firefox_state_cookie_loopback \
  state_cookie_loopback_<kind>_firefox -- --ignored --test-threads=1 --show-output
```

- 使い捨てのコンテナ: `--init --rm`、CPU 3、メモリ 8 GiB、共有メモリ 2 GiB、root でない利用者、作業ツリーは読み取り専用、
  ポートの公開なし、`--privileged`・追加の権限・`--security-opt` なし。ネットワークは Docker の既定（crate の取得）。
- 足した環境変数は、出力先を分けるための `CARGO_HOME`・`CARGO_TARGET_DIR` だけ（`/tmp` の外）。
- `firefox --version` で `Sandbox: CanCreateUserNamespace() clone() failure: EPERM` が出た。検証を外す引数・pref・feature は足していない。
- ホスト: Linux 7.0.0-48-generic、10 コア。ほかの作業が同時に動いていた。
- 計測は 2026-12-31 20:17〜20:21 UTC、壊し方の確認は 20:20〜20:24 UTC。イメージの ID は `eee02127b21d`（手元で作ったもの）。
- load average（1 分）は、計測の直前と途中で約 49〜65、壊し方の確認の直後で約 98。
- `make e2e-firefox` の全体は流していない。

## Chrome の結果（2027-01-02）

ホストの計算機を再起動した後、`chromedriver --version` が終了コード 0 で返るようになったので流した〔仮想〕。

| host の形（`host_kind`） | 保存・送信 | 消去 | 対照 | 終了コード |
| --- | --- | --- | --- | --- |
| `localhost` | 10/10 | 10/10 | 0/10 | 0 |
| `ipv4_literal` | 10/10 | 10/10 | 0/10 | 0 |
| `sub_localhost` | 10/10 | 10/10 | 0/10 | 0 |
| `ipv6_literal` | 10/10 | 10/10 | 0/10 | 0 |

- 4 つの記録はすべて `invalid_runs: 0`・`completed: true`・`not_sent: 0`・`remaining_after_clear: 0`・`control_sent: 0`。
- 版: Chromium 159.0.8154.112（snap）、ChromeDriver 159.0.8154.112、rustc 1.100.0。Linux 7.0.0-56-generic、10 コア。
- Chromium と ChromeDriver はホストに入っているもので、配布物の照合はしていない。足した環境変数は無い。
- コードはコミット `5cbed3fc8`（無効の条件を足した後の形）。host の形ごとに 1 回、ホストで直接流した。検証を緩める引数は足していない。
- 計測は 04:54〜04:55 UTC、load average（1 分）は約 8。`make e2e-chrome` の全体は流していない。
- 下の「測り方が変化を拾うかの確認」は Firefox だけで、Chrome では流していない。
- Safari・実機・https は未実施のまま。

```bash
cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test chrome_state_cookie_loopback \
  state_cookie_loopback_<kind>_chrome -- --ignored --test-threads=1 --show-output
```

## 測り方が変化を拾うかの確認

コードの写しに変更を 1 つずつ当て、Firefox の `localhost` で流した（10 回ずつ。上の結果には数えない）。

| 当てた変更 | 出た値 | 終了コード |
| --- | --- | --- |
| 主の `Set-Cookie` を外す | `stored_and_sent: 0`・`not_sent: 10` | 0 |
| 消去の行を外す | `cleared: 0`・`remaining_after_clear: 10` | 0 |
| 対照を `Path=/` にする | `control_sent: 10` | 0 |
| 消去の前に `/probe` をもう 1 回開く | `invalid_runs: 10`（`cleared`・`remaining_after_clear` の値は消去の後を指さなくなる） | 101 |

3 行目から、同じ受付で `Path=/` の `__Host-` の Cookie は付き、`Path=/probe` のものは付かない。

## 以前の記録との関係（今回の結果とは別）

- `docs/records/t538-same-site-results.md`（別の目的の試験）: Chromium 159 は `http://localhost` で `__Host-fandhe-state-…` を保存・送信し、
  消去を送った戻りでは消えた。同じ記録の Firefox の実行は `invalid_runs` が 0 でなく、結果に使わないとされている。
- spec の PoC（`03-poc/passkey-vertical/README.md` の発見事項 6。`ACPT-9`）: Chrome・Firefox が `http://localhost` の
  `Secure`＋`__Host-` を保存して送った。Safari は未確認。
- 〔資料〕[WebKit の Bug 218980](https://bugs.webkit.org/show_bug.cgi?id=218980)（loopback を信頼できる URL として扱う件。2026-12-31 に閲覧）は
  `NEW`。コメントに、localhost で `Secure` の Cookie が受け付けられないという報告がある。`__Host-` への言及は無い。

## 使えない場合の扱いの材料

どれを採るかは人が決める。推奨は書かない。

| 案 | 要ること・代償 | 触れる行 |
| --- | --- | --- |
| 開発でも https にする（手元の TLS の前置） | ローカル CA と証明書の用意。OS の信頼への追加は人が行う | 要求は変わらない。`ACPT-9`、`docs/real-device/preparation.md` |
| 使えると記録したブラウザ・host だけを開発の対象にし、説明に書く | 対象外のブラウザは http の開発で確かめられない | 要求は変わらない |
| 使えない host の形だけを開発の構成から外す | 該当する host を使う開発の設定を直す | `OCL-53` の host の読みとの照合が要る |
| 開発の構成だけ Cookie の名前・属性を変える | 本番と違う Cookie で動く。緩めた設定が本番へ混ざる経路を防ぐ仕組みが要る | **`CSRF-49` の (a) と `DPOL-30`〜`32` に反する向き**。採るなら利用者の決定と spec の変更が先 |

あわせて、`client` の `redirect_uri` は今 `https` だけを受ける（`crates/client/src/authorization_start.rs` の `is_redirect_uri`）。
ブラウザが Cookie を受けても、http の loopback のコールバックは今の公開の口では使えない。

## 限界

- 属性を弱めた対照（`Secure` なし・接頭辞なし）を置いていないため、Cookie が付かない結果が出たときに `Secure` と `__Host-` の
  どちらが原因かは切り分けられない。
- 必ず付くはずの対照も無いため、`not_sent` だけが出た結果は、ブラウザが Cookie を全く保存しない場合と区別できない。
  全ての回が `not_sent` でも試験は終了コード 0 になる。終了コードを「使える」と読まない。
- 試験はブラウザの起動を合わせて 3 回まで黙って試し直す。起動の失敗があったかは出力に出ないので分からない。
- loopback でない http は測っていない。
- 版・配布の形が変われば結果も変わりうる。
- コンテナの中の Firefox と、利用者の手元の Firefox が同じ挙動とは確かめていない。

## 残り

| 項目 | 状態 | 追跡先 |
| --- | --- | --- |
| Chrome の 4 つの host の形（`make e2e-chrome` の `chrome_state_cookie_loopback`） | 未実施 | #1988（専用の issue は無い） |
| Safari・実機・https の `state` の Cookie | 未実施 | #1988（下の注） |
| 属性を弱めた対照を足すか | 人の判断（未記入） | #1988 |
| 上の表の扱いの案の採否 | 人の判断（未記入） | #1988 |

（→ 2027-01-02: 1 行目の Chrome の 4 つの host の形は流して、上の節に記録した。）

追跡先を #1988 とするのは Claude の案で、#1988 を閉じる場合は先に残りを別の issue へ移す。

注: spec の `TASK-199` は Safari の `http://localhost` を `TASK-206` で扱うと書くが、`TASK-206` は移管済みで、issue の #2254 も閉じている。
`TASK-76`（#4590。Safari・実機の手順の実施）と `TASK-77`（#4518。`ACPT-9`）は、どちらも対象の列挙に `CSRF-49`・`state` の Cookie が無い
（Claude の読み）。この項目をどの TASK が受けるかは未決で、人が決める。
