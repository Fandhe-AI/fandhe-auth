# TASK-717 追記: 版を上げる手順（2026-12-25）

`task-717-versioning.md` の「追記: 版を上げる手順」の本文。

根拠は spec の `D-2026-12-25-4` の (3)(j)・(4)(h)(i)。当てるのは最初の公開までの、意図した破壊的変更の PR だけで、上げてよいのは base の版から（(4)(h) の記録者の読み）`0.0.x` の最後の数字 1 つ（自動のランの PR も同じ）。ほかの PR と最初の公開の後は `D-2026-12-17-4` の (3)(b) のまま。

次の 2 点は利用者の決定（`D-2026-12-25-5` の (3)(c)）: 版を上げるのは差分検査（`api-diff`）が落ちる PR だけにする。差分検査の結果を、対象のコミットつきで PR に残す。

以下の手順の細部（コミットを head・base の sha で示すこと、記録を書く場所と流す時点、意図した項目だけが出ることの確かめ、`CHANGELOG.md` との突き合わせ、流し直しの条件、並行の PR の扱いなど）は Claude の案で、決定ではない。意図した項目だけが出ることの確かめは、利用者の確かめが `D-2026-12-25-5` の (5)(e) に残り、改めるまで従う。（→ 2026-12-26: 版を上げる前の差分検査に意図した項目だけが出ることを確かめるのは、利用者の決定になった。(5)(e) の前半への答えで、残りの、版を上げた PR を人がレビューするかと、公開版ができた後の比較の相手は未決のまま。2026-12-26 の一括の答え「推奨で」で、個々の問いへの答えではない。`D-2026-12-26-1` の (3)(m)。上の文は記録した時点のもので、書き換えない）

1. 先に `git fetch origin main` をして `main` を取り込む（取り込み前に比べると、`main` で増えた項目が削除に見える）。版を上げる前に `API_BASELINE_REV=origin/main make api-diff` を流す。この出力は件数・lint 名・署名の変化で、項目名が足りないので、`cargo semver-checks -p <crate> --baseline-rev <base の sha> --release-type minor` も流す。`plugin-oidc` は `api-diff` の対象外なので、`-p fandhe-auth-plugin-oidc` で個別に流す。意図した項目だけが出ることと、流した時点の head と base の sha を PR 本文に記録する。「落ちる」は `cargo-semver-checks` が破壊的と判定する場合で、`scripts/check-api-diff.sh` の終了コード 1（`make` の表示は `Error 1`）を指す。`cargo-public-api` の署名の変化だけの終了コード 3 は当たらない。自己試験の異常も 1 になるので、出力の判定の行で確かめる。道具が見つけない破壊的変更もある。`api-diff` が落ちる項目が無ければ、版は上げない。
2. 版を直す。変えるのは `fandhe-auth-*` の版だけで、外部の依存の更新は含めない。
    - ルートの `Cargo.toml` の `[workspace.package] version`。
    - crate 間の固定 `=0.0.x`（`crates/*/Cargo.toml` と `crates/trial-deps/fuzz/Cargo.toml`。自分自身への dev-dependency を含む）。
    - `Cargo.lock` と `crates/trial-deps/fuzz/Cargo.lock`。
    - `crates/db-tests/src/suite/plugin.rs` の版の定数 `CORE_VERSION`（ずれは `tests/plugin_contract` の試験が落とす。`TASK-718` 3/10 で足した行）。
    - `crates/core/plugin-contract-versions.md` の表の末尾に新しい版の行を足す（無いと `make test` が失敗する。既にある行は書き換えない）。
    - ほかに現在の版を書いている所が無いかは `git grep -nF '<旧い版>'` で確かめる。`docs/records/` と `CHANGELOG.md` の過去の記述は書き換えない。
3. この PR の差分で、この変更について `CHANGELOG.md` に「**破壊的変更**: … 移行: …」を足す（(3)(j)）。手順 1・5 の結果に出た各項目が、この記述のどれかに対応することを突き合わせる。対応しない項目があれば、記述を足すか、その変更を直す。
4. 件名に `!` か、本文に `BREAKING CHANGE:` を付ける。
5. 版を上げた後に `API_BASELINE_REV=origin/main make api-diff` と `make test`・`make lint` を流す。上げた crate の `api-diff` は走る検査が 0 件で通り、互換を示さない。ローカルでは `cargo-public-api` の署名の変化で終了コード 3 になりうるので、人が確かめる。版を上げた後に `crates/` か `Cargo.toml` の差分を変えたら（`main` の取り込みを含む）、`cargo semver-checks -p <crate> --baseline-rev <base の sha> --release-type minor` を流し直し、記録と sha を更新する（この形は版を上げた状態でも項目が出る）。
6. 並行の PR が先に同じ版へ上げてマージされたら、base と版が同じになる（文面が同じ変更は衝突せずに取り込まれる）。`main` を取り込み、版が base と同じ状態で 1 を流し、新しい base の版から 1 つ上げて 2〜5 をやり直す。対応表は取り込んだ行を残し、新しい版の行を末尾に足す。
7. マージの前に `main` の版を見て、この PR と同じ版になっていたら、6 のとおり取り込んで上げ直す。

防御への影響: 版を上げた PR では `api-diff` が破壊的変更を通し、その合格は互換を示さない。差分検査が見つけない破壊的変更では版を上げないので、`LIB-8` の字句（破壊的変更は major の版上げを伴う）との差が残る（`D-2026-12-25-5` の (4)(c)）。最初の公開までの扱いで、`LIB-8` を満たした記録ではない。

限界: この repo は枝を最新にすることを必須にしていないので、2 つの PR が同じ版へ上げると、後の PR は古い base の検査の結果のまま、衝突せずにマージされうる。手順 7 は人や Agent の確かめで、確かめからマージまでの間に `main` が進むことは防げない。
