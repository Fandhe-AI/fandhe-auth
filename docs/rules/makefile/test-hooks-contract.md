# `test-hooks` の契約（`.claude/rules/makefile.md` の「ターゲットの契約」の表から移した原文）

移し元: `.claude/rules/makefile.md` の「ターゲットの契約」の表の `test-hooks` の行の 3 列目（context 予算）。要約・言い換えはしていない。

一時 git リポジトリで検証し作業ツリーを変更しない。依存は bash + git が基本で、part 7（crate-deps）と part 12（lib-deps）と part 22（db-deps）と part 21（non-exhaustive。clippy も要る）だけ cargo、part 13（ci-timing）と part 15（pr-base-check）と part 37（scheduled-liveness。#7724）だけ jq が要り（part 7 の crate-deps の試験と part 12・13・15・21・22・37 は、無ければローカルは TAP の `# SKIP`、CI では失敗。part 12 と part 22 の作業場所は repo の `target/` の下）、part 16（ci-needs）は script 本体が bash・awk・sort・comm・uniq・grep・cut・head・tr・wc・od・dirname・basename を使う（試験の準備は sed・cp・ln・chmod 等も使う）（part 16 に skip の経路は無く、道具が無ければ script が 2 を返す）。CI の `test-hooks` ジョブと同一

2026-12-23 追記（TASK-792 1/6。上の文は記録した時点のもので、書き換えない）: part 36（sign-deps）も cargo が要る（結線の試験を除く。無ければローカルは TAP の `# SKIP`、CI では失敗。作業場所は repo の `target/` の下）。

2026-12-24 追記（TASK-739 8/10）: part 38（plugin-sdk）も cargo が要る。前提の扱いと作業場所は part 36 と同じ。

2026-12-25 追記（#7811）: part 31 の後始末の試験 2 件（閉じた出力先・`bash -x`）は python3 を要し、無ければ CI では失敗、手元では SKIP。

2026-12-25 追記（#7760）: part 15 には、`pr-base-check` に加えて、`main` が赤いときの知らせの issue に担当者を付ける処理（`scripts/assign-main-red-issue.sh`。#7744）の試験もある。同じく jq が要り、無ければローカルは TAP の `# SKIP`、CI では失敗。

2026-12-25 追記（TASK-791 3/4）: part 39（pid-exits）は、`check.sh` への結線の試験を除き、tomllib を持つ python3（3.11 以上）が要る。無ければ CI では失敗、手元では skip する。cargo は要らない。

2026-12-31 追記（#8313）: part 40（ci-test-group）は jq が要る。無ければローカルは TAP の `# SKIP`、CI では失敗。

2027-01-01 追記（TASK-779 6/8）: part 41（provider-api）は tomllib を持つ python3（3.11 以上）が要る。無ければ CI では失敗、手元では skip する。cargo と jq は要らない（偽の cargo を使う）。
