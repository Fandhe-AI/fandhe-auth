# spec の構成と正本・読み替え

`.claude/rules/spec-reference.md` から原文のまま移した部分（「構成と正本」節・「読み替え」節）。「上の」「下の」などの位置の表現は、元の `spec-reference.md` の節の順序（取得 → 構成と正本 → 読み替え → ID と出典 → コード・PR での引き方 → 他所有者の値 → 確定と検討中 → spec を直したいとき → 現在のフェーズとタスクの調べ方）で読む。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。

## 構成と正本

| 場所 | 中身 |
| --- | --- |
| `docs/spec/04-behavior/` | ビヘイビア定義。**唯一の正（SSOT）**。`README.md` に ID 規約・Conditional Go の条件（CG2-1〜CG2-5。旧 CG-1〜13 は旧構成の条件として保全されている。`CG2-5` が引く 03-poc のファイル名は残し、読み替えの注を付けた。`D-2026-12-06-9` の (3)(f)） |
| `docs/spec/05-tasks.md` | `TASK-N`（担当・前提タスク・成果物） |
| `docs/spec/06-roadmap.md` | マイルストーン `MS-N`・着手判定・追記の履歴 |
| `docs/spec/01-brainstorm.md` | 決定 `D-`・仮定 `A-`・未決 `Q-` |
| `docs/spec/02-poc-plan.md`・`03-poc/` | PoC 計画と結果（PoC-1〜18、QP-1〜5。PoC-15〜18 は新しい構成の分） |
| `docs/spec/migration/library-boundary-map.md` | 各ビヘイビアの本体／Plugin／組込み先の分類と移管先（`D-2026-10-30-1`）。「2026-12-03 の線引き」の節が行の置き場の正（`D-2026-12-03-20`。読み方は `./library-boundary.md`） |
| `docs/spec/spec.md` | `04-behavior/` から `/generate-spec` で自動生成する形。生成の道具が無いのは伺いの問いの文（main の前提）で、断定しない。利用者は、道具ができるまで spec repo の変更の PR ごとに `spec.md` の該当箇所を手で追随して照合する形を選んだ（`D-2026-12-06-9` の (3)(g)。生成し直しは道具を用意したときに改めて伺う）。この repo の `docs/spec` は編集しない |

- 仕様の変更はまず `04-behavior/` を直し、`05-tasks.md` と `spec.md` を後から追随させる（04-behavior/README.md 冒頭、05-tasks.md の方針）。
- 新しい構成で足したファイル: `library-boundary.md`（LIB）・`host-ports.md`（HOST）・`plugin-contract.md`（PLG）・`identity-link.md`（IDLK）・
  `auth-methods.md`（AMTH）・`ui-safety.md`（UISF）。本体の境界の読み方は `./library-boundary.md`。
- 追跡の正は `05-tasks.md` の `TASK-N` と `06-roadmap.md` の MS（`D-2026-10-28-4`）。
- 引くときは原文を開いて確かめる。要約や記憶から値を書かない。

## 読み替え（`D-2026-10-29-1`）

- 利用者の決定は repo 名だけ: 実装 repo は `fandhe-auth`、spec repo は `fandhe-auth-spec`。
- 次は書き手の読み（06-roadmap.md の 2026-10-29 追記（19））:
  - 「`fandhe-auth-backend` の workspace／repo」→「`fandhe-auth` repo の workspace」
  - 「`fandhe-auth-backend`（のハンドラ・認証サービス等）」→「`fandhe-backend` の上に作る認証サーバー側の crate」
- 2026-10-30 の読み替え（`A-2026-10-30-12`。〔提案〕）: 本文の「`fandhe-auth` が〜を返す・拒否する・記録する」は「本体の判定が決め、組込み先が受付から返す・記録を実行する」と読む。
  「認証サーバー」は「組込み先の認証の実行」、「`fandhe-auth-backend` の DB」は「組込み先のストレージ実装」、`fandhe-auth-backend` のハンドラは組込み先のハンドラと読む
  （`screen-invite-recovery.md` の適用範囲）。読み替えで意味が変わる項目は原文を確かめる。
- crate `fandhe-auth-backend`（`crates/backend`）の名前は、利用者の回答として `D-2026-10-29-2` に記録済み（`D-2026-11-06-6`）。上の読み替えは名前の記録とは別で、
  crate の役割は段階 2 の任意の接続部品（段階は〔提案〕。`LIB-14`・`A-2026-10-30-9`。`./coding-rust.md`）。2026-11-13 の利用者の決定（`unsafe` 禁止など）は spec に記録が無い。
- 記録した時点の文は書き換えず、日付付きの追記と読み替えの注記を足す運用（04-behavior/README.md）。
