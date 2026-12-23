# 台帳と監査の保存先の確かめ用の構成

`TASK-27` の第一の候補（業務の DB と別の PostgreSQL・追記だけの主体・同期の複製）を手元で確かめるための定義（`ORST-2`）。
試験用で、本番の構成の案ではない。名前・ポートは仮称で、人の確認待ち。
確認の手順・期待・記録は、[docs/records](../../docs/records/) の `TASK-27` の記録が正。

## 使い方

Docker・Docker Compose v2 以降・openssl が要る。リポジトリのどこからでも呼べる。
確認 2 は加えて Linux の Docker Engine（ホストからコンテナの IP へ直接つなぐ）と、Python 3・psycopg 3.2 以上が要る。
通し番号の採番の試験の枠（`ORST-3`）も Python 3・psycopg 3.2 以上が要る。
psycopg はこの repo の宣言済みの依存ではなく、道具は自動で導入しない（手元の前提に加えることは人の確認待ち）。
確認 3・4 は `dev/postgres` の定義を別の project で起動し、業務の DB（`B`）にする。

```bash
dev/ledger-store/check-append-only.sh   # 確認 1（起動・確かめ・片付けまで）
dev/ledger-store/check-standby-stop.sh T1 s1 stop   # 確認 2 を 1 回分（T1|T2  s1|s2  stop|kill|disconnect）
dev/ledger-store/check-db-restore.sh data-only      # 確認 3 を 1 回分（data-only|recreate）
dev/ledger-store/check-credentials.sh               # 確認 4 を 1 回分（資格情報の置き場所と認証の拒否）
dev/ledger-store/check-seq-append.sh kill           # 採番の試験の枠を 1 回分（none|kill|kill-open|control）
```

- パスワードは実行のたびに生成し、環境と compose の secrets にだけ置く。終了時にボリュームごと消す。
  複製用のパスワードは、複製のコンテナ内の passfile にも置かれる（コンテナごと消す）。
  例外は確認 4: 対照のため、作業ディレクトリ（`mktemp -d`）のファイルに値と照合子を書き（使用後に消す）、主のコンテナ内に passfile と平文入りの `postgresql.auto.conf` を作る（コンテナごと消す）。
- project 名は実行ごとに固有。公開は主の `127.0.0.1` だけで、ポートは `FANDHE_AUTH_LEDGER_PG_PORT`（既定 55442）。
  確認 3・4 の `B` も `127.0.0.1` だけで、ポートは `FANDHE_AUTH_LEDGER_BIZ_PG_PORT`（既定 55443）。
- 終了コードは 0 = 期待どおり、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。1 と 2 が重なれば 2。
- 確認 2 の `T1` は、停止の間の追記が同期待ちで時間切れになる予想で、終了コード 1 は記録する結果になりうる。1 回は約 4 分。
- 成功は手元の観測で、spec の確定ではない（`ACPT-7`）。CI では流さない。

## 構成

| ファイル | 内容 |
| --- | --- |
| `compose.yaml` | `primary`（`L`）・`standby1`（`S1`）・`standby2`（`S2`）。`dev/postgres` と project・ポート・ボリューム・資格情報を分ける |
| `primary/init.sh` | TLS・`pg_hba.conf`・主体・試験用の表・同期の指定（`ANY 1 (s1, s2)`） |
| `lib.sh` | 確認の道具の共通部分（起動・片付け・露出の検査・追記と比較の補助） |
| `check-standby-stop.sh`・`standby_stop_load.py` | 確認 2 の入口と、負荷・停止の操作・集計 |
| `check-db-restore.sh` | 確認 3 の入口。`B` の起動、バックアップと復元、`L` の前後の比較 |
| `check-credentials.sh` | 確認 4 の入口。値の照合、認証の拒否、引数の標本、バックアップの成果物 |
| `check-seq-append.sh`・`seq_append_load.py` | 採番の試験の枠（`ORST-3`）の入口と、2 つのインスタンスの追記・停止・集計。決まりは `docs/records/task-27-seq-append.md` |
| `standby/start.sh` | 初回の `pg_basebackup` と起動。`PGDATA` があれば作り直さない |

## 後の段で使い回すとき

- 4 つのパスワードの環境変数（`compose.yaml` の `secrets:`）を与えて `up -d --wait` する。1 つでも未設定なら起動に失敗する。
- `COMPOSE_PROJECT_NAME` とポートを固有にし、`--env-file /dev/null` を付けて、終了時に `down --volumes` で消す。
- `docker compose config` と `docker inspect` の出力は記録に貼らない。
