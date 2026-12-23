# 台帳と監査の保存先の確かめ用の構成

`TASK-27` の第一の候補（業務の DB と別の PostgreSQL・追記だけの主体・同期の複製）を手元で確かめるための定義（`ORST-2`）。
試験用で、本番の構成の案ではない。名前・ポートは仮称で、人の確認待ち。
確認の手順・期待・記録は、[docs/records](../../docs/records/) の `TASK-27` の記録が正。

## 使い方

Docker・Docker Compose v2 以降・openssl が要る。リポジトリのどこからでも呼べる。

```bash
dev/ledger-store/check-append-only.sh   # 確認 1（起動・確かめ・片付けまで）
```

- パスワードは実行のたびに生成し、環境と compose の secrets にだけ置く。終了時にボリュームごと消す。
- project 名は実行ごとに固有。公開は主の `127.0.0.1` だけで、ポートは `FANDHE_AUTH_LEDGER_PG_PORT`（既定 55442）。
- 終了コードは 0 = 期待どおり、1 = 期待に反する結果、2 = 判定不能・環境の失敗・誤用。
- 成功は手元の観測で、spec の確定ではない（`ACPT-7`）。CI では流さない。

## 構成

| ファイル | 内容 |
| --- | --- |
| `compose.yaml` | `primary`（`L`）・`standby1`（`S1`）・`standby2`（`S2`）。`dev/postgres` と project・ポート・ボリューム・資格情報を分ける |
| `primary/init.sh` | TLS・`pg_hba.conf`・主体・試験用の表・同期の指定（`ANY 1 (s1, s2)`） |
| `standby/start.sh` | 初回の `pg_basebackup` と起動。`PGDATA` があれば作り直さない |

## 後の段で使い回すとき

- 4 つのパスワードの環境変数（`compose.yaml` の `secrets:`）を与えて `up -d --wait` する。1 つでも未設定なら起動に失敗する。
- `COMPOSE_PROJECT_NAME` とポートを固有にし、`--env-file /dev/null` を付けて、終了時に `down --volumes` で消す。
- `docker compose config` と `docker inspect` の出力は記録に貼らない。
