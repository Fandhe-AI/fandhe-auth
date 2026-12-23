"""通し番号の採番の試験（ORST-3）の負荷と集計。check-seq-append.sh から呼ぶ。

枠の決まりは docs/records/task-27-seq-append.md が正。親（起動・停止・観測・集計）と、
--child の子（1 インスタンス分の追記）の 2 役を持つ。
出力は件数・時間・SQLSTATE・型名だけで、接続先・パスワード・libpq の文は出さない。
終了コード: 0 = 期待どおり、1 = 期待に反する結果、2 = 判定不能・環境の失敗（1 と重なれば 2）。
"""

import argparse
import bisect
import logging
import os
import platform
import select
import signal
import subprocess
import sys
import threading
import time

try:
    import psycopg
except ImportError:
    psycopg = None

CONNECTIONS = 16
PER_INSTANCE = 5000
TOTAL = 2 * PER_INSTANCE
KILL_AFTER = PER_INSTANCE // 2
CONTROL_PER_INSTANCE = 1000
RESET_APPENDS = 100
LIMIT = 5.0
OBSERVE_EVERY = 0.1
DRAIN_LIMIT = 60.0
RUN_LIMIT = 600.0
RECORDED_AT_MS = 1767225600000
LEDGER_VAR = "FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD"
ADMIN_VAR = "FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD"

APPEND = (
    "WITH n AS (UPDATE store.seq_counter SET last_seq = last_seq + 1"
    " WHERE ledger_id = %s AND last_seq < 9223372036854775807 RETURNING last_seq)"
    " INSERT INTO store.seq_records (seq, event_id, payload, recorded_at)"
    " SELECT last_seq, %s, %s, %s FROM n RETURNING seq"
)
# 対照: 読んでから別の文で書く採番。
CONTROL_READ = "SELECT coalesce(max(seq), 0) + 1 FROM store.ctl_records"
CONTROL_WRITE = "INSERT INTO store.ctl_records (seq, event_id, payload, recorded_at) VALUES (%s, %s, %s, %s)"
LEDGER_ID = "ledger"


def now():
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def check_driver():
    version = tuple(int(x) for x in psycopg.__version__.split(".")[:2]) if psycopg else None
    if version is None or version < (3, 2):
        print("psycopg 3.2 or later is required (it is not installed automatically)", file=sys.stderr)
        return False
    return True


def error_name(exc):
    state = getattr(exc, "sqlstate", None)
    if state:
        return state
    if psycopg and isinstance(exc, psycopg.OperationalError):
        return "connection"
    return type(exc).__name__


def connect(port, user, var, app):
    return psycopg.connect(
        host="127.0.0.1",
        port=port,
        user=user,
        password=os.environ[var],
        dbname="postgres",
        sslmode="require",
        connect_timeout=10,
        application_name=app,
        autocommit=True,
    )


# 集計（DB に触れない）。


def duplicate_seqs(rows):
    """rows: (event_id, seq, ...)。2 回以上現れる番号の件数。"""
    seen, dup = set(), set()
    for row in rows:
        (dup if row[1] in seen else seen).add(row[1])
    return len(dup)


def connection_order_violations(responses):
    """responses: (instance, worker, sent, received, seq)。同じ接続で番号が前以下になった件数。"""
    last, count = {}, 0
    for instance, worker, _, _, seq in sorted(responses, key=lambda r: r[3]):
        key = (instance, worker)
        if key in last and seq <= last[key]:
            count += 1
        last[key] = seq
    return count


def real_time_violations(responses):
    """送信より前に応答済みだった番号の最大値以下が返った件数。"""
    ordered = sorted(responses, key=lambda r: r[3])
    times, peaks, peak = [], [], 0
    for r in ordered:
        peak = max(peak, r[4])
        times.append(r[3])
        peaks.append(peak)
    count = 0
    for r in ordered:
        i = bisect.bisect_left(times, r[2])
        if i and r[4] <= peaks[i - 1]:
            count += 1
    return count


def compare(before, after):
    """(書き換わり, 消失)。行は (event_id, ...)。before の行が after に同じ形で残るかを見る。"""
    final = {row[0]: tuple(row) for row in after}
    changed = sum(1 for row in before if row[0] in final and final[row[0]] != tuple(row))
    missing = sum(1 for row in before if row[0] not in final)
    return changed, missing


def gap_count(rows):
    seqs = {row[1] for row in rows}
    return max(seqs) - len(seqs) if seqs else 0


def late_insert_count(seen_count, below_count):
    """前回の総数より、前回の最大の番号以下の件数が増えた分。"""
    return max(0, below_count - seen_count)


def count_is_unexplained(records, failed, lost):
    """件数の過不足が、失敗・0 行の追記と消えた記録で説明できないか。"""
    short = TOTAL - records
    return not 0 <= short <= failed + lost


def self_test():
    rows = [("a", 1, "p"), ("b", 2, "p"), ("c", 3, "p")]
    good = [("A", 0, 0.0, 1.0, 1), ("A", 0, 2.0, 3.0, 2), ("B", 0, 0.5, 3.5, 3)]
    checks = [
        ("duplicate none", duplicate_seqs(rows), 0),
        ("duplicate", duplicate_seqs(rows + [("d", 3, "p")]), 1),
        ("connection order ok", connection_order_violations(good), 0),
        ("connection order", connection_order_violations(good + [("A", 0, 4.0, 5.0, 2)]), 1),
        ("real time ok", real_time_violations(good), 0),
        ("real time", real_time_violations(good + [("B", 1, 4.0, 5.0, 2)]), 1),
        ("compare same", compare(rows, rows), (0, 0)),
        ("compare changed", compare(rows, [("a", 1, "x")] + rows[1:]), (1, 0)),
        ("compare missing", compare(rows, rows[1:]), (0, 1)),
        ("gap none", gap_count(rows), 0),
        ("gap", gap_count([("a", 1), ("c", 3)]), 1),
        ("late insert none", late_insert_count(2, 2), 0),
        ("late insert", late_insert_count(2, 3), 1),
        ("count full", count_is_unexplained(TOTAL, 0, 0), False),
        ("count short explained", count_is_unexplained(TOTAL - 2, 1, 1), False),
        ("count short unexplained", count_is_unexplained(TOTAL - 2, 1, 0), True),
        ("count surplus", count_is_unexplained(TOTAL + 1, 1, 1), True),
    ]
    failed = [name for name, got, want in checks if got != want]
    print(f"self-test: checks={len(checks)} failed={len(failed)} {','.join(failed)}".rstrip())
    return 1 if failed else 0


# 子（1 インスタンス分の追記）。


class Child:
    """親の指示（go・hold・more N・end）を標準入力で受け、送信と応答を 1 行ずつバッファなしで書く。"""

    def __init__(self, args):
        self.args = args
        self.fd = os.open(args.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self.cond = threading.Condition()
        self.remaining = args.count
        self.ended = False
        self.hold = False
        self.seq = 0

    def write(self, *fields):
        os.write(self.fd, (" ".join(str(f) for f in fields) + "\n").encode())

    def take(self):
        with self.cond:
            while True:
                if self.hold:
                    self.hold = False
                    kind = "hold"
                elif self.remaining > 0:
                    self.remaining -= 1
                    kind = "append"
                elif self.ended:
                    return None, None
                else:
                    self.cond.wait()
                    continue
                self.seq += 1
                return kind, f"{self.args.instance}-{self.seq}"

    def append(self, conn, event_id):
        payload = "payload-" + event_id
        if self.args.op == "statement":
            row = conn.execute(APPEND, (LEDGER_ID, event_id, payload, RECORDED_AT_MS)).fetchone()
            return None if row is None else row[0]
        seq = conn.execute(CONTROL_READ).fetchone()[0]
        conn.execute(CONTROL_WRITE, (seq, event_id, payload, RECORDED_AT_MS))
        return seq

    def work(self, worker, conn):
        while True:
            kind, event_id = self.take()
            if kind is None:
                return
            try:
                if kind == "hold":
                    conn.execute("BEGIN")
                self.write("S", event_id, worker, now())
                seq = self.append(conn, event_id)
                if kind == "hold":
                    # commit せずにロックを持ったまま、親の SIGKILL を待つ。
                    self.write("H", event_id, worker, now())
                    threading.Event().wait()
                if seq is None:
                    self.write("Z", event_id, worker, now())
                else:
                    self.write("R", event_id, worker, now(), seq)
            except Exception as exc:  # noqa: BLE001
                self.write("E", event_id, worker, now(), error_name(exc))
                if conn.broken or conn.closed:
                    return

    def run(self):
        conns = []
        for _ in range(CONNECTIONS):
            conn = connect(self.args.port, "ledger_appender", LEDGER_VAR, "seq-" + self.args.instance)
            sync = conn.execute("SHOW synchronous_commit").fetchone()[0]
            tls = conn.execute("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()[0]
            if sync != "on" or not tls:
                print("fail not-synchronous-or-not-tls", flush=True)
                return 2
            conns.append(conn)
        print("ready", flush=True)
        if sys.stdin.readline().strip() != "go":
            return 2
        threads = [threading.Thread(target=self.work, args=(i, c), daemon=True) for i, c in enumerate(conns)]
        for t in threads:
            t.start()
        threading.Thread(target=self.commands, daemon=True).start()
        for t in threads:
            t.join()
        return 0

    def commands(self):
        for line in sys.stdin:
            words = line.split()
            with self.cond:
                if words == ["hold"]:
                    self.hold = True
                elif words == ["end"]:
                    self.ended = True
                elif len(words) == 2 and words[0] == "more":
                    self.remaining += int(words[1])
                self.cond.notify_all()
            if words == ["end"]:
                return
        # end の前に親が消えたら残らない。
        os._exit(2)


def child_main(args):
    try:
        code = Child(args).run()
    except Exception as exc:  # noqa: BLE001
        print(f"fail {error_name(exc)}", flush=True)
        code = 2
    sys.stdout.flush()
    os._exit(code)


# 親。


class ToolError(RuntimeError):
    """道具が投げる固定文の失敗。接続先を含まないので文をそのまま出せる。"""


class Report:
    def __init__(self, path):
        self.log = open(path, "a", encoding="utf-8")
        self.unexpected = 0
        self.indeterminate = 0

    def out(self, line):
        print(line, flush=True)
        print(line, file=self.log, flush=True)

    def expect_zero(self, label, count):
        self.out(f"check: {label}={count}")
        if count:
            self.unexpected += count
            self.out(f"UNEXPECTED: {label}={count}")

    def unknown(self, line):
        self.indeterminate += 1
        self.out("INDETERMINATE: " + line)


class Instance:
    def __init__(self, args, name, op, count):
        self.name = name
        self.path = os.path.join(args.work, name + ".log")
        with open(self.path, "w", encoding="utf-8"):
            pass
        env = {k: v for k, v in os.environ.items() if not k.startswith("FANDHE_AUTH_LEDGER_PG_") or k == LEDGER_VAR}
        command = [sys.executable, "-B", os.path.abspath(__file__), "--child", "--instance", name]
        command += ["--op", op, "--count", str(count), "--port", str(args.port), "--log", self.path]
        with open(os.path.join(args.work, name + ".err"), "w", encoding="utf-8") as err:
            self.proc = subprocess.Popen(
                command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True
            )
        self.offset = 0
        self.tail = b""
        self.records = []

    def ready(self):
        if not select.select([self.proc.stdout], [], [], 60)[0]:
            raise ToolError(f"instance {self.name} did not become ready")
        line = self.proc.stdout.readline().strip()
        if line != "ready":
            raise ToolError(f"instance {self.name}: {line or 'exited before ready'}")

    def send(self, line):
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            raise ToolError(f"instance {self.name} is gone") from None

    def read(self):
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read()
        self.offset += len(data)
        lines = (self.tail + data).split(b"\n")
        self.tail = lines.pop()
        self.records.extend(line.decode().split() for line in lines)

    def count(self, kind):
        return sum(1 for r in self.records if r[0] == kind)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


class Run:
    def __init__(self, args, report, instances):
        self.args = args
        self.report = report
        self.instances = instances
        self.admin = connect(args.port, "postgres", ADMIN_VAR, "seq-admin")
        self.seen = (0, 0)
        self.observed_at = 0.0
        self.observations = 0
        self.late_inserts = 0

    def one(self, sql, params=None):
        return self.admin.execute(sql, params).fetchone()

    def rows(self, table="seq_records"):
        return self.admin.execute(
            f"SELECT event_id, seq, payload, recorded_at FROM store.{table}"  # table は道具の固定値
        ).fetchall()

    def observe(self):
        """既に見えた最大の番号以下に、後から記録が増えないかを見る。"""
        if now() - self.observed_at < OBSERVE_EVERY:
            return
        self.observed_at = now()
        peak, total = self.seen
        below, count, top = self.one(
            "SELECT count(*) FILTER (WHERE seq <= %s), count(*), coalesce(max(seq), 0) FROM store.seq_records",
            (peak,),
        )
        self.late_inserts += late_insert_count(total, below)
        self.seen = (top, count)
        self.observations += 1

    def tick(self, observe=True):
        for instance in self.instances:
            instance.read()
        if observe:
            self.observe()
        time.sleep(0.002)

    def wait_until(self, done, limit, what, observe=True):
        end = now() + limit
        while not done():
            if now() > end:
                raise ToolError(f"{what} not reached within {limit:.0f}s")
            self.tick(observe)

    def start(self):
        for instance in self.instances:
            instance.ready()
        for instance in self.instances:
            instance.send("go")
        return now()

    def finish(self, instances, observe=True):
        self.wait_until(
            lambda: all(i.proc.poll() is not None for i in instances), RUN_LIMIT, "instances exit", observe
        )
        for instance in instances:
            instance.read()
            if instance.proc.returncode != 0:
                self.report.unknown(f"instance {instance.name} exit={instance.proc.returncode}")

    # 追記の記録から (instance, worker, sent, received, seq) を作る。
    def responses(self):
        out, sent = [], {}
        for instance in self.instances:
            for r in instance.records:
                if r[0] == "S":
                    sent[r[1]] = float(r[3])
                elif r[0] == "R":
                    out.append((instance.name, int(r[2]), sent[r[1]], float(r[3]), int(r[4]), r[1]))
        return out, sent

    def kill(self, a, b):
        """B を SIGKILL で止め、停止の時点の状態を返す。"""
        self.wait_until(lambda: b.count("R") >= KILL_AFTER, RUN_LIMIT, "kill threshold")
        held = None
        if self.args.mode == "kill-open":
            b.send("hold")
            self.wait_until(lambda: b.count("H") == 1, DRAIN_LIMIT, "held append")
            held = next(r[1] for r in b.records if r[0] == "H")
            waiting = (
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE application_name = 'seq-A' AND wait_event_type = 'Lock'"
            )
            self.wait_until(lambda: self.one(waiting)[0] > 0, LIMIT - 1, "survivor waiting on the lock", False)
            self.report.out(f"kill-open: survivor-connections-waiting={self.one(waiting)[0]}")
        b.proc.send_signal(signal.SIGKILL)
        killed_at = now()
        b.proc.wait()
        snapshot = self.rows()
        b.read()
        if b.proc.returncode != -signal.SIGKILL:
            self.report.unknown(f"instance B did not end by SIGKILL: exit={b.proc.returncode}")
        answered = {r[1] for r in b.records if r[0] in ("R", "Z", "E")}
        pending = [r[1] for r in b.records if r[0] == "S" and r[1] not in answered]
        if not pending:
            self.report.unknown("instance B had no append waiting for a response at the stop")
        backends = "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'seq-B'"
        self.wait_until(lambda: self.one(backends)[0] == 0, DRAIN_LIMIT, "B database connections closed")
        self.report.out(f"stop: B database connections gone after={now() - killed_at:.3f}s")
        recorded = self.one("SELECT count(*) FROM store.seq_records WHERE event_id LIKE 'B-%'")[0]
        a.send(f"more {PER_INSTANCE - recorded}")
        self.report.out(
            f"stop: B responses={b.count('R')} B recorded={recorded} A additional={PER_INSTANCE - recorded}"
        )
        return killed_at, snapshot, pending, held

    def failures(self):
        """誤りと 0 行を判定に数え、その合計を返す（接続の失敗は判定不能で、合計に入れない）。"""
        errors, zero, broken = {}, 0, 0
        for instance in self.instances:
            for r in instance.records:
                if r[0] == "Z":
                    zero += 1
                elif r[0] == "E":
                    if r[4] in ("connection", "53300"):
                        broken += 1
                    else:
                        errors[r[4]] = errors.get(r[4], 0) + 1
        if broken:
            self.report.unknown(f"connection failures or exhaustion={broken}")
        self.report.out("errors: " + (",".join(f"{k}:{v}" for k, v in sorted(errors.items())) or "0"))
        self.report.expect_zero("failed-appends", sum(errors.values()))
        self.report.expect_zero("zero-row-appends", zero)
        return sum(errors.values()) + zero

    def refused(self, label, sql):
        with connect(self.args.port, "ledger_appender", LEDGER_VAR, "seq-probe") as conn:
            try:
                conn.execute(sql)
                state = "00000"
            except psycopg.Error as exc:
                state = error_name(exc)
        self.report.out(f"probe: {label} sqlstate={state}")
        if state == "00000":
            self.report.expect_zero(f"{label}-accepted", 1)
        elif state != "42501":
            self.report.unknown(f"probe {label}: sqlstate={state}")

    def harness(self):
        a, b = self.instances
        started = self.start()
        killed_at, snapshot, pending, held = None, None, [], None
        if self.args.mode == "none":
            b.send("end")
        else:
            killed_at, snapshot, pending, held = self.kill(a, b)
        a.send("end")
        self.finish([a] if killed_at else [a, b])
        elapsed = now() - started
        self.observed_at = 0.0
        self.observe()

        responses, sent = self.responses()
        first_five = [r[:5] for r in responses]
        final = self.rows()
        by_id = {row[0]: row for row in final}
        last_seq = self.one("SELECT last_seq FROM store.seq_counter")[0]
        top = max((row[1] for row in final), default=0)

        self.report.out(f"total: records={len(final)} responses={len(responses)} last_seq={last_seq} max_seq={top}")
        spans = []
        for name in ("A", "B"):
            times = [t for event_id, t in sent.items() if event_id.startswith(name + "-")]
            spans.append((min(times, default=0.0), max(times, default=0.0)))
        overlap = min(s[1] for s in spans) - max(s[0] for s in spans)
        self.report.out(f"overlap of A and B send windows={overlap:.3f}s")
        if overlap <= 0:
            self.report.unknown("A and B did not append at the same time")

        failed = self.failures()
        self.report.expect_zero("duplicate-seq", duplicate_seqs(final))
        self.report.expect_zero("order-violations-same-connection", connection_order_violations(first_five))
        self.report.expect_zero("order-violations-real-time", real_time_violations(first_five))
        self.report.out(f"observations={self.observations}")
        self.report.expect_zero("late-inserts-below-seen-max", self.late_inserts)
        self.report.expect_zero("last_seq-differs-from-max", int(last_seq != top))
        acked = [(r[5], r[4], "payload-" + r[5], RECORDED_AT_MS) for r in responses]
        changed, missing = compare(acked, final)
        self.report.expect_zero("responded-changed", changed)
        self.report.expect_zero("responded-missing", missing)
        if snapshot is not None:
            changed, missing = compare(snapshot, final)
            self.report.out(f"snapshot-at-stop: records={len(snapshot)}")
            self.report.expect_zero("snapshot-changed", changed)
            self.report.expect_zero("snapshot-missing", missing)
        lost = {row[0] for row in acked + (snapshot or []) if row[0] not in by_id}
        if count_is_unexplained(len(final), failed, len(lost)):
            self.report.unknown(f"records={len(final)} expected={TOTAL}")
        slow = sum(1 for r in responses if r[3] - r[2] > LIMIT)
        self.report.expect_zero(f"appends-over-{LIMIT:.0f}s", slow)
        if killed_at is None:
            self.report.out(f"longest: {max((r[3] - r[2] for r in responses), default=0):.3f}s")
        else:
            before = [r[3] - r[2] for r in responses if r[0] == "A" and r[3] < killed_at]
            after = [r[3] - r[2] for r in responses if r[0] == "A" and r[3] >= killed_at]
            self.report.out(
                f"longest survivor wait: before-stop={max(before, default=0):.3f}s "
                f"after-stop={max(after, default=0):.3f}s"
            )
            if not any(r[0] == "A" and r[2] >= killed_at for r in responses):
                self.report.unknown("no survivor append was sent after the stop")
            found = sum(1 for i in pending if i in by_id)
            self.report.out(f"fact: B pending-at-stop={len(pending)} recorded={found} not-recorded={len(pending) - found}")
        if held is not None:
            self.report.expect_zero("uncommitted-record-present", int(held in by_id))
        self.refused("update-records", "UPDATE store.seq_records SET payload = 'changed'")
        self.refused("delete-records", "DELETE FROM store.seq_records")
        self.report.expect_zero("records-differ-after-probe", sum(compare(final, self.rows())))
        self.report.out(f"fact: gaps={gap_count(final)}")
        self.report.out(f"fact: elapsed={elapsed:.1f}s appends-per-second={len(responses) / elapsed:.0f}")

    def control(self):
        a, b = self.instances
        self.start()
        for instance in (a, b):
            instance.send("end")
        self.finish([a, b], observe=False)
        self.failures()
        records = self.rows("ctl_records")
        duplicates = duplicate_seqs(records)
        self.report.out(f"control read-then-write: records={len(records)} duplicate-seq={duplicates}")
        if len(records) != 2 * CONTROL_PER_INSTANCE or not duplicates:
            self.report.unknown("control: duplicate detection was not demonstrated")

        first, second = sorted(row[0] for row in records)[:2]
        self.admin.execute("UPDATE store.ctl_records SET payload = 'changed' WHERE event_id = %s", (first,))
        self.admin.execute("DELETE FROM store.ctl_records WHERE event_id = %s", (second,))
        changed, missing = compare(records, self.rows("ctl_records"))
        self.report.out(f"control compare: changed={changed} missing={missing}")
        if (changed, missing) != (1, 1):
            self.report.unknown("control: comparison did not count one change and one loss")

        with connect(self.args.port, "ledger_appender", LEDGER_VAR, "seq-probe") as conn:
            for i in range(RESET_APPENDS):
                conn.execute(APPEND, (LEDGER_ID, f"R-{i}", "payload", RECORDED_AT_MS))
            try:
                cur = conn.execute("UPDATE store.seq_counter SET last_seq = 0 WHERE ledger_id = %s", (LEDGER_ID,))
                state, updated = "00000", cur.rowcount
            except psycopg.Error as exc:
                state, updated = error_name(exc), 0
            conn.execute(APPEND, (LEDGER_ID, "R-after", "payload", RECORDED_AT_MS))
        self.report.out(f"fact: reset last_seq by ledger_appender sqlstate={state} rows={updated}")
        self.report.out(f"fact: duplicate-seq after reset and one append={duplicate_seqs(self.rows())}")


def parent_main(args):
    report = Report(args.report)
    instances = []

    def interrupted(*_):
        raise ToolError("interrupted by a signal")

    def expired(*_):
        raise ToolError(f"run exceeded {RUN_LIMIT:.0f}s")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGALRM, expired)
    try:
        # statement_timeout は同期の複製の待ちに効かないので、親の側で全体を打ち切る。
        signal.alarm(int(RUN_LIMIT))
        report.out(
            f"env: python={platform.python_version()} psycopg={psycopg.__version__} libpq={psycopg.pq.version()}"
        )
        op, count = ("read-write", CONTROL_PER_INSTANCE) if args.mode == "control" else ("statement", PER_INSTANCE)
        for name in ("A", "B"):
            instances.append(Instance(args, name, op, count))
        run = Run(args, report, instances)
        if args.mode == "control":
            run.control()
        else:
            run.harness()
    except ToolError as exc:
        report.unknown(f"run aborted: {exc}")
    except Exception as exc:  # noqa: BLE001
        # libpq の文はアドレスを含みうるので、型名と SQLSTATE だけを出す。
        report.unknown(f"run aborted: {type(exc).__name__} sqlstate={getattr(exc, 'sqlstate', None)}")
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        for instance in instances:
            instance.stop()
    report.out(f"load: unexpected={report.unexpected} indeterminate={report.indeterminate}")
    return 2 if report.indeterminate else 1 if report.unexpected else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:] == ["--check"]:
        return 0 if check_driver() else 2
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--mode", choices=["none", "kill", "kill-open", "control"])
    parser.add_argument("--work")
    parser.add_argument("--report")
    parser.add_argument("--instance", choices=["A", "B"])
    parser.add_argument("--op", choices=["statement", "read-write"])
    parser.add_argument("--count", type=int)
    parser.add_argument("--log")
    args = parser.parse_args()
    if not check_driver():
        return 2
    # 接続先を含みうる警告の出力を止める。
    logging.disable(logging.CRITICAL)
    if args.child:
        return child_main(args)
    return parent_main(args)


if __name__ == "__main__":
    sys.exit(main())
