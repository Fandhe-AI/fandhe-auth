"""確認 2（複製の 1 つの停止）の負荷と集計。check-standby-stop.sh から呼ぶ。

期待・数え方は docs/records/ の TASK-27 の記録が正。出力は件数・時間・SQLSTATE・型名だけで、
接続先・パスワード・libpq の文は出さない。
終了コード: 0 = 期待どおり、1 = 期待に反する結果、2 = 判定不能・環境の失敗（1 と重なれば 2）。
"""

import argparse
import asyncio
import logging
import os
import platform
import sys
import time

try:
    import psycopg
except ImportError:
    psycopg = None

INTERVAL = 0.1
LIMIT = 5.0
POOL = 60
APPEND_POOL = POOL
BEFORE = 300
DURING = 900
AFTER = 300
CATCHUP_LIMIT = 300.0
RECORDED_AT_MS = 1767225600000
PHASES = ("before", "during", "after")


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
    if isinstance(exc, psycopg.OperationalError):
        return "connection"
    return type(exc).__name__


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

    def bad(self, line, count=1):
        self.unexpected += count
        self.out("UNEXPECTED: " + line)

    def unknown(self, line, count=1):
        self.indeterminate += count
        self.out("INDETERMINATE: " + line)


class Stats:
    def __init__(self):
        self.planned = 0
        self.ok = 0
        self.timeout = 0
        self.errors = {}
        self.no_conn = 0
        self.exhausted = 0
        self.lagging = 0
        self.not_found = 0
        self.longest = 0.0

    def line(self):
        errors = ",".join(f"{k}:{v}" for k, v in sorted(self.errors.items())) or "0"
        return (
            f"planned={self.planned} ok={self.ok} timeout={self.timeout} errors={errors} "
            f"too-many-connections={self.exhausted} no-free-connection={self.no_conn} "
            f"longest={self.longest:.3f}s"
        )


class Conn:
    def __init__(self, raw):
        self.raw = raw
        self.warned = False
        raw.add_notice_handler(self._notice)

    def _notice(self, diag):
        if diag.severity_nonlocalized == "WARNING":
            self.warned = True


class Run:
    def __init__(self, args, report):
        self.args = args
        self.report = report
        self.standbys = {}
        for spec in args.standby:
            name, service, container = spec.split("=")
            self.standbys[name] = (service, container)
        self.target = args.target
        self.ips = {}
        self.pools = {}
        self.reads = ["primary", *self.standbys]
        self.stats = {}
        self.run_id = f"run-{os.getpid()}"
        self.seq = 0
        self.succeeded = []
        self.timed_out_ids = []
        self.latest = None
        self.stop_at = None
        self.recovered = False
        self.straddle = 0
        self.skipped = 0
        self.tasks = set()
        self.abandoned = set()
        self.max_send_delay = 0.0
        self.replication = []
        self.monitoring = True
        self.admin = None
        self.network = None

    async def docker(self, *args):
        proc = await asyncio.create_subprocess_exec(
            "docker", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
        out, _ = await proc.communicate()
        return proc.returncode, out.decode().strip()

    async def inspect(self, name, fmt):
        rc, out = await self.docker("inspect", "-f", fmt, self.standbys[name][1])
        if rc != 0:
            raise ToolError("docker inspect failed")
        return out

    async def address(self, name):
        ip = await self.inspect(name, "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
        if not ip:
            raise ToolError("container has no address")
        return ip

    async def connect(self, target, role="ledger_appender", var="FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD"):
        primary = target == "primary"
        raw = await psycopg.AsyncConnection.connect(
            host="127.0.0.1" if primary else self.ips[target],
            port=self.args.port if primary else 5432,
            user=role,
            password=os.environ[var],
            dbname="postgres",
            sslmode="require",
            connect_timeout=10,
            autocommit=True,
        )
        return Conn(raw)

    async def open_pool(self, key, target, size):
        queue = asyncio.Queue()
        for start in range(0, size, 10):
            batch = [self.connect(target) for _ in range(min(10, size - start))]
            for conn in await asyncio.gather(*batch):
                queue.put_nowait(conn)
        self.pools[key] = queue

    async def setup(self):
        for name in self.standbys:
            self.ips[name] = await self.address(name)
        # 停止の時点と命令の開始の間に待ちを入れないよう、先に取る。
        self.network = await self.inspect(
            self.target, "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}"
        )
        await self.open_pool("append", "primary", APPEND_POOL)
        for target in self.reads:
            await self.open_pool("read:" + target, target, POOL)
        self.admin = await self.connect("primary", "postgres", "FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD")
        pool = self.pools["append"]
        for _ in range(pool.qsize()):
            conn = pool.get_nowait()
            row = await (await conn.raw.execute("SHOW synchronous_commit")).fetchone()
            pool.put_nowait(conn)
            if row[0] != "on":
                raise ToolError("synchronous_commit is not on")
        seed = self.next_id()
        conn = pool.get_nowait()
        await self.insert(conn.raw, seed)
        pool.put_nowait(conn)
        if conn.warned:
            raise ToolError("seed append was not clean")
        self.succeeded.append(seed)
        self.latest = seed

    def next_id(self):
        self.seq += 1
        return f"{self.run_id}-{self.seq}"

    async def insert(self, raw, event_id):
        await raw.execute(
            "INSERT INTO store.ledger_records (event_id, payload, recorded_at) VALUES (%s, %s, %s)",
            (event_id, "payload-" + event_id, RECORDED_AT_MS),
        )

    async def select(self, raw, event_id):
        cur = await raw.execute("SELECT 1 FROM store.ledger_records WHERE event_id = %s", (event_id,))
        return await cur.fetchone() is not None

    def stat(self, phase, stream):
        return self.stats.setdefault((phase, stream), Stats())

    def dead(self, stream):
        """止めた複製で、まだ戻していない読み取り先か。"""
        return stream == "read:" + self.target and self.stop_at is not None and not self.recovered

    async def request(self, stream, phase, sent, conn, event_id):
        """1 件を流して分類する。phase が None の読み取りは数えない。"""
        conn.warned = False
        if stream == "append":
            work = self.insert(conn.raw, event_id)
        else:
            work = self.select(conn.raw, event_id)
        task = asyncio.ensure_future(work)
        start = time.monotonic()
        done, _ = await asyncio.wait({task}, timeout=LIMIT)
        error = None
        found = None
        late = not done
        if late and self.dead(stream):
            # 応答が返らない相手なので、待たずに接続を捨てる。
            self.abandoned.add((task, conn))
            conn = None
        else:
            if late:
                try:
                    await conn.raw.cancel_safe(timeout=LIMIT)
                except Exception as exc:  # noqa: BLE001
                    self.report.unknown(f"cancel failed on {stream}: {error_name(exc)}")
            try:
                found = await task
            except Exception as exc:  # noqa: BLE001
                error = error_name(exc)
        elapsed = time.monotonic() - start
        if conn is not None and not (conn.raw.broken or conn.raw.closed):
            self.pools[stream].put_nowait(conn)
        late = late or elapsed > LIMIT
        ok = not late and error is None and not (stream == "append" and conn and conn.warned)
        if stream == "append":
            if ok:
                self.succeeded.append(event_id)
                self.latest = event_id
            elif late or (error is None and conn and conn.warned):
                self.timed_out_ids.append(event_id)
        if phase is None:
            self.skipped += 1
            return
        if stream == "read:" + self.target and phase == "before" and not ok:
            if self.stop_at is not None and sent < self.stop_at < start + elapsed:
                self.straddle += 1
                return
        s = self.stat(phase, stream)
        s.longest = max(s.longest, elapsed)
        if error == "53300":
            s.exhausted += 1
        elif late or (error is None and not ok):
            s.timeout += 1
        elif error is not None:
            s.errors[error] = s.errors.get(error, 0) + 1
        else:
            s.ok += 1
            if found is False:
                if stream == "read:primary":
                    s.not_found += 1
                else:
                    s.lagging += 1

    def send(self, stream, phase):
        counted = not (phase == "during" and stream == "read:" + self.target)
        if not counted:
            phase = None
        if phase is not None:
            self.stat(phase, stream).planned += 1
        try:
            conn = self.pools[stream].get_nowait()
        except asyncio.QueueEmpty:
            if phase is None:
                self.skipped += 1
            else:
                self.stat(phase, stream).no_conn += 1
            return
        event_id = self.next_id() if stream == "append" else self.latest
        task = asyncio.create_task(self.request(stream, phase, time.monotonic(), conn, event_id))
        self.tasks.add(task)

    async def stream(self, ticks, phase_of, on_tick=None):
        start = time.monotonic()
        for tick in range(ticks):
            due = start + tick * INTERVAL
            await asyncio.sleep(max(0.0, due - time.monotonic()))
            if on_tick:
                on_tick(tick)
            self.max_send_delay = max(self.max_send_delay, time.monotonic() - due)
            phase = phase_of(tick)
            self.send("append", phase)
            for target in self.reads:
                self.send("read:" + target, phase)

    async def drain(self):
        while self.tasks:
            tasks, self.tasks = self.tasks, set()
            await asyncio.gather(*tasks)

    async def replication_rows(self):
        cur = await self.admin.raw.execute(
            "SELECT application_name, state, sync_state,"
            " pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn),"
            " coalesce(extract(epoch FROM replay_lag), 0) FROM pg_stat_replication"
        )
        return {r[0]: (r[1], r[2], float(r[3] or 0), float(r[4])) for r in await cur.fetchall()}

    async def monitor(self):
        while self.monitoring:
            sent = time.monotonic()
            self.replication.append((sent, await self.replication_rows()))
            await asyncio.sleep(max(0.0, sent + 1.0 - time.monotonic()))

    async def operate(self):
        """止める操作を流し、実際に起きたことを確かめる。"""
        how = self.args.how
        service, container = self.standbys[self.target]
        if how == "stop":
            rc, _ = await self.docker("stop", "-t", "60", container)
        elif how == "kill":
            rc, _ = await self.docker("kill", "-s", "KILL", container)
        else:
            rc, _ = await self.docker("network", "disconnect", self.network, container)
        took = time.monotonic() - self.stop_at
        if how == "disconnect":
            state = await self.inspect(self.target, "{{.State.Running}} {{len .NetworkSettings.Networks}}")
            expected = "true 0"
        else:
            await self.docker("wait", container)
            state = await self.inspect(self.target, "{{.State.Running}} {{.State.ExitCode}}")
            expected = "false 0" if how == "stop" else "false 137"
        signal = await self.inspect(self.target, "{{.Config.StopSignal}}")
        self.report.out(
            f"operation: {how} {service} rc={rc} returned-after={took:.3f}s state='{state}' stop-signal={signal}"
        )
        if rc != 0 or state != expected:
            self.report.unknown(f"operation: expected state '{expected}'")

    async def restore(self):
        service, container = self.standbys[self.target]
        if self.args.how == "disconnect":
            rc, _ = await self.docker("network", "connect", "--alias", service, self.network, container)
        else:
            rc, _ = await self.docker("start", container)
        if rc != 0:
            raise ToolError("could not restore the standby")

    async def catch_up(self, names, label, sync=None):
        row = await (await self.admin.raw.execute("SELECT pg_current_wal_lsn()::text")).fetchone()
        start = time.monotonic()
        while time.monotonic() - start < CATCHUP_LIMIT:
            cur = await self.admin.raw.execute(
                "SELECT application_name FROM pg_stat_replication WHERE state = 'streaming'"
                " AND replay_lsn >= %s::pg_lsn AND (%s::text IS NULL OR sync_state = %s::text)",
                (row[0], sync, sync),
            )
            ready = {r[0] for r in await cur.fetchall()}
            if set(names) <= ready:
                self.report.out(f"catch-up: {label} {','.join(names)} after={time.monotonic() - start:.1f}s")
                return list(names)
            await asyncio.sleep(1)
        behind = sorted(set(names) - ready)
        self.report.unknown(f"catch-up: {label} {','.join(behind)} not caught up within {CATCHUP_LIMIT:.0f}s")
        return [n for n in names if n in ready]

    async def read_back(self, targets, label):
        for target in targets:
            conn = await self.connect(target)
            cur = await conn.raw.execute(
                "SELECT event_id FROM store.ledger_records WHERE event_id LIKE %s", (self.run_id + "-%",)
            )
            present = {r[0] for r in await cur.fetchall()}
            await conn.raw.close()
            missing = sum(1 for i in self.succeeded if i not in present)
            line = f"read-back: {label} {target} succeeded-appends={len(self.succeeded)} missing={missing}"
            if self.timed_out_ids:
                found = sum(1 for i in self.timed_out_ids if i in present)
                line += (
                    f" timed-out-appends={len(self.timed_out_ids)} found={found}"
                    f" not-found={len(self.timed_out_ids) - found}"
                )
            self.report.out(line)
            if missing:
                self.report.bad(f"read-back {label} {target}: missing={missing}", missing)

    async def execute(self):
        await self.setup()
        self.report.out(
            f"env: python={platform.python_version()} psycopg={psycopg.__version__} libpq={psycopg.pq.version()}"
        )
        monitor = asyncio.create_task(self.monitor())
        operation = []

        def on_tick(tick):
            if tick == BEFORE:
                self.stop_at = time.monotonic()
                operation.append(asyncio.create_task(self.operate()))

        await self.stream(BEFORE + DURING, lambda t: "before" if t < BEFORE else "during", on_tick)
        stop_end = time.monotonic()
        await operation[0]
        await self.drain()
        self.monitoring = False
        await monitor
        self.report_replication(stop_end)

        others = [n for n in self.standbys if n != self.target]
        if others:
            ready = await self.catch_up(others, "standby-still-down")
            await self.read_back(ready, "standby-still-down")

        await self.restore()
        # 戻した複製は、アドレスが変わりうるので取り直す。
        self.ips[self.target] = await self.address(self.target)
        sync = "sync" if self.args.config == "T1" else "quorum"
        ready = await self.catch_up(list(self.standbys), "restored", sync)
        await self.read_back(["primary", *ready], "restored")

        # 戻した複製への接続は開き直す（古い接続は使わない）。
        await self.open_pool("read:" + self.target, self.target, POOL)
        self.recovered = True
        await self.stream(AFTER, lambda t: "after")
        await self.drain()
        ready = await self.catch_up(list(self.standbys), "final", sync)
        await self.read_back(["primary", *ready], "final")
        self.summarize()

    def report_replication(self, stop_end):
        gone = None
        for sent, rows in self.replication:
            if sent >= self.stop_at and self.target not in rows:
                gone = sent - self.stop_at
                break
        if gone is None:
            self.report.unknown(f"replication: {self.target} row did not disappear while stopped")
        else:
            self.report.out(f"replication: {self.target} row disappeared after={gone:.1f}s (1s sampling)")
        for name in self.standbys:
            if name == self.target:
                continue
            for phase, low, high in (("before", 0.0, self.stop_at), ("during", self.stop_at, stop_end)):
                rows = [r[name] for t, r in self.replication if low <= t < high and name in r]
                samples = sum(1 for t, _ in self.replication if low <= t < high)
                if rows:
                    self.report.out(
                        f"replication: {name} {phase} samples={len(rows)}/{samples} "
                        f"sync_state={','.join(sorted({r[1] for r in rows}))} "
                        f"max-replay-diff={max(r[2] for r in rows):.0f}B "
                        f"max-replay-lag={max(r[3] for r in rows):.3f}s"
                    )
                if len(rows) != samples:
                    self.report.unknown(f"replication: {name} row missing {phase}")

    def summarize(self):
        streams = ["append", *("read:" + t for t in self.reads)]
        for phase in PHASES:
            for stream in streams:
                s = self.stats.get((phase, stream))
                if s is None:
                    continue
                extra = ""
                if stream == "read:primary":
                    extra = f" not-found={s.not_found}"
                elif stream != "append":
                    extra = f" not-yet-visible={s.lagging}"
                self.report.out(f"{phase}: {stream} {s.line()}{extra}")
                failed = s.timeout + sum(s.errors.values())
                if failed:
                    self.report.bad(f"{phase} {stream}: failed={failed}", failed)
                if s.not_found:
                    self.report.bad(f"{phase} {stream}: not-found={s.not_found}", s.not_found)
                if s.exhausted or s.no_conn:
                    self.report.unknown(
                        f"{phase} {stream}: too-many-connections={s.exhausted} no-free-connection={s.no_conn}",
                        s.exhausted + s.no_conn,
                    )
        self.report.out(f"straddling reads to the stopped standby={self.straddle}")
        self.report.out(f"uncounted reads to the stopped standby={self.skipped}")
        self.report.out(f"max send delay={self.max_send_delay:.3f}s")


async def main(args, report):
    run = Run(args, report)
    try:
        await run.execute()
    except ToolError as exc:
        report.unknown(f"run aborted: {exc}")
    except Exception as exc:  # noqa: BLE001
        # libpq の文はアドレスを含みうるので、型名と SQLSTATE だけを出す。
        report.unknown(f"run aborted: {type(exc).__name__} sqlstate={getattr(exc, 'sqlstate', None)}")
    report.out(
        f"load: unexpected={report.unexpected} indeterminate={report.indeterminate}"
    )
    code = 2 if report.indeterminate else 1 if report.unexpected else 0
    # 捨てた接続の待ちは終わらないので、後始末を待たずに終える。
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if check_driver() else 2)
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", choices=["T1", "T2"], required=True)
    parser.add_argument("--target", choices=["s1", "s2"], required=True)
    parser.add_argument("--how", choices=["stop", "kill", "disconnect"], required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--standby", action="append", required=True)
    if not check_driver():
        sys.exit(2)
    # 接続先を含みうる警告の出力を止める。
    logging.disable(logging.CRITICAL)
    arguments = parser.parse_args()
    asyncio.run(main(arguments, Report(arguments.log)))
