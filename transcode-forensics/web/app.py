"""转码队列卡住取证服务。

场景：两个样例转码工作进程持续更新各自的“任务号 / 已转帧数”现场。
值班员在网页上预先暂停/恢复任意进程，设置停顿上限和两路采集延时，
然后发起一轮取证采集。

采集规则（与需求逐条对应）：
1. 一次只采一轮：全局轮次锁，进行中的轮次未结束前拒绝新轮次。
2. 从本轮第一条暂停指令发出的时刻 t0 开始计时（停顿上限覆盖整个轮次）。
3. 仅采用“读取瞬间两个进程都处于停稳状态”时读到的任务号和已转帧数；
   任一读取瞬间进程在运行（例如超时后现场已被恢复），读数作废。
4. 超时即失败：到达停顿上限立刻判失败并进入恢复流程，不等待仍在 sleep
   的慢采集线程返回，迟到结果直接丢弃。
5. 采集中任一路“轮次开始时在场的原进程”退出（原 PID 消失/僵尸，或 pid
   文件被看护改写为同名替代进程的新 PID），立即判本轮失败、点名退出路并
   撤下全部读数；轮次线程以 20ms 粒度轮询身份，绝不 join 慢采集线程。
6. 退出即恢复：失败后立刻对“本轮亲手暂停且原 PID 未变、仍处于 stopped”
   的存活进程发 SIGCONT，不等慢采集返回、不等看护重启；本轮前就暂停且仍
   存活的进程保持暂停；退出路的替代进程是全新进程，照常转码，不发信号。
7. 轮末恢复完成、轮次锁释放后即可发起新一轮；每轮采集结果只写入本轮私有
   字典并带 round_id 代际标记，上一轮迟到线程的读数不可能进入新一轮。
"""
from __future__ import annotations

import errno
import json
import os
import signal
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from flask import Flask, jsonify, render_template, request

DATA_DIR = os.environ.get("FORENSICS_DATA_DIR", "/data")
WORKER_NAMES = os.environ.get("WORKER_NAMES", "worker1 worker2").split()
# 停顿上限与采集延时的页面可填范围（秒），防止误填超长等待
MIN_PAUSE_LIMIT = 0.5
MAX_PAUSE_LIMIT = 120.0
MAX_COLLECT_DELAY = 60.0

app = Flask(__name__)


# --------------------------------------------------------------------------- #
# 进程与状态文件操作
# --------------------------------------------------------------------------- #
def _pid_file(name: str) -> str:
    return os.path.join(DATA_DIR, f"{name}.pid")


def _state_file(name: str) -> str:
    return os.path.join(DATA_DIR, f"{name}.json")


def read_pid(name: str) -> Optional[int]:
    try:
        with open(_pid_file(name), "r") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def process_state(pid: Optional[int]) -> str:
    """返回 running / stopped / exited。

    stopped 以 /proc/<pid>/stat 的第三个字段 T（停止/tracing 暂停）为准；
    僵尸进程（Z）对取证而言等同于已退出。
    """
    if pid is None:
        return "exited"
    try:
        with open(f"/proc/{pid}/stat", "r") as fh:
            stat = fh.read()
    except FileNotFoundError:
        return "exited"
    except OSError:
        return "exited"
    # comm 字段含括号且可能含空格，取最后一个 ')' 之后的部分
    rest = stat[stat.rfind(")") + 2:].split()
    flag = rest[0]
    if flag == "T":
        return "stopped"
    if flag == "Z":
        return "exited"
    return "running"


def send_signal(name: str, sig: int) -> None:
    pid = read_pid(name)
    if pid is None:
        raise ProcessLookupError(f"{name} 的 pid 文件缺失")
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        raise
    except PermissionError as exc:
        raise PermissionError(f"无权向 {name}(pid={pid}) 发信号: {exc}") from exc
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            raise ProcessLookupError(str(exc)) from exc
        raise


def read_worker_state(name: str) -> Optional[dict[str, Any]]:
    try:
        with open(_state_file(name), "r") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    pid = read_pid(name)
    data["pid_now"] = pid
    data["proc_state"] = process_state(pid)
    return data


def origin_exit_detail(name: str, origin_pid: Optional[int]) -> Optional[str]:
    """判断“轮次开始时在场的原进程”是否已经退出。

    以轮次预检时记录的原 PID 为身份基准，双重判定：
    - 原 PID 在 /proc 中消失，或处于僵尸 Z（对取证等同退出）；
    - pid 文件已被看护脚本改写为同名替代进程的新 PID（PID 变更即退出）。
    两条任一成立即返回可读详情；原进程仍存活且 PID 一致时返回 None。
    这样无论退出的是“本轮亲手暂停”还是“值班员预先暂停”的那一路，
    也无论退出前其读数是否已经被采集线程取走，都能被同一处逻辑捕获。
    """
    pid_now = read_pid(name)
    if origin_pid is None:
        return f"{name} 轮次预检时就没有可用的原 PID"
    if process_state(origin_pid) == "exited":
        return f"原进程 pid={origin_pid} 已退出（/proc 中不存在或为僵尸）"
    if pid_now != origin_pid:
        return (f"pid 文件已由原 pid={origin_pid} 变更为当前 pid={pid_now}"
                f"（看护已拉起同名替代进程）")
    return None


# --------------------------------------------------------------------------- #
# 全局状态
# --------------------------------------------------------------------------- #
@dataclass
class RoundRecord:
    id: int
    status: str = "running"            # running / success / failed
    reason: str = ""
    pause_limit: float = 0.0
    delays: dict[str, float] = field(default_factory=dict)
    started_at: float = 0.0
    finished_at: float = 0.0
    preflight: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    readings: Optional[dict[str, dict[str, Any]]] = None
    # 本轮实际停顿时长（秒）：进程在本轮时间窗内处于 stopped 的时长
    pause_durations: dict[str, Optional[float]] = field(default_factory=dict)
    resumed: dict[str, bool] = field(default_factory=dict)
    # 本轮退出的路径（轮次开始时在场的原进程身份失效）及人类可读详情
    exited_workers: list[str] = field(default_factory=list)
    exit_details: dict[str, str] = field(default_factory=dict)
    error: str = ""


class ForensicsState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.manual_paused: set[str] = set()   # 页面预先暂停的进程
        self.round_lock = threading.Lock()     # 一轮采集的互斥锁
        self.round: Optional[RoundRecord] = None
        self.round_counter = 0


STATE = ForensicsState()


def worker_snapshot(name: str) -> dict[str, Any]:
    pid = read_pid(name)
    pstate = process_state(pid)
    state = read_worker_state(name)
    with STATE.lock:
        manual = name in STATE.manual_paused
        round_active = STATE.round is not None and STATE.round.status == "running"
    return {
        "name": name,
        "pid": pid,
        "proc_state": pstate,
        "manual_paused": manual,
        "state": state,
        "round_active": round_active,
    }


# --------------------------------------------------------------------------- #
# 采集轮次
# --------------------------------------------------------------------------- #
def _event(rec: RoundRecord, t0: float, message: str) -> None:
    rec.events.append({"t": round(time.monotonic() - t0, 3), "message": message})


def _collect_one(name: str, delay: float, out: dict[str, Any],
                 round_id: int) -> None:
    """单路采集：先按配置延时，再读取现场并核对读取瞬间的进程状态。

    结果写入本轮私有的 out 字典并盖上 round_id 代际戳；即使线程因慢延时
    在轮次判失败/新一轮开始后才返回，也只能写回旧轮字典，无法触及新轮。
    """
    try:
        if delay > 0:
            time.sleep(delay)
        pid = read_pid(name)
        pstate = process_state(pid)
        state = read_worker_state(name)
        out[name] = {
            "ok": True,
            "pid": pid,
            "proc_state": pstate,
            "state": state,
            "read_at": time.monotonic(),
            "round_id": round_id,
        }
    except Exception as exc:  # 采集本身异常不应击穿整个服务
        out[name] = {"ok": False, "error": repr(exc),
                     "read_at": time.monotonic(), "round_id": round_id}


def run_round(rec: RoundRecord, pause_limit: float,
              delays: dict[str, float]) -> None:
    t0 = time.monotonic()
    rec.started_at = time.time()
    # 本轮由我们亲手暂停的进程（恢复阶段只处理这些）
    paused_by_round: dict[str, int] = {}
    # 预检时刻每一路“轮次开始时在场的原进程”的 PID，作为退出判定身份基准
    origin_pids: dict[str, Optional[int]] = {}
    # 进程在本轮中处于 stopped 的时间区间 [(start_monotonic, end_monotonic|None)]
    stop_intervals: dict[str, list[list[Optional[float]]]] = {
        n: [] for n in WORKER_NAMES
    }
    pre_states: dict[str, str] = {}

    def deadline_left() -> float:
        return pause_limit - (time.monotonic() - t0)

    def mark_stop(name: str) -> None:
        stop_intervals[name].append([time.monotonic(), None])

    def mark_running(name: str) -> None:
        for seg in reversed(stop_intervals[name]):
            if seg[1] is None:
                seg[1] = time.monotonic()
                return

    def fail(reason: str) -> None:
        # 任何失败都撤下读数：成功赋值只可能发生在全部验收通过之后
        rec.status = "failed"
        rec.reason = reason
        rec.readings = None
        _event(rec, t0, f"本轮失败：{reason}，报告作废")

    def detect_exits() -> list[tuple[str, str]]:
        """扫描全部路径的原进程身份；发现退出则记录到报告并封口停顿区间。

        只在本轮线程内调用，因此 rec.events 的追加不需要额外加锁。
        返回本轮新发现/已记录的全部退出路径 [(name, detail), ...]。
        """
        hits: list[tuple[str, str]] = []
        for name in WORKER_NAMES:
            detail = origin_exit_detail(name, origin_pids.get(name))
            if detail is None:
                continue
            hits.append((name, detail))
            if name not in rec.exited_workers:
                rec.exited_workers.append(name)
                rec.exit_details[name] = detail
                # 原进程已死/被替代，不再处于 stopped，封口其停顿区间
                mark_running(name)
                _event(rec, t0, f"检测到 {name} 原进程退出：{detail}")
        return hits

    try:
        # ---- 预检：轮次开始时两进程都必须存活 -----------------------------
        for name in WORKER_NAMES:
            pid = read_pid(name)
            pstate = process_state(pid)
            pre_states[name] = pstate
            rec.preflight[name] = pstate
            origin_pids[name] = pid
            if pstate == "exited" or pid is None:
                fail(f"进程 {name} 已退出（pid 文件缺失或进程不存在）")
                return
        _event(rec, t0,
               "预检：" + "，".join(f"{n}={pre_states[n]}" for n in WORKER_NAMES))

        # ---- 第一条暂停指令（t0 已在进入本函数前确定语义）------------------
        for name in WORKER_NAMES:
            early_hits = detect_exits()
            if early_hits:
                names = "、".join(n for n, _ in early_hits)
                fail(f"暂停阶段 {names} 原进程已退出，本轮判失败并撤下读数")
                return
            if pre_states[name] == "stopped":
                # 原本就暂停的进程：不重复发指令，但停顿计时从本轮 t0 起算
                stop_intervals[name].append([t0, None])
                _event(rec, t0, f"{name} 本轮开始前已暂停，保持暂停，不发 SIGSTOP")
                continue
            if deadline_left() <= 0:
                fail(f"停顿上限 {pause_limit}s 已用尽（在暂停 {name} 前）")
                return
            try:
                send_signal(name, signal.SIGSTOP)
            except ProcessLookupError:
                fail(f"暂停 {name} 时发现进程已退出")
                return
            paused_by_round[name] = read_pid(name) or -1
            mark_stop(name)
            _event(rec, t0, f"向 {name}(pid={paused_by_round[name]}) 发送 SIGSTOP")
            # 一条暂停指令发出后立刻复查：并发的 SIGKILL 不必等整个暂停序列
            post_hits = detect_exits()
            if post_hits:
                names = "、".join(n for n, _ in post_hits)
                fail(f"暂停阶段 {names} 原进程退出，本轮判失败并撤下读数")
                return

        # ---- 确认两进程都已停稳（SIGSTOP 后内核置 T 态有极短窗口）---------
        settle_deadline = time.monotonic() + min(1.0, max(0.0, deadline_left()))
        for name in WORKER_NAMES:
            while True:
                hits = detect_exits()
                if hits:
                    hn = "、".join(n for n, _ in hits)
                    fail(f"停稳确认前 {hn} 原进程已退出，本轮判失败并撤下读数")
                    return
                pid = read_pid(name)
                if name in paused_by_round and pid != paused_by_round[name]:
                    fail(f"停稳确认前 {name} PID 已变更（进程退出后被重新拉起）")
                    return
                if process_state(pid) == "stopped":
                    break
                if time.monotonic() >= settle_deadline:
                    # 正常情况下 SIGSTOP 后内核很快置 T 态；超时未停稳视为异常
                    fail(f"{name} 未能在 1s 内进入停稳状态")
                    return
                time.sleep(0.01)
        _event(rec, t0, "两个进程均已停稳")

        # ---- 两路并发采集，各自带延时；退出/超时立即中止，不等慢采集 --------
        collected: dict[str, Any] = {}
        threads = []
        for name in WORKER_NAMES:
            th = threading.Thread(
                target=_collect_one,
                args=(name, delays[name], collected, rec.id),
                name=f"collect-{name}-r{rec.id}",
                daemon=True,
            )
            threads.append(th)
            th.start()
        _event(rec, t0,
               "两路采集已并发启动（延时 "
               + "，".join(f"{n}={delays[n]}s" for n in WORKER_NAMES) + "）")

        wait_deadline = t0 + pause_limit
        # 20ms 粒度的等待循环：任一原进程退出立刻跳出进入失败+恢复；
        # 全部采集线程正常返回才进入验收；到停顿上限则超时失败。
        # 注意：退出/超时分支都不 join 采集线程——慢线程是 daemon，
        # 其迟到结果只写本轮私有 collected，随本轮作废，绝不影响新一轮。
        while True:
            hits = detect_exits()
            if hits:
                names = "、".join(n for n, _ in hits)
                fail(f"采集中 {names} 原进程退出，本轮判失败并撤下读数；"
                     f"立即恢复本轮暂停的存活进程，不等待慢采集或看护重启")
                return
            now = time.monotonic()
            if now >= wait_deadline:
                # 关键语义：不等仍在 sleep 的慢采集线程，直接失败并进入恢复
                fail(f"停顿上限 {pause_limit}s 超时，未在时限内完成两路采集")
                return
            if all(not th.is_alive() for th in threads):
                break
            time.sleep(0.02)

        # ---- 验收采集结果 --------------------------------------------------
        # 首要验收（覆盖所有路径，含本轮前预暂停的一路）：轮次原进程身份
        # 任一失效（退出或被看护以同名新 PID 替代）直接判失败、撤读数。
        hits = detect_exits()
        if hits:
            names = "、".join(n for n, _ in hits)
            fail(f"采集验收时发现 {names} 原进程已退出（PID 变更或进程不存在）")
            return
        for name in WORKER_NAMES:
            item = collected.get(name)
            if item is None or not item.get("ok"):
                fail(f"{name} 采集线程异常: "
                     f"{item.get('error') if item else '无返回'}")
                return
            if item.get("round_id") != rec.id:
                # 代际防线：理论上 collected 为本轮私有字典，不会发生；
                # 一旦发生说明有跨轮结果串入，一律不得采用。
                fail(f"{name} 采集结果来自其他轮次（round_id="
                     f"{item.get('round_id')}），读数作废")
                return
            if item["proc_state"] != "stopped":
                # 读取瞬间进程不在停稳状态 → 该读数不得采用
                fail(f"{name} 读取瞬间进程状态为 {item['proc_state']}，读数作废")
                return
            if not item.get("state"):
                fail(f"{name} 状态文件无法读取")
                return

        readings = {}
        for name in WORKER_NAMES:
            item = collected[name]
            readings[name] = {
                "pid": item["pid"],
                "task_id": item["state"]["task_id"],
                "frames_done": item["state"]["frames_done"],
                "updated_at": item["state"].get("updated_at"),
                "read_elapsed": round(item["read_at"] - t0, 3),
            }
        # 成功前最后一道身份复核：关闭“验收通过→置成功”之间的退出竞态窗口
        final_hits = detect_exits()
        if final_hits:
            names = "、".join(n for n, _ in final_hits)
            fail(f"置成功前发现 {names} 原进程退出，本轮判失败并撤下读数")
            return
        rec.readings = readings
        rec.status = "success"
        rec.reason = "两路采集均在两进程同时停稳时完成"
        _event(rec, t0, "采集成功，读数有效")

    except Exception as exc:  # 兜底：任何意外都要保证恢复流程被执行
        rec.status = "failed"
        rec.reason = f"服务内部异常: {exc!r}"
        rec.error = repr(exc)
        rec.readings = None
        _event(rec, t0, f"本轮失败：服务内部异常 {exc!r}，报告作废")
    finally:
        # ---- 无论成败：立即恢复本轮暂停的存活进程；原暂停进程保持暂停 ------
        for name in WORKER_NAMES:
            pid_now = read_pid(name)
            if name in paused_by_round:
                expected_pid = paused_by_round[name]
                if pid_now is not None and pid_now == expected_pid \
                        and process_state(pid_now) == "stopped":
                    try:
                        os.kill(pid_now, signal.SIGCONT)
                        mark_running(name)
                        rec.resumed[name] = True
                        _event(rec, t0,
                               f"向 {name}(pid={pid_now}) 发送 SIGCONT，立即恢复运行")
                    except ProcessLookupError:
                        rec.resumed[name] = False
                        _event(rec, t0, f"{name} 恢复前已退出，跳过")
                else:
                    rec.resumed[name] = False
                    if pid_now == expected_pid:
                        _event(rec, t0,
                               f"{name} 原 pid={expected_pid} 已退出但 pid 文件尚未被"
                               f"看护改写，跳过恢复（不对死进程发信号）")
                    else:
                        _event(rec, t0,
                               f"{name} PID 已由本轮原 pid={expected_pid} 变更为"
                               f"当前 pid={pid_now}（看护已拉起同名替代进程），"
                               f"不对替代进程发信号")
            else:
                # 本轮前就暂停的进程：绝不发 SIGCONT。若原进程仍存活且停在
                # T 态，保持暂停；若其原身份已失效，说明退出路正是本路，
                # 看护拉起的替代进程是全新进程，本就照常转码。
                mark_running(name)
                rec.resumed[name] = False
                origin_pid = origin_pids.get(name)
                detail = origin_exit_detail(name, origin_pid)
                if detail is None and process_state(pid_now) == "stopped":
                    _event(rec, t0,
                           f"{name} 为本轮前已暂停的存活进程，保持暂停，不发 SIGCONT")
                elif pid_now is not None and pid_now != origin_pid:
                    _event(rec, t0,
                           f"{name} 本轮前已暂停但其原进程已退出（{detail}）；"
                           f"看护已拉起同名替代进程 pid={pid_now} 照常转码，"
                           f"不对其发信号")
                else:
                    _event(rec, t0,
                           f"{name} 本轮前已暂停但其原进程已退出（{detail or '状态异常'}）；"
                           f"pid 文件暂未更新，看护即将拉起同名替代进程，"
                           f"不对原 pid={origin_pid} 发信号")

        # ---- 计算本轮实际停顿时长（本轮时间窗内 stopped 区间之和）----------
        end = time.monotonic()
        for name in WORKER_NAMES:
            total = 0.0
            for start, stop in stop_intervals[name]:
                total += (stop if stop is not None else end) - start
            rec.pause_durations[name] = round(max(total, 0.0), 3)

        rec.finished_at = time.time()
        _event(rec, t0,
               f"轮次结束，各进程本轮实际停顿时长："
               + "，".join(f"{n}={rec.pause_durations[n]}s"
                           for n in WORKER_NAMES))

        with STATE.lock:
            STATE.round = rec
        STATE.round_lock.release()


# --------------------------------------------------------------------------- #
# HTTP 接口
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    return render_template("index.html", worker_names=WORKER_NAMES)


@app.get("/api/status")
def api_status():
    workers = [worker_snapshot(n) for n in WORKER_NAMES]
    with STATE.lock:
        round_active = STATE.round is not None \
            and STATE.round.status == "running"
        latest = _round_to_dict(STATE.round) if STATE.round else None
    return jsonify({"workers": workers,
                    "round_active": round_active,
                    "latest_round": latest})


@app.post("/api/workers/<name>/pause")
def api_pause(name: str):
    if name not in WORKER_NAMES:
        return jsonify({"ok": False, "error": "未知进程"}), 404
    with STATE.lock:
        if STATE.round and STATE.round.status == "running":
            return jsonify({"ok": False,
                            "error": "采集轮次进行中，禁止手动暂停/恢复"}), 409
        pid = read_pid(name)
        pstate = process_state(pid)
        if pstate == "exited":
            return jsonify({"ok": False, "error": f"{name} 已退出"}), 409
        if pstate == "stopped":
            STATE.manual_paused.add(name)
            return jsonify({"ok": True, "note": "进程已处于暂停状态"})
        try:
            send_signal(name, signal.SIGSTOP)
        except ProcessLookupError:
            return jsonify({"ok": False, "error": f"{name} 已退出"}), 409
        except PermissionError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 403
        STATE.manual_paused.add(name)
    return jsonify({"ok": True})


@app.post("/api/workers/<name>/resume")
def api_resume(name: str):
    if name not in WORKER_NAMES:
        return jsonify({"ok": False, "error": "未知进程"}), 404
    with STATE.lock:
        if STATE.round and STATE.round.status == "running":
            return jsonify({"ok": False,
                            "error": "采集轮次进行中，禁止手动暂停/恢复"}), 409
        pid = read_pid(name)
        pstate = process_state(pid)
        if pstate == "exited":
            STATE.manual_paused.discard(name)
            return jsonify({"ok": False, "error": f"{name} 已退出"}), 409
        if pstate == "stopped":
            try:
                send_signal(name, signal.SIGCONT)
            except ProcessLookupError:
                return jsonify({"ok": False, "error": f"{name} 已退出"}), 409
        STATE.manual_paused.discard(name)
    return jsonify({"ok": True})


@app.post("/api/workers/<name>/kill")
def api_kill(name: str):
    """模拟进程崩溃退出（SIGKILL），用于失败路径自测；看护脚本会自动拉起。"""
    if name not in WORKER_NAMES:
        return jsonify({"ok": False, "error": "未知进程"}), 404
    with STATE.lock:
        STATE.manual_paused.discard(name)
    pid = read_pid(name)
    if process_state(pid) == "exited":
        return jsonify({"ok": True, "note": "进程本已退出，等待看护脚本拉起"})
    try:
        send_signal(name, signal.SIGKILL)
    except ProcessLookupError:
        return jsonify({"ok": True, "note": "进程已不存在"})
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    return jsonify({"ok": True})


def _parse_round_params() -> tuple[Optional[dict[str, Any]], Optional[tuple]]:
    body = request.get_json(silent=True) or {}
    try:
        pause_limit = float(body.get("pause_limit", 5))
    except (TypeError, ValueError):
        return None, ({"ok": False, "error": "停顿上限必须是数字（秒）"}, 400)
    if not (MIN_PAUSE_LIMIT <= pause_limit <= MAX_PAUSE_LIMIT):
        return None, ({"ok": False,
                       "error": f"停顿上限需在 {MIN_PAUSE_LIMIT}~"
                                f"{MAX_PAUSE_LIMIT} 秒之间"}, 400)
    delays: dict[str, float] = {}
    raw_delays = body.get("delays", {})
    for name in WORKER_NAMES:
        try:
            d = float(raw_delays.get(name, 0))
        except (TypeError, ValueError):
            return None, ({"ok": False,
                           "error": f"{name} 的采集延时必须是数字（秒）"}, 400)
        if not (0 <= d <= MAX_COLLECT_DELAY):
            return None, ({"ok": False,
                           "error": f"采集延时需在 0~{MAX_COLLECT_DELAY} 秒之间"},
                          400)
        delays[name] = d
    return {"pause_limit": pause_limit, "delays": delays}, None


@app.post("/api/rounds")
def api_start_round():
    params, err = _parse_round_params()
    if err is not None:
        return jsonify(err[0]), err[1]
    if not STATE.round_lock.acquire(blocking=False):
        return jsonify({"ok": False,
                        "error": "已有一轮采集中，一次只允许一轮"}), 409

    with STATE.lock:
        STATE.round_counter += 1
        rec = RoundRecord(
            id=STATE.round_counter,
            pause_limit=params["pause_limit"],
            delays=params["delays"],
        )
        STATE.round = rec

    th = threading.Thread(target=run_round,
                          args=(rec, params["pause_limit"], params["delays"]),
                          name=f"round-{rec.id}",
                          daemon=True)
    th.start()
    return jsonify({"ok": True, "round_id": rec.id,
                    "status_endpoint": f"/api/rounds/{rec.id}"})


@app.get("/api/rounds/<int:round_id>")
def api_get_round(round_id: int):
    with STATE.lock:
        if not STATE.round or STATE.round.id != round_id:
            return jsonify({"ok": False, "error": "轮次不存在"}), 404
        return jsonify({"ok": True, "round": _round_to_dict(STATE.round)})


def _round_to_dict(rec: RoundRecord) -> dict[str, Any]:
    return {
        "id": rec.id,
        "status": rec.status,
        "reason": rec.reason,
        "pause_limit": rec.pause_limit,
        "delays": rec.delays,
        "preflight": rec.preflight,
        "events": rec.events,
        "readings": rec.readings,
        "pause_durations": rec.pause_durations,
        "resumed": rec.resumed,
        "exited_workers": rec.exited_workers,
        "exit_details": rec.exit_details,
        "started_at": rec.started_at,
        "finished_at": rec.finished_at,
        "error": rec.error,
    }


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
