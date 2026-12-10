from __future__ import annotations

import multiprocessing as mp
import os
import signal
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING

import psutil
import pytest

from scheduler.child_process import (
    ChildCrashedError,
    ChildExceptionError,
    ChildProcessRunner,
    ChildStoppedError,
    ChildTimeoutError,
)

if TYPE_CHECKING:
    from pathlib import Path


def _add(a, b):
    return a + b


def test_run_returns_result():
    assert ChildProcessRunner().run(_add, 1, 2, timeout=5) == 3


def _raise_value_error():
    raise ValueError('some reason')


def test_run_reports_exception():
    with pytest.raises(ChildExceptionError) as exc_info:
        ChildProcessRunner().run(_raise_value_error, timeout=5)

    assert isinstance(exc_info.value.exception, ValueError)
    assert exc_info.value.message == 'some reason'
    assert "raise ValueError('some reason')" in exc_info.value.traceback


class _UnpicklableError(Exception):
    def __init__(self, a, b):  # pickle calls __init__ with self.args only -> unpickling fails
        super().__init__(f'{a} {b}')


def _raise_unpicklable_error():
    raise _UnpicklableError('foo', 'bar')


def test_run_reports_unpicklable_exception():
    with pytest.raises(ChildExceptionError) as exc_info:
        ChildProcessRunner().run(_raise_unpicklable_error, timeout=5)

    assert exc_info.value.exception is None
    assert exc_info.value.message == 'foo bar'
    assert '_UnpicklableError' in exc_info.value.traceback


def _kill_self():
    os.kill(os.getpid(), signal.SIGKILL)  # like the OOM killer


def test_run_reports_crash_at_once():
    start = time.monotonic()
    with pytest.raises(ChildCrashedError) as exc_info:
        ChildProcessRunner().run(_kill_self, timeout=30)

    assert time.monotonic() - start < 5
    assert exc_info.value.exitcode == -signal.SIGKILL


def _start_grandchild_and_kill_self(pid_file: Path):
    grandchild = mp.Process(target=time.sleep, args=(30,))  # inherits the sending end of the pipe
    grandchild.start()
    pid_file.write_text(str(grandchild.pid))
    _kill_self()


def test_run_reports_crash_at_once_while_grandchild_runs(tmp_path):
    pid_file = tmp_path / 'pid'
    start = time.monotonic()
    with pytest.raises(ChildCrashedError):
        ChildProcessRunner().run(_start_grandchild_and_kill_self, pid_file, timeout=30)

    assert time.monotonic() - start < 5
    assert _is_gone(int(pid_file.read_text()))


def _is_gone(pid: int) -> bool:
    deadline = time.monotonic() + 5  # an orphan is reaped by init, which takes a moment
    while time.monotonic() < deadline:
        try:
            if psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        time.sleep(0.05)
    return False


_SLEEP_COMMAND = [sys.executable, '-c', 'import time; time.sleep(30)']


def _start_grandchildren_and_sleep(pid_file: Path):
    in_group = subprocess.Popen(_SLEEP_COMMAND)  # noqa: S603
    in_new_session = subprocess.Popen(_SLEEP_COMMAND, start_new_session=True)  # noqa: S603
    pid_file.write_text(f'{in_group.pid} {in_new_session.pid}')
    time.sleep(30)


def test_run_timeout_kills_descendants(tmp_path):
    pid_file = tmp_path / 'pids'
    start = time.monotonic()
    with pytest.raises(ChildTimeoutError) as exc_info:
        ChildProcessRunner().run(_start_grandchildren_and_sleep, pid_file, timeout=3)  # enough to write pid_file

    assert time.monotonic() - start < 8
    assert exc_info.value.timeout == 3
    assert all(_is_gone(int(pid)) for pid in pid_file.read_text().split())


# The grace period tests stop the child (same kill as on timeout) only once it has installed its SIGTERM handler: a
# timeout could come before that if the child starts slowly (it took ~1 s on a busy CI runner).


def _clean_up_on_sigterm_and_sleep(ready_file: Path):
    def _handle_sigterm(signum, frame):
        ready_file.with_suffix('.cleaned').write_text('cleaned up')
        os._exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    ready_file.write_text('')
    time.sleep(30)


def test_kill_with_grace_period_lets_child_clean_up(tmp_path):
    runner = ChildProcessRunner(sigterm_grace=10)
    ready_file = tmp_path / 'ready'
    stopped_at = []
    threading.Thread(target=_stop_once_written, args=(runner, ready_file, stopped_at)).start()
    with pytest.raises(ChildStoppedError):
        runner.run(_clean_up_on_sigterm_and_sleep, ready_file, timeout=30)

    assert time.monotonic() - stopped_at[0] < 5  # the child exited after SIGTERM: no need to wait for the grace period
    assert ready_file.with_suffix('.cleaned').read_text() == 'cleaned up'


def _ignore_sigterm_and_sleep(pid_file: Path):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    pid_file.write_text(str(os.getpid()))
    time.sleep(30)


def test_kill_with_grace_period_kills_child_after_grace_period(tmp_path):
    runner = ChildProcessRunner(sigterm_grace=1)
    pid_file = tmp_path / 'pid'
    stopped_at = []
    threading.Thread(target=_stop_once_written, args=(runner, pid_file, stopped_at)).start()
    with pytest.raises(ChildStoppedError):
        runner.run(_ignore_sigterm_and_sleep, pid_file, timeout=30)

    assert 1 <= time.monotonic() - stopped_at[0] < 5
    assert _is_gone(int(pid_file.read_text()))


def _stop_once_written(runner: ChildProcessRunner, path: Path, stopped_at: list[float] | None = None):
    _wait_for(path)
    if stopped_at is not None:
        stopped_at.append(time.monotonic())
    runner.stop()


def _wait_for(path: Path):
    deadline = time.monotonic() + 5
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)


def test_stop_from_another_thread(tmp_path):
    runner = ChildProcessRunner()
    pid_file = tmp_path / 'pids'
    threading.Thread(target=_stop_once_written, args=(runner, pid_file)).start()
    start = time.monotonic()
    with pytest.raises(ChildStoppedError):
        runner.run(_start_grandchildren_and_sleep, pid_file, timeout=30)

    assert time.monotonic() - start < 10
    assert all(_is_gone(int(pid)) for pid in pid_file.read_text().split())


def _sleep_and_return(seconds: float, result):
    time.sleep(seconds)
    return result


def test_stop_with_timeout_lets_run_finish():
    runner = ChildProcessRunner()
    timer = threading.Timer(0.2, runner.stop, kwargs={'timeout': 10})
    timer.start()
    start = time.monotonic()

    assert runner.run(_sleep_and_return, 1, 42, timeout=30) == 42
    assert time.monotonic() - start < 5


def test_stop_with_timeout_kills_run_that_takes_longer():
    runner = ChildProcessRunner()
    timer = threading.Timer(0.2, runner.stop, kwargs={'timeout': 0.5})
    timer.start()
    start = time.monotonic()
    with pytest.raises(ChildStoppedError):
        runner.run(_sleep_and_return, 30, 42, timeout=30)

    assert time.monotonic() - start < 5


def _write_marker(marker: Path):
    marker.write_text('ran')


def test_stop_before_run_stops_next_run(tmp_path):
    runner = ChildProcessRunner()
    runner.stop()  # e.g. SIGTERM after the caller fetched a task but before it called run()
    marker = tmp_path / 'marker'
    with pytest.raises(ChildStoppedError):
        runner.run(_write_marker, marker, timeout=30)

    assert not marker.exists()  # not even started
    assert runner.run(_add, 1, 2, timeout=5) == 3  # a stop applies to one run only


def _write_pid_and_sleep(pid_file: Path):
    pid_file.write_text(str(os.getpid()))
    time.sleep(30)


def _run_in_runner(pid_file: Path):
    ChildProcessRunner().run(_write_pid_and_sleep, pid_file, timeout=30)


def test_child_dies_with_its_parent(tmp_path):
    # the child is not in its parent's process group, so a shutdown that kills that group does not reach it
    pid_file = tmp_path / 'pid'
    parent = mp.Process(target=_run_in_runner, args=(pid_file,))
    parent.start()
    _wait_for(pid_file)
    assert parent.pid is not None
    os.kill(parent.pid, signal.SIGKILL)
    parent.join()

    assert _is_gone(int(pid_file.read_text()))


def _leave_process_group_and_sleep(seconds: float):
    os.setpgid(0, os.getpgid(os.getppid()))  # into the parent's group: killing the child's own group misses it
    time.sleep(seconds)


def test_run_timeout_kills_child_that_left_its_process_group():
    start = time.monotonic()
    with pytest.raises(ChildTimeoutError):
        ChildProcessRunner().run(_leave_process_group_and_sleep, 10, timeout=0.5)

    assert time.monotonic() - start < 3


class _KillSelfSoon:
    """When pickled (the result is pickled right before it is sent), kill the process 10 ms later: while it sends."""

    def __reduce__(self):
        threading.Timer(0.01, os.kill, args=(os.getpid(), signal.SIGKILL)).start()
        return str, ('',)


def _die_while_sending_result(start_grandchild: bool):
    if start_grandchild:
        mp.Process(target=time.sleep, args=(5,)).start()  # inherits the sending end of the pipe
    return b'x' * 200_000_000, _KillSelfSoon()  # large: sending it takes much longer than 10 ms


@pytest.mark.parametrize('start_grandchild', [False, True])
def test_run_reports_crash_while_sending_result(start_grandchild):
    start = time.monotonic()
    with pytest.raises(ChildCrashedError):
        ChildProcessRunner().run(_die_while_sending_result, start_grandchild, timeout=30)

    assert time.monotonic() - start < 3
