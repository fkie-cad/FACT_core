"""Run a callable in a child process, with a timeout."""

from __future__ import annotations

import contextlib
import ctypes
import multiprocessing as mp
import multiprocessing.connection
import os
import pickle
import signal
import time
import traceback
import weakref
from typing import TYPE_CHECKING, TypeVar

import psutil

if TYPE_CHECKING:
    from collections.abc import Callable

T = TypeVar('T')


class ChildRunError(Exception):
    """Base class of the ways a run in a child process can fail."""


class ChildExceptionError(ChildRunError):
    """The callable raised an exception.

    :ivar exception: The exception, or ``None`` if it could not be transferred from the child (not picklable).
    :ivar message: ``str()`` of the exception.
    :ivar traceback: The formatted traceback from the child.
    """

    def __init__(self, exception: Exception | None, message: str, traceback: str):
        super().__init__(message)
        self.exception = exception
        self.message = message
        self.traceback = traceback


class ChildCrashedError(ChildRunError):
    """The child process ended without delivering a result (e.g. segfault or OOM kill).

    :ivar exitcode: The exit code of the child (negative: killed by that signal).
    """

    def __init__(self, exitcode: int | None):
        super().__init__(f'child process crashed (exit code {exitcode})')
        self.exitcode = exitcode


class ChildTimeoutError(ChildRunError):
    """The child process did not deliver a result within the timeout and was killed."""

    def __init__(self, timeout: float):
        super().__init__(f'child process timed out after {timeout} seconds')
        self.timeout = timeout


class ChildStoppedError(ChildRunError):
    """The run was stopped from outside (:py:meth:`ChildProcessRunner.stop`) and the child was killed."""

    def __init__(self):
        super().__init__('child process was stopped')


class ChildProcessRunner:
    """Runs callables in a child process, one at a time.

    The child runs in its own process group. When it is killed (timeout, stop, crash), its process group and all its
    remaining descendants are killed, too. As it is not in the caller's process group, it is killed when the thread
    that started it ends (e.g. when the caller is killed).

    :param sigterm_grace: If set, a child that is to be killed first gets SIGTERM and this many seconds to clean up
        before SIGKILL. Otherwise it is killed at once.
    """

    #: Seconds a child gets to exit after it delivered its result before it is killed
    EXIT_TIMEOUT = 5

    def __init__(self, sigterm_grace: float | None = None):
        self._sigterm_grace = sigterm_grace
        self._stop_deadline: float | None = None
        # stop() writes to this pipe to wake up run()
        self._wakeup_read, self._wakeup_write = os.pipe()
        os.set_blocking(self._wakeup_read, False)
        os.set_blocking(self._wakeup_write, False)
        weakref.finalize(self, _close_fds, self._wakeup_read, self._wakeup_write)

    def run(self, target: Callable[..., T], *args: object, timeout: float) -> T:
        """Run ``target(*args)`` in a child process and return its result.

        :raise ChildExceptionError: ``target`` raised an exception.
        :raise ChildCrashedError: The child ended without a result.
        :raise ChildTimeoutError: There was no result after ``timeout`` seconds.
        :raise ChildStoppedError: The run was stopped with :py:meth:`stop`.
        """
        recv_conn, send_conn = mp.Pipe(duplex=False)
        process = mp.Process(target=_child_entrypoint, args=(target, args, send_conn, os.getpid()))
        try:
            process.start()
            send_conn.close()
            pid = process.pid
            if pid is None:  # only before start()
                raise RuntimeError('child process has no PID')
            # also here (not only in the child), so that the group exists before we might kill it
            with contextlib.suppress(OSError):
                os.setpgid(pid, pid)
            # process.sentinel is a pipe, too, which descendants inherit: use a pidfd to notice when the child ends
            try:
                pidfd = os.pidfd_open(pid)
            except OSError:  # e.g. too many open files
                _signal_group(pid, signal.SIGKILL)
                process.kill()
                process.join()
                raise
            try:
                message = self._wait_for_message(pid, pidfd, recv_conn, timeout)
                if message is None:
                    # the child is a zombie until joined, so its PID (= PGID) is not reused yet
                    _signal_group(pid, signal.SIGKILL)
                elif not multiprocessing.connection.wait([pidfd], self.EXIT_TIMEOUT):
                    self._kill(pid, pidfd)
            finally:
                if not multiprocessing.connection.wait([pidfd], 0):  # still running after an unexpected exception
                    self._kill(pid, pidfd)
                process.join()
                os.close(pidfd)
        finally:
            self._stop_deadline = None  # a stop applies to one run only
            send_conn.close()
            recv_conn.close()
        if message is None:
            raise ChildCrashedError(process.exitcode)
        if message[0] == _EXCEPTION:
            raise ChildExceptionError(*message[1:])
        return message[1]

    def stop(self, timeout: float = 0) -> None:
        """Stop the current run: kill the child if it has not delivered its result within ``timeout`` seconds.

        If there is no current run, the next run is stopped (so that a stop shortly before a run is not lost).
        Can be called from a signal handler or another thread.
        """
        deadline = time.monotonic() + timeout
        if self._stop_deadline is None or deadline < self._stop_deadline:
            self._stop_deadline = deadline
        with contextlib.suppress(BlockingIOError):
            os.write(self._wakeup_write, b'\0')

    def _wait_for_message(
        self, pid: int, pidfd: int, recv_conn: multiprocessing.connection.Connection, timeout: float
    ) -> tuple | None:
        """Wait for the message of the child or its end. Kill it on timeout or stop."""
        deadline = time.monotonic() + timeout
        while True:
            wait_until = deadline if self._stop_deadline is None else min(deadline, self._stop_deadline)
            ready = multiprocessing.connection.wait(
                [recv_conn, pidfd, self._wakeup_read], max(0.0, wait_until - time.monotonic())
            )
            if recv_conn in ready or pidfd in ready:
                return _receive(recv_conn)
            if self._wakeup_read in ready:
                with contextlib.suppress(BlockingIOError):
                    os.read(self._wakeup_read, 1024)
            now = time.monotonic()
            if self._stop_deadline is not None and now >= self._stop_deadline:
                self._kill(pid, pidfd)
                raise ChildStoppedError
            if now >= deadline:
                self._kill(pid, pidfd)
                raise ChildTimeoutError(timeout)

    def _kill(self, pid: int, pidfd: int) -> None:
        """Kill the (still unjoined) child process, its process group and all its descendants."""
        # collect the descendants first: once the child is dead, its children are no longer recognisable as such
        descendants = _descendants(pid)
        if self._sigterm_grace is not None:
            _signal_group(pid, signal.SIGTERM)
            if not multiprocessing.connection.wait([pidfd], self._sigterm_grace):
                descendants.extend(_descendants(pid))
        _signal_group(pid, signal.SIGKILL)
        for process in descendants:  # descendants that left the process group
            with contextlib.suppress(psutil.NoSuchProcess):
                process.kill()  # psutil checks that the PID was not reused


def _close_fds(*fds: int) -> None:
    for fd in fds:
        with contextlib.suppress(OSError):
            os.close(fd)


def _descendants(pid: int) -> list[psutil.Process]:
    try:
        return psutil.Process(pid).children(recursive=True)
    except psutil.NoSuchProcess:
        return []


def _signal_group(pgid: int, signum: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(pgid, signum)


def _receive(conn: multiprocessing.connection.Connection) -> tuple | None:
    """The message of the child, or ``None`` if there is none (the child ended without sending one)."""
    if not conn.poll():
        return None
    try:
        return conn.recv()
    except EOFError:
        return None


_RESULT = 'result'
_EXCEPTION = 'exception'


def _child_entrypoint(
    target: Callable, args: tuple, conn: multiprocessing.connection.Connection, parent_pid: int
) -> None:
    os.setpgid(0, 0)
    _die_with_parent(parent_pid)
    # don't run a SIGTERM handler inherited from the parent: SIGTERM is meant for the child (see sigterm_grace)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    try:
        message = (_RESULT, target(*args))
    except Exception as exc:
        message = (_EXCEPTION, _transferable(exc), str(exc), traceback.format_exc())
    conn.send(message)


_PR_SET_PDEATHSIG = 1


def _die_with_parent(parent_pid: int) -> None:
    """Get SIGKILL when the parent (thread) ends: in its own process group, the child would not be reached by a
    shutdown that kills the parent's process group (see :py:func:`helperFunctions.process.complete_shutdown`)."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL) != 0:
        raise OSError(ctypes.get_errno(), 'prctl(PR_SET_PDEATHSIG) failed')
    if os.getppid() != parent_pid:  # the parent ended before prctl
        os._exit(1)


def _transferable(exc: Exception) -> Exception | None:
    try:
        pickle.loads(pickle.dumps(exc))  # noqa: S301  # our own data, not untrusted
    except Exception:
        return None
    return exc
