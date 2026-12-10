"""Run a callable in a child process, with a timeout."""

from __future__ import annotations

import contextlib
import ctypes
import multiprocessing as mp
import multiprocessing.connection
import multiprocessing.reduction
import os
import pickle
import signal
import struct
import time
import traceback
import weakref
from typing import TYPE_CHECKING, Any, NamedTuple, TypeVar

import psutil

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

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
        if self._stop_deadline is not None and time.monotonic() >= self._stop_deadline:
            self._stop_deadline = None  # a stop applies to one run only
            raise ChildStoppedError
        # not a multiprocessing Connection: its recv() blocks until the whole message has arrived
        read_fd, write_fd = os.pipe()
        try:
            os.set_blocking(read_fd, False)
            process = mp.Process(target=_child_entrypoint, args=(target, args, write_fd, os.getpid()))
            with _sigterm_blocked():  # the child unblocks it once it has reset its SIGTERM handler
                process.start()
            os.close(write_fd)
            write_fd = None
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
                message = self._wait_for_message(pid, pidfd, read_fd, timeout)
                # no message (crash): kill what is left of its group; else: kill the child if it does not exit
                if message is None or not multiprocessing.connection.wait([pidfd], self.EXIT_TIMEOUT):
                    self._kill(pid, pidfd)
            finally:
                if not multiprocessing.connection.wait([pidfd], 0):  # still running after an unexpected exception
                    self._kill(pid, pidfd)
                process.join()
                os.close(pidfd)
        finally:
            self._stop_deadline = None  # a stop applies to one run only
            _close_fds(read_fd, *([] if write_fd is None else [write_fd]))
        if message is None:
            raise ChildCrashedError(process.exitcode)
        if isinstance(message, _ExceptionMessage):
            raise ChildExceptionError(message.exception, message.message, message.traceback)
        return message.value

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

    def _wait_for_message(self, pid: int, pidfd: int, read_fd: int, timeout: float) -> _Message | None:
        """Wait for the message of the child, or ``None`` if it ended without one. Kill it on timeout or stop.

        The message is read while waiting, so that a child that dies while sending it cannot block us (a descendant
        may still hold the sending end of the pipe, so it does not necessarily reach EOF).
        """
        reader = _MessageReader(read_fd)
        deadline = time.monotonic() + timeout
        while True:
            wait_until = deadline if self._stop_deadline is None else min(deadline, self._stop_deadline)
            ready = multiprocessing.connection.wait(
                [read_fd, pidfd, self._wakeup_read], max(0.0, wait_until - time.monotonic())
            )
            if read_fd in ready or pidfd in ready:
                reader.read()  # once the child has ended, everything it sent is in the pipe already
                if reader.is_complete():
                    return reader.message()
                if reader.eof or pidfd in ready:
                    return None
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
        """Kill the (still unjoined) child process, its process group and all its descendants, and wait until the
        child has ended."""
        # collect the descendants first: once the child is dead, its children are no longer recognisable as such
        descendants = _get_descendants(pid)
        if self._sigterm_grace is not None:
            _signal_child_and_group(pid, signal.SIGTERM)
            if not multiprocessing.connection.wait([pidfd], self._sigterm_grace):
                descendants.extend(_get_descendants(pid))
        _signal_child_and_group(pid, signal.SIGKILL)
        for process in descendants:  # descendants that left the process group
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                process.kill()  # psutil checks that the PID was not reused
        multiprocessing.connection.wait([pidfd])  # SIGKILL takes effect asynchronously


def _close_fds(*fds: int) -> None:
    for fd in fds:
        with contextlib.suppress(OSError):
            os.close(fd)


def _get_descendants(pid: int) -> list[psutil.Process]:
    try:
        return psutil.Process(pid).children(recursive=True)
    except psutil.NoSuchProcess:
        return []


@contextlib.contextmanager
def _sigterm_blocked() -> Generator[None, None, None]:
    """Block SIGTERM in this thread (a child forked meanwhile inherits that), so that a SIGTERM to a new child does
    not run the parent's SIGTERM handler in the child before the child has reset it."""
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


def _signal_child_and_group(pid: int, signum: int) -> None:
    """Signal the child (it may have left its process group) and its process group.

    The child is not joined yet, so its PID (= PGID) is not reused.
    """
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signum)
    _signal_group(pid, signum)


def _signal_group(pgid: int, signum: int) -> None:
    # PermissionError: no member of the group may be signalled (e.g. all run as another user)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signum)


#: The message of the child: its length, then the pickled message
_HEADER = struct.Struct('!Q')
_READ_SIZE = 1 << 20


class _MessageReader:
    """Reads the message of the child from the non-blocking reading end of the pipe, piece by piece."""

    def __init__(self, fd: int):
        self._fd = fd
        self._buffer = bytearray()
        self.eof = False

    def read(self) -> None:
        """Read everything that is available now."""
        while not self.eof:
            try:
                chunk = os.read(self._fd, _READ_SIZE)
            except BlockingIOError:
                return
            if chunk:
                self._buffer += chunk
            else:
                self.eof = True

    def is_complete(self) -> bool:
        if len(self._buffer) < _HEADER.size:
            return False
        (size,) = _HEADER.unpack_from(self._buffer)
        return len(self._buffer) >= _HEADER.size + size

    def message(self) -> _Message:
        return pickle.loads(memoryview(self._buffer)[_HEADER.size :])  # noqa: S301  # sent by our child


class _ResultMessage(NamedTuple):
    value: Any


class _ExceptionMessage(NamedTuple):
    exception: Exception | None
    message: str
    traceback: str


_Message = _ResultMessage | _ExceptionMessage


def _child_entrypoint(target: Callable, args: tuple, write_fd: int, parent_pid: int) -> None:
    os.setpgid(0, 0)
    _die_with_parent(parent_pid)
    # don't run a SIGTERM handler inherited from the parent: SIGTERM is meant for the child (see sigterm_grace)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})  # blocked by the parent around fork()
    try:
        message: _Message = _ResultMessage(target(*args))
    except Exception as exc:
        message = _ExceptionMessage(_transferable(exc), str(exc), traceback.format_exc())
    data = multiprocessing.reduction.ForkingPickler.dumps(message)  # like multiprocessing.Connection.send()
    with open(write_fd, 'wb') as pipe:
        pipe.write(_HEADER.pack(len(data)))
        pipe.write(data)


_PR_SET_PDEATHSIG = 1


def _die_with_parent(parent_pid: int) -> None:
    """Get SIGKILL when the parent (thread) ends, e.g. when a Worker is killed hard: the child must not outlive its
    parent, and in its own process group, it does not get signals that are sent to the parent's group."""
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
