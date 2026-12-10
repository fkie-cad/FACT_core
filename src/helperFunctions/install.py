from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from subprocess import DEVNULL, PIPE, STDOUT, CalledProcessError
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

import distro
import toml

if TYPE_CHECKING:
    from collections.abc import Iterable

REPO_ROOT = Path(__file__).parent.parent.parent


class InstallationError(Exception):
    """
    Class representing all expected errors that happen during installation, such as timeouts on remote hosts.
    """


class OperateInDirectory:
    """
    Context manager allowing to execute a number of commands in a given directory. On exit, the working directory is
    changed back to its previous value.

    :param target_directory: Directory path to use as working directory.
    :param remove: Optional boolean to indicate if `target_directory` should be removed on exit.
    """

    def __init__(self, target_directory: str | Path, remove: bool = False):
        self._current_working_dir = None
        self._target_directory = str(target_directory)
        self._remove = remove

    def __enter__(self):
        self._current_working_dir = os.getcwd()  # noqa: PTH109
        os.chdir(self._target_directory)

    def __exit__(self, *args) -> None:
        os.chdir(self._current_working_dir)
        if self._remove:
            remove_folder(self._target_directory)


def remove_folder(folder_name: str) -> None:
    """
    Python equivalent to `rm -rf`. Remove a directory an all included files. If administrative rights are necessary,
    this effectively falls back to `sudo rm -rf`.

    :param folder_name: Path to directory to remove.
    """
    try:
        shutil.rmtree(folder_name)
    except PermissionError:
        logging.debug(f'Falling back on root permission for deleting {folder_name}')
        subprocess.run(f'sudo rm -rf {folder_name}', shell=True, check=False)  # noqa: S602
    except Exception as exception:
        raise InstallationError(exception) from None


def log_current_packages(packages: Iterable[str], install: bool = True) -> None:
    """
    Log which packages are installed or removed.

    :param packages: List of packages that are affected.
    :param install: Identifier to distinguish installation from removal.
    """
    action = 'Installing' if install else 'Removing'
    logging.info(f'{action} {" ".join(packages)}')


def _run_shell_command_raise_on_return_code(command: str, error: str, add_output_on_error: bool = False) -> str:
    cmd_process = subprocess.run(command, shell=True, stdout=PIPE, stderr=STDOUT, text=True, check=False)  # noqa: S602
    if cmd_process.returncode != 0:
        if add_output_on_error:
            error = f'{error}\n{cmd_process.stdout}'
        raise InstallationError(error)
    return cmd_process.stdout


def dnf_update_sources() -> str:
    """
    Update package lists on Fedora / RedHat / Cent systems.
    """
    return _run_shell_command_raise_on_return_code('sudo dnf update -y', 'Unable to update')


def dnf_install_packages(*packages: str) -> str:
    """
    Install packages on Fedora / RedHat / Cent systems.

    :param packages: Iterable containing packages to install.
    """
    log_current_packages(packages)
    return _run_shell_command_raise_on_return_code(
        f'sudo dnf install -y {" ".join(packages)}', f'Error in installation of package(s) {" ".join(packages)}', True
    )


def dnf_remove_packages(*packages: str) -> str:
    """
    Remove packages from Fedora / RedHat / Cent systems.

    :param packages: Iterable containing packages to remove.
    """
    log_current_packages(packages, install=False)
    return _run_shell_command_raise_on_return_code(
        f'sudo dnf remove -y {" ".join(packages)}', f'Error in removal of package(s) {" ".join(packages)}', True
    )


def apt_update_sources() -> str:
    """
    Update package lists on Ubuntu / Debian / Mint / Kali systems.
    """
    return _run_shell_command_raise_on_return_code(
        'sudo apt-get update', 'Unable to update repository sources. Check network.'
    )


def apt_install_packages(*packages: str) -> str:
    """
    Install packages on Ubuntu / Debian / Mint / Kali systems.

    :param packages: Iterable containing packages to install.
    """
    log_current_packages(packages)
    return _run_shell_command_raise_on_return_code(
        f'sudo apt-get install -y {" ".join(packages)}',
        f'Error in installation of package(s) {" ".join(packages)}',
        True,
    )


def apt_remove_packages(*packages: str) -> str:
    """
    Remove packages from Ubuntu / Debian / Mint / Kali systems.

    :param packages: Iterable containing packages to remove.
    """
    log_current_packages(packages, install=False)
    return _run_shell_command_raise_on_return_code(
        f'sudo apt-get remove -y {" ".join(packages)}', f'Error in removal of package(s) {" ".join(packages)}', True
    )


def check_if_command_in_path(command: str) -> bool:
    """
    Check if a given command is executable on the current system, i.e. found in systems PATH.
    Useful to find out if a program is already installed.

    :param command: Command to check.
    """
    command_process = subprocess.run(  # noqa: S602
        f'command -v {command}', shell=True, stdout=DEVNULL, stderr=DEVNULL, text=True, check=False
    )
    return command_process.returncode == 0


def install_github_project(project_path: str, commands: list[str]) -> None:
    """
    Install GitHub project by cloning it, running a set of commands and removing the cloned files afterward.

    :param project_path: GitHub path to project. For FACT this is 'fkie-cad/FACT_core'.
    :param commands: List of commands to run after cloning to install project.

    :Example:

        .. code-block:: python

            install_github_project(
                'ghusername/c-style-project',
                ['./configure', 'make', 'sudo make install']
            )
    """
    log_current_packages((project_path,))
    folder_name = Path(project_path).name
    _checkout_github_project(project_path, folder_name)

    with OperateInDirectory(folder_name, remove=True):
        error = None
        for command in commands:
            cmd_process = subprocess.run(command, shell=True, stdout=PIPE, stderr=STDOUT, text=True, check=False)  # noqa: S602
            if cmd_process.returncode != 0:
                error = f'Error while processing github project {project_path}!\n{cmd_process.stdout}'
                break

    if error:
        raise InstallationError(error)


def _checkout_github_project(github_path: str, folder_name: str) -> None:
    clone_url = f'https://www.github.com/{github_path}'
    git_process = subprocess.run(  # noqa: S602
        f'git clone {clone_url}', shell=True, stdout=DEVNULL, stderr=DEVNULL, text=True, check=False
    )
    if git_process.returncode != 0:
        raise InstallationError(f'Cloning from github failed for project {github_path}\n {clone_url}')
    if not Path('.', folder_name).exists():
        raise InstallationError(f'Repository creation failed on folder {folder_name}\n {clone_url}')


def run_cmd_with_logging(
    cmd: str,
    raise_error: bool = True,
    shell: bool = False,
    silent: bool = False,
    **kwargs,
) -> None:
    """
    Runs `cmd` with subprocess.run, logs the command it executes and logs
    stderr on non-zero return code.
    All keyword arguments are except `raise_error` passed to subprocess.run.

    :param cmd: the command to execute.
    :param shell: execute the command through the shell.
    :param raise_error: Whether or not an error should be raised when `cmd` fails
    :param silent: don't log in case of error.
    """
    logging.debug(f'Running: {cmd}')
    try:
        cmd_ = cmd if shell else shlex.split(cmd)
        subprocess.run(cmd_, stdout=PIPE, stderr=STDOUT, encoding='UTF-8', shell=shell, check=True, **kwargs)  # noqa: S603
    except CalledProcessError as err:
        if not silent:
            logging.log(logging.ERROR if raise_error else logging.DEBUG, f'Failed to run {cmd}:\n{err.stdout}')
        if raise_error:
            raise err


def check_distribution(allow_unsupported: bool = False) -> str:
    """
    Check if the distribution is supported by the installer.

    :return: The codename of the distribution
    """
    distro_data = distro.os_release_info()
    codename = distro_data.get(
        'ubuntu_codename',
        distro_data.get('debian_codename', distro_data.get('codename', distro_data.get('version_codename', ''))),
    ).lower()
    logging.debug(f'found distribution: {distro_data["pretty_name"]} (codename: {codename})')
    supported_codenames = {'jammy', 'noble', 'resolute', 'trixie', 'kali-rolling'}
    if codename in supported_codenames:
        if codename == 'kali-rolling':
            return 'trixie'
        return codename

    msg = (
        f'Your Distribution ({distro_data["pretty_name"]} is either deprecated or not supported. '
        'FACT Installer requires Ubuntu 22.04/24.04/26.04, Debian 12/13 or compatible!'
    )
    if allow_unsupported:
        logging.info(msg)
        return codename
    logging.critical(msg)
    sys.exit(1)


def uv_sync(*args: str) -> None:
    """
    Install FACT's Python dependencies from `uv.lock` into the virtual environment running the installer. The sync is
    additive: packages installed by an earlier sync (e.g. of another component) are kept.

    :param args: additional arguments for `uv sync`, e.g. `--group frontend`.
    """
    _ensure_virtualenv()
    command = (
        f'{shlex.quote(_find_uv())} sync --locked --inexact --no-default-groups '
        f'--project {shlex.quote(str(REPO_ROOT))} {" ".join(args)}'
    )
    # install into the venv of the running interpreter, regardless of whether it is activated or uv's default `.venv`
    run_cmd_with_logging(command, env={**os.environ, 'UV_PROJECT_ENVIRONMENT': sys.prefix})


def uv_pip_install(*requirements_files: Path) -> None:
    """
    Install the Python dependencies in `requirements_files` (`requirements.txt` or `pyproject.toml` files, resolved
    together) into the
    virtual environment running the installer. This is meant for plug-ins that are not members of FACT's uv workspace
    (e.g. external plug-ins). The versions in `uv.lock` are used as constraints, so FACT's own dependencies are not
    changed: if the requirements contradict them, the installation fails.

    The `docs` group is left out of the constraints, because it is never installed into FACT's venv.

    :param requirements_files: The paths to the requirements files.
    """
    _ensure_virtualenv()
    uv = shlex.quote(_find_uv())
    with TemporaryDirectory() as tmp_dir:
        constraints = shlex.quote(str(Path(tmp_dir) / 'constraints.txt'))
        run_cmd_with_logging(
            f'{uv} export --frozen --all-packages --all-groups --no-group docs --no-hashes --no-emit-workspace '
            f'--no-header --no-annotate --quiet --project {shlex.quote(str(REPO_ROOT))} --output-file {constraints}'
        )
        requirements = ' '.join(f'--requirements {shlex.quote(str(file))}' for file in requirements_files)
        run_cmd_with_logging(
            f'{uv} pip install --python {shlex.quote(sys.executable)} {requirements} --constraints {constraints}'
        )


def get_uv_workspace_members() -> set[Path]:
    """
    :return: The (resolved) directories of the members of FACT's uv workspace (in-repo plug-ins with Python
        dependencies). Their dependencies are part of `uv.lock`.
    """
    pyproject = toml.loads((REPO_ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
    return {(REPO_ROOT / member).resolve() for member in pyproject['tool']['uv']['workspace']['members']}


def _ensure_virtualenv() -> None:
    if not is_virtualenv():
        raise InstallationError(
            'FACT must be installed in a virtual environment. Please run src/install/pre_install.sh and activate the '
            'virtual environment it created (or the one you created yourself) before running the installer.'
        )


def _find_uv() -> str:
    if uv := shutil.which('uv'):
        return uv
    # default installation path of pre_install.sh, which may not be in PATH (e.g. before logging in again)
    uv_path = Path.home() / '.local' / 'bin' / 'uv'
    if uv_path.is_file():
        return str(uv_path)
    raise InstallationError('uv not found. Please run src/install/pre_install.sh to install it.')


def read_package_list_from_file(path: Path) -> list[str]:
    """
    Reads the file at `path` into a list.
    Each line in the file should be either a comment (starts with #) or a
    package name.
    There may not be multiple packages in one line.

    :param path: The path to the file.
    :return: A list of package names contained in the file.
    """
    packages = []
    for line_ in path.read_text().splitlines():
        line = line_.strip(' \t')
        # Skip comments and empty lines
        if line.startswith('#') or len(line) == 0:
            continue
        packages.append(line)

    return packages


def is_virtualenv() -> bool:
    """Check if FACT runs in a virtual environment"""
    return sys.prefix != getattr(sys, 'base_prefix', getattr(sys, 'real_prefix', None))
