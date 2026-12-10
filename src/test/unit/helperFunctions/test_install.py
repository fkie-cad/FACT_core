import itertools
import os
import shlex
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from helperFunctions import install
from helperFunctions.install import (
    REPO_ROOT,
    InstallationError,
    OperateInDirectory,
    _run_shell_command_raise_on_return_code,
    get_uv_workspace_members,
    read_package_list_from_file,
    uv_pip_install,
)


def test_run_command_succeeds():
    output = _run_shell_command_raise_on_return_code('true', 'anything')
    assert not output


def test_run_command_fails():
    with pytest.raises(InstallationError) as installation_error:
        _run_shell_command_raise_on_return_code('false', 'anything')
    assert 'anything' in str(installation_error.value)


def test_run_command_append_output():
    with pytest.raises(InstallationError) as installation_error:
        _run_shell_command_raise_on_return_code('echo "additional information" && false', 'anything', True)
    assert 'anything' in str(installation_error.value)
    assert 'additional information' in str(installation_error.value)


def test_operate_in_directory():
    """
    TempDir structure:
      ├ file1
      └ folder
        └ file2
    """
    with TemporaryDirectory('fact_test') as tmp_dir:
        tmp_path = Path(tmp_dir)
        folder = tmp_path / 'folder'
        folder.mkdir()
        file1 = tmp_path / 'file1'
        file1.touch()
        file2 = folder / 'file2'
        file2.touch()
        assert not Path(file1.name).is_file() or Path(file2.name).is_file()
        assert not Path(folder.name).is_dir()

        current_dir = os.getcwd()  # noqa: PTH109
        with OperateInDirectory(tmp_dir):
            assert Path(file1.name).is_file()
            assert current_dir != os.getcwd()  # noqa: PTH109
        assert current_dir == os.getcwd()  # noqa: PTH109

        with OperateInDirectory(folder, remove=True):
            assert Path(file2.name).is_file()
        assert file1.is_file()
        assert not file2.is_file()
        assert not folder.is_dir()


def test_read_package_list_from_file():
    # Note that we can't use tempfile.NamedTemporaryFile here because it is not
    # guaranteed that it can be opened a second time
    expected_packages = ['foo', 'bar', 'foobar']
    path = Path(__file__).parent / 'test_pkglist.txt'
    packages = read_package_list_from_file(path)

    assert set(packages) == set(expected_packages)


def test_uv_workspace_members_are_the_plugins_with_pyproject():
    # the dependencies of an in-repo plug-in are only locked if the plug-in is a workspace member
    tracked_files = subprocess.run(
        ['git', 'ls-files', 'src/plugins/*/*/pyproject.toml'],  # noqa: S607
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert tracked_files
    assert get_uv_workspace_members() == {(REPO_ROOT / file).parent.resolve() for file in tracked_files}


def test_uv_pip_install_uses_lock_as_constraints(monkeypatch, tmp_path):
    requirements_file, pyproject_file = tmp_path / 'requirements.txt', tmp_path / 'pyproject.toml'
    pip_commands, constraints = [], []
    run_cmd = install.run_cmd_with_logging

    def run_cmd_except_pip_install(cmd: str, **kwargs):
        if ' pip install ' not in cmd:
            return run_cmd(cmd, **kwargs)  # run `uv export` to check that the constraints are created from uv.lock
        args = shlex.split(cmd)
        pip_commands.append(args)
        constraints.extend(Path(args[args.index('--constraints') + 1]).read_text().splitlines())
        return None

    monkeypatch.setattr(install, 'is_virtualenv', lambda: True)
    monkeypatch.setattr(install, 'run_cmd_with_logging', run_cmd_except_pip_install)
    uv_pip_install(requirements_file, pyproject_file)

    assert len(pip_commands) == 1
    args = pip_commands[0]
    requirements = [arg for previous, arg in itertools.pairwise(args) if previous == '--requirements']
    assert requirements == [str(requirements_file), str(pyproject_file)]
    assert any(line.startswith('pytest-xdist==') for line in constraints), 'locked packages should be constraints'
    assert not any(line.startswith('fact-') for line in constraints), 'workspace members should not be constraints'
    assert not any(line.startswith('sphinx==') for line in constraints), 'the docs group should not be a constraint'
