from __future__ import annotations

import os
from multiprocessing import Event, Queue, Value
from pathlib import Path
from typing import NamedTuple, TypeVar

import pytest
from pydantic import BaseModel, ConfigDict

import config
from init_postgres import _init_users
from scheduler.analysis import AnalysisScheduler
from scheduler.analysis_status import AnalysisStatus
from scheduler.comparison_scheduler import ComparisonScheduler
from scheduler.unpacking_scheduler import UnpackingScheduler
from storage.db_connection import ReadOnlyConnection, ReadWriteConnection
from storage.db_interface_admin import AdminDbInterface
from storage.db_interface_backend import BackendDbInterface
from storage.db_interface_common import DbInterfaceCommon
from storage.db_interface_comparison import ComparisonDbInterface
from storage.db_interface_frontend import FrontEndDbInterface
from storage.db_interface_frontend_editing import FrontendEditingDbInterface
from storage.db_interface_stats import StatsUpdateDbInterface
from storage.db_interface_view_sync import ViewUpdater
from storage.db_setup import DbSetup
from storage.file_service import FileService
from storage.unpacking_locks import UnpackingLockManager
from test.common_helper import clear_test_tables, setup_test_tables
from test.integration.common import MockDbInterface as BackEndDbInterfaceMock

T = TypeVar('T')

#: Each pytest-xdist worker uses its own Redis DB, so this also limits the number of workers
REDIS_TEST_DBS = (11, 12, 13, 14)
#: Each pytest-xdist worker uses its own unpacking container ports, starting at this offset
UNPACKING_PORT_OFFSET_PER_WORKER = 10


def get_xdist_worker_index() -> int | None:
    """Returns the index of the pytest-xdist worker running the tests or ``None`` if they don't run in parallel."""
    worker_id = os.environ.get('PYTEST_XDIST_WORKER')  # set by pytest-xdist, e.g. "gw0"
    return None if worker_id is None else int(worker_id.removeprefix('gw'))


def get_postgres_test_db(postgres: config.Common.Postgres) -> str:
    """Each xdist worker uses its own PostgreSQL test DB (created by the ``_database_interfaces`` fixture)."""
    index = get_xdist_worker_index()
    return postgres.test_database if index is None else f'{postgres.test_database}_{index}'


def get_redis_test_db(redis: config.Common.Redis) -> int:
    """Each xdist worker uses its own Redis DB from :py:data:`REDIS_TEST_DBS`."""
    index = get_xdist_worker_index()
    if index is None:
        return redis.test_db
    test_db = REDIS_TEST_DBS[index]
    if test_db == redis.fact_db:
        raise ValueError(f'Redis DB {test_db} is the fact-db, but tests would clear it: change fact-db in the config')
    return test_db


def _assert_fixture_is_requested(request: pytest.FixtureRequest, fixture: str):
    # We cannot use request.getfixturevalue() to automatically load the fixture
    # since this might cause dependency loops.
    # What we actually need is sth like lazy loading a fixture.
    assert fixture in request.fixturenames, f'{request.fixturename} cannot be used without requiring {fixture}'


def merge_markers(request, name: str, dtype: type[T]) -> T:
    """Merge all markers from closest to farthest. Closer markers overwrite markers that are farther away.

    The marker must either get an instance of ``dtype`` as an argument or have one or more keyword arguments.
    The keyword arguments must be accepted by the ``dtype.__init__``.``

    :param request: The pytest request where the markers will be taken from.
    :param name: The name of the marker.
    :param dtype: The type that the marker should have. Must be an instance of ``pydantic.BaseModel`` or ``dict``.

    :return: An instance of ``dtype``.
    """
    _err = ValueError(
        f'The argument(s) to marker {name} must be either an instance of {dtype} or keyword arguments, not both.'
    )
    # Not well documented but iter_markers iterates from closest to farthest
    # https://docs.pytest.org/en/7.1.x/reference/reference.html?highlight=iter_markers#custom-marks
    marker_dict = {}
    for marker in reversed(list(request.node.iter_markers(name))):
        if marker.kwargs and marker.args:
            raise _err

        if marker.kwargs:
            marker_dict.update(marker.kwargs)
        elif marker.args:
            argument = marker.args[0]
            assert isinstance(argument, dtype)
            if isinstance(argument, dict):
                marker_dict.update(argument)
            elif isinstance(argument, BaseModel):
                marker_dict.update(argument.model_dump())
        else:
            raise _err
    return dtype(**marker_dict)


class DatabaseInterfaces(NamedTuple):
    common: DbInterfaceCommon
    backend: BackendDbInterface
    frontend: FrontEndDbInterface
    frontend_editing: FrontendEditingDbInterface
    admin: AdminDbInterface
    comparison: ComparisonDbInterface
    stats_update: StatsUpdateDbInterface


class MockDataStorage(BaseModel):
    model_config = ConfigDict(extra='allow')

    postgres_server: str
    postgres_port: int
    postgres_database: str
    postgres_test_database: str

    postgres_ro_user: str
    postgres_ro_pw: str

    postgres_rw_user: str
    postgres_rw_pw: str

    postgres_del_user: str
    postgres_del_pw: str

    postgres_admin_user: str
    postgres_admin_pw: str

    redis_fact_db: str
    redis_test_db: str
    redis_host: str
    redis_port: int


class ConfigCommonMock(BaseModel):
    """This class is a mock of :py:class:`config.Common` which only contains
    postgres and redis configuration.
    """

    model_config = ConfigDict(extra='forbid')

    postgres: config.Common.Postgres
    redis: config.Common.Redis


class MockIntercom:
    def __init__(self):
        self.deleted_files = []

    def delete_file(self, uid_list: list[str]):
        self.deleted_files.extend(uid_list)


@pytest.fixture(scope='session')
def _database_interfaces():
    """Creates the tables that backend needs.
    This is equivalent to executing ``init_postgres.py``.
    """
    # Since this fixture is session scope it cant use the function scoped fixture common_config.
    # To create the database we need the database section to be loaded.
    # We just patch it here.
    with pytest.MonkeyPatch.context() as mpk:
        config.load()
        test_db = get_postgres_test_db(config.common.postgres)
        redis_test_db = get_redis_test_db(config.common.redis)
        # Make sure to match the config here with the one in src/conftest.py:common_config
        assert config.common.postgres.database != config.common.postgres.test_database
        sections = {
            'postgres': {
                'server': config.common.postgres.server,
                'port': config.common.postgres.port,
                'database': test_db,
                'test-database': test_db,
                'ro-user': config.common.postgres.ro_user,
                'ro-pw': config.common.postgres.ro_pw,
                'rw-user': config.common.postgres.rw_user,
                'rw-pw': config.common.postgres.rw_pw,
                'del-user': config.common.postgres.del_user,
                'del-pw': config.common.postgres.del_pw,
                'admin-user': config.common.postgres.admin_user,
                'admin-pw': config.common.postgres.admin_pw,
            },
            'redis': {
                'fact-db': redis_test_db,  # Note: This is unused in testing
                'test-db': redis_test_db,  # Note: This is unused in production
                'host': config.common.redis.host,
                'port': config.common.redis.port,
            },
        }

        config._replace_hyphens_with_underscores(sections)
        common_cfg = ConfigCommonMock(**sections)

        mpk.setattr('config._common', common_cfg)

        postgres_setup = DbSetup(db_name='postgres', isolation_level='AUTOCOMMIT')
        if not postgres_setup.database_exists(test_db):
            postgres_setup.create_database(test_db)
            _init_users(postgres_setup, [test_db])

        db_setup = DbSetup()

        ro_connection = ReadOnlyConnection()
        rw_connection = ReadWriteConnection()

        common = DbInterfaceCommon(connection=ro_connection)
        backend = BackendDbInterface(connection=rw_connection)
        frontend = FrontEndDbInterface(connection=ro_connection)
        frontend_editing = FrontendEditingDbInterface(connection=rw_connection)
        comparison = ComparisonDbInterface(connection=rw_connection)
        admin = AdminDbInterface(intercom=MockIntercom())
        stats_update = StatsUpdateDbInterface(connection=rw_connection)
        assert common.connection.database == config.common.postgres.test_database

    setup_test_tables(db_setup)

    yield DatabaseInterfaces(common, backend, frontend, frontend_editing, admin, comparison, stats_update)

    clear_test_tables(db_setup)


@pytest.fixture
def database_interfaces(_database_interfaces) -> DatabaseInterfaces:
    """Returns an object containing all database interfaces.
    The database is emptied after this fixture goes out of scope.
    """
    try:
        yield _database_interfaces
    finally:
        with _database_interfaces.admin.get_read_write_session() as session:
            assert _database_interfaces.admin.connection.database == config.common.postgres.test_database
            # clear rows from test db between tests
            for table in reversed(_database_interfaces.admin.connection.base.metadata.sorted_tables):
                session.execute(table.delete())

        # clean intercom mock
        if hasattr(_database_interfaces.admin.intercom, 'deleted_files'):
            _database_interfaces.admin.intercom.deleted_files.clear()


@pytest.fixture
def analysis_status():
    status = AnalysisStatus()
    status.start()
    yield status
    status.shutdown()


@pytest.fixture
def common_db(database_interfaces) -> DbInterfaceCommon:
    """Convenience fixture. Equivalent to ``database_interfaces.common``."""
    return database_interfaces.common


@pytest.fixture
def backend_db(database_interfaces) -> BackendDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.backend``."""
    return database_interfaces.backend


@pytest.fixture
def frontend_db(database_interfaces) -> FrontEndDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.frontend``."""
    return database_interfaces.frontend


@pytest.fixture
def frontend_editing_db(database_interfaces) -> FrontendEditingDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.frontend_editing``."""
    return database_interfaces.frontend_editing


@pytest.fixture
def admin_db(database_interfaces) -> AdminDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.admin``."""
    return database_interfaces.admin


@pytest.fixture
def comparison_db(database_interfaces) -> ComparisonDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.comparison``."""
    return database_interfaces.comparison


@pytest.fixture
def stats_update_db(database_interfaces) -> StatsUpdateDbInterface:
    """Convenience fixture. Equivalent to ``database_interfaces.stats_update``."""
    return database_interfaces.stats_update


@pytest.fixture
def post_analysis_queue(request) -> Queue:
    """A Queue in which the arguments of :py:func:`AnalysisScheduler.post_analysis` are put whenever it is called."""
    _assert_fixture_is_requested(request, 'analysis_scheduler')
    return Queue()


@pytest.fixture
def pre_analysis_queue(request) -> Queue:
    """A Queue in which the arguments of :py:func:`AnalysisScheduler.pre_analysis` are put whenever it is called."""
    _assert_fixture_is_requested(request, 'analysis_scheduler')

    return Queue()


@pytest.fixture
def analysis_finished_event(request) -> Event:
    """An event that is set once the :py:func:`analysis_scheduler` has analyzed
    :py:attribute:`SchedulerTestConfig.items_to_analyze` items.

    .. note::

        :py:func:`Event.wait` does not raise an exception if the timeout was reached.

    .. seealso::

       The documentation of :py:class:`SchedulerTestConfig`."""
    _assert_fixture_is_requested(request, 'analysis_scheduler')

    return Event()


@pytest.fixture
def analysis_finished_counter() -> Value:
    """A :py:class:`Value` counting how many analyses are finished."""
    return Value('i', 0)


@pytest.fixture
def unpacking_lock_manager() -> UnpackingLockManager:
    _manager = UnpackingLockManager()
    yield _manager
    _manager.shutdown()


@pytest.fixture(name='test_config')
def scheduler_test_config(request) -> SchedulerTestConfig:
    return SchedulerTestConfig.get_instance_from_request(request)


def _store_file_if_it_does_not_exist(file_service, file_object):
    path = file_service.generate_path_from_uid(file_object.uid)
    if Path(path).exists():
        return
    file_service.store_file(file_object.file_path.read_bytes(), file_object.uid)


@pytest.fixture
def analysis_scheduler(  # noqa: PLR0913
    request,
    pre_analysis_queue,
    post_analysis_queue,
    analysis_finished_event,
    analysis_finished_counter,
    unpacking_lock_manager,
    test_config,
    analysis_status,
    monkeypatch,
) -> AnalysisScheduler:
    """Returns an instance of :py:class:`~scheduler.analysis.AnalysisScheduler`.
    The scheduler has some extra testing features. See :py:class:`SchedulerTestConfig` for the features.
    """

    monkeypatch.setattr('plugins.base.ViewUpdater', test_config.view_updater_class)
    monkeypatch.setattr('scheduler.analysis.scheduler.ViewUpdater', test_config.view_updater_class)
    monkeypatch.setattr('scheduler.analysis.plugin.FileService', test_config.file_service_class)
    _analysis_scheduler = AnalysisScheduler(
        post_analysis=lambda *_: None,
        unpacking_locks=unpacking_lock_manager,
        status=analysis_status,
    )

    file_service = test_config.file_service_class()
    start_analysis_of_object = _analysis_scheduler.start_analysis_of_object

    # FIXME Remove this. See also the unpacking_scheduler fixture
    def _start_analysis_of_object_wrapper(file_object):
        _store_file_if_it_does_not_exist(file_service, file_object)
        start_analysis_of_object(file_object)

    _analysis_scheduler.start_analysis_of_object = _start_analysis_of_object_wrapper

    _analysis_scheduler.db_backend_service = test_config.backend_db_class()

    def _pre_analysis_hook(fw):
        pre_analysis_queue.put(fw)
        if test_config.pipeline:
            _analysis_scheduler.db_backend_service.add_object(fw)

    _analysis_scheduler.pre_analysis = _pre_analysis_hook

    def _post_analysis_hook(*args):
        post_analysis_queue.put(args)
        analysis_finished_counter.value += 1
        # We use == here instead of >= to not set the thing when items_to_analyze is 0
        if analysis_finished_counter.value == test_config.items_to_analyze:
            analysis_finished_event.set()

        if test_config.pipeline:
            _analysis_scheduler.db_backend_service.add_analysis(*args)

    _analysis_scheduler.post_analysis = _post_analysis_hook

    if test_config.start_processes:
        _analysis_scheduler.start()

    yield _analysis_scheduler

    # Even if plugins are not started their constructors start a manager
    # FIXME this should only be called if test_config.start_processes is set
    _analysis_scheduler.shutdown()


@pytest.fixture
def post_unpack_queue(request) -> Queue:
    """A queue that is filled with the arguments of post_unpack of the unpacker"""
    _assert_fixture_is_requested(request, 'unpacking_scheduler')
    return Queue()


@pytest.fixture
def unpacking_finished_event(request) -> Event:
    """An event that triggers when the expected number of extractions are completed."""
    _assert_fixture_is_requested(request, 'unpacking_scheduler')
    return Event()


@pytest.fixture
def unpacking_finished_counter() -> Value:
    """A :py:class:`Value` counting how many extractions are finished."""
    return Value('i', 0)


@pytest.fixture
def unpacking_scheduler(
    request,
    post_unpack_queue,
    unpacking_lock_manager,
    test_config,
    unpacking_finished_event,
    unpacking_finished_counter,
    analysis_status,
) -> UnpackingScheduler:
    """Returns an instance of :py:class:`~scheduler.unpacking_scheduler.UnpackingScheduler`.
    The scheduler has some extra testing features. See :py:class:`SchedulerTestConfig` for the features.
    """
    if test_config.pipeline:
        _analysis_scheduler = request.getfixturevalue('analysis_scheduler')

    def _post_unpack_hook(fw):
        post_unpack_queue.put(fw)
        # the hook runs in several worker threads: without the lock, increments can get lost
        with unpacking_finished_counter.get_lock():
            unpacking_finished_counter.value += 1
            if unpacking_finished_counter.value == test_config.items_to_unpack:
                unpacking_finished_event.set()
        if test_config.pipeline:
            _analysis_scheduler.start_analysis_of_object(fw)

    file_service = test_config.file_service_class()

    _unpacking_scheduler = UnpackingScheduler(
        post_unpack=_post_unpack_hook,
        file_service=file_service,
        unpacking_locks=unpacking_lock_manager,
        db_interface=test_config.backend_db_class,
        status=analysis_status,
    )
    add_task = _unpacking_scheduler.add_task

    # FIXME Remove this
    def _add_task_wrapper(fw):
        # Test often create a FileObject and just set its path.
        # FACT expects all files to be in the storage.
        # To work around these contradictions we just store the files here.
        _store_file_if_it_does_not_exist(file_service, fw)
        add_task(fw)

    _unpacking_scheduler.add_task = _add_task_wrapper

    if test_config.start_processes:
        _unpacking_scheduler.start()

    yield _unpacking_scheduler

    if test_config.start_processes:
        _unpacking_scheduler.shutdown()


@pytest.fixture
def comparison_finished_event(request) -> Event:
    """The returned event is set once the comparison_scheduler is finished comparing.
    Note that the event must be reset if you want to do multiple comparisons in one test.

    .. note::

        :py:func:`Event.wait` does not raise an exception if the timeout was reached.
    """
    _assert_fixture_is_requested(request, 'comparison_scheduler')
    return Event()


@pytest.fixture
def comparison_scheduler(request, comparison_finished_event, test_config) -> ComparisonScheduler:
    """Returns an instance of :py:class:`~scheduler.comparison_scheduler.ComparisonScheduler`.
    The scheduler has some extra testing features. See :py:class:`SchedulerTestConfig` for the features.
    """
    _comparison_scheduler = ComparisonScheduler()

    _comparison_scheduler.db_interface = test_config.comparison_db_class()

    def _callback_hook():
        comparison_finished_event.set()

    _comparison_scheduler.callback = _callback_hook

    if test_config.start_processes:
        _comparison_scheduler.start()

    yield _comparison_scheduler

    if test_config.start_processes:
        _comparison_scheduler.shutdown()


class ViewUpdaterMock:
    def update_view(self, *_):
        pass


class SchedulerTestConfig(BaseModel):
    """A declarative class that describes the desired behavior for the fixtures :py:func:`~analysis_finished_event`,
     :py:func:`unpacking_scheduler` and :py:func:`comparison_scheduler`.

    The fixtures don't do any assertions, they MUST be done by the test using the fixtures.
    """

    #: Set the class that is used as :py:class:`~storage.db_interface_backend.BackendDbInterface`.
    #: This can be either a mocked class or the actual :py:class:`~storage.db_interface_backend.BackendDbInterface`.
    #: This is used by the :py:func:`analysis_scheduler`
    backend_db_class: type
    #: Set the class that is used as :py:class:`~storage.db_interface_comparison.ComparisonDbInterface`.
    #: This can be either a mocked class or the actual :py:class:`~storage.db_interface_comparison.ComparisonDbInterface`.  # noqa: E501
    #: This is used by the :py:func:`comparison_scheduler`
    comparison_db_class: type
    #: Set the class that is used as :py:class:`~storage.file_service.FileService`.
    #: This can be either a mocked class or the actual :py:class:`~storage.file_service.FileService`.
    #: This is used by the :py:func:`unpacking_scheduler` and the :py:func:`analysis_scheduler`.
    file_service_class: type
    #: Set the class that is used as :py:class:`~storage.db_interface_view_sync.ViewUpdater`.
    #: If you set this to the actual :py:class:`~storage.db_interface_view_sync.ViewUpdater` note that the fixture
    #: :py:func:`~test.conftest.database_interfaces` has to be executed before (e.g. by
    #: ``pytest.fixture(autouse=True)``) any of the scheduler fixtures.
    view_updater_class: type
    #: If set to ``True`` the :py:func:`unpacking_scheduler` and :py:func:`analysis_scheduler` are connected via their
    #: hooks.
    #: To be precise the analysis is started after unpacking.
    #: Also the objects to be analysed and the finished analysis is added to the backend database.
    pipeline: bool
    #: If set to ``False`` no processes will be started.
    start_processes: bool
    #: The number of items that the :py:class:`~scheduler.analysis.AnalysisScheduler` must analyze before
    #: :py:func:`analysis_finished_event` gets set.
    items_to_analyze: int = 0
    #: The number of items that the :py:class:`~scheduler.unpacking_scheduler.UnpackingScheduler` must extract before
    #: :py:func:`unpacking_finished_event` gets set.
    items_to_unpack: int = 0

    @staticmethod
    def Integration(**kwargs):  # noqa: N802
        return SchedulerTestConfig(
            **dict(
                {
                    'backend_db_class': BackendDbInterface,
                    'comparison_db_class': ComparisonDbInterface,
                    'file_service_class': FileService,
                    'view_updater_class': ViewUpdater,
                    'pipeline': False,
                    'start_processes': True,
                },
                **kwargs,
            )
        )

    @staticmethod
    def Unit(**kwargs):  # noqa: N802
        return SchedulerTestConfig(
            **dict(
                {
                    'backend_db_class': BackEndDbInterfaceMock,
                    'comparison_db_class': ComparisonDbInterface,
                    'file_service_class': FileService,
                    'view_updater_class': ViewUpdaterMock,
                    'pipeline': False,
                    'start_processes': False,
                },
                **kwargs,
            )
        )

    @staticmethod
    def Acceptance(**kwargs):  # noqa: N802
        return SchedulerTestConfig(
            **dict(
                {
                    'backend_db_class': BackendDbInterface,
                    'comparison_db_class': ComparisonDbInterface,
                    'file_service_class': FileService,
                    'view_updater_class': ViewUpdaterMock,
                    'pipeline': True,
                    'start_processes': True,
                },
                **kwargs,
            )
        )

    @staticmethod
    def get_instance_from_request(request: pytest.FixtureRequest) -> SchedulerTestConfig:
        err = ValueError(f'{request.module} is neither a unit, acceptance nor integration test')

        test_config_dict = merge_markers(request, 'SchedulerTestConfig', dict)

        modules = request.module.__name__.split('.')
        if len(modules) < 2:  # noqa: PLR2004
            raise err
        test_type = modules[1]

        if test_type == 'unit':
            return SchedulerTestConfig.Unit(**test_config_dict)
        elif test_type == 'acceptance':  # noqa: RET505
            return SchedulerTestConfig.Acceptance(**test_config_dict)
        elif test_type == 'integration':
            return SchedulerTestConfig.Integration(**test_config_dict)
        else:
            raise err


@pytest.fixture
def file_service() -> FileService:
    return FileService()
