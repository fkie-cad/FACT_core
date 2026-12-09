import pytest

from storage.redis_status_interface import RedisStatusInterface

EMPTY_RESULT = {'current_analyses': {}, 'recently_finished_analyses': {}}
TEST_RESULT = {'current_analyses': {'foo': {}}, 'recently_finished_analyses': {'bar': {}}}


@pytest.fixture
def status_interface():
    interface = RedisStatusInterface()
    interface.redis.redis.flushdb()  # scheduler tests leave the analysis status in Redis
    yield interface
    interface.redis.redis.flushdb()


def test_redis_status_interface(status_interface):
    assert status_interface.get_analysis_status() == EMPTY_RESULT

    status_interface.set_analysis_status(TEST_RESULT)
    assert status_interface.get_analysis_status() == TEST_RESULT
