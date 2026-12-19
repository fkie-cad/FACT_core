from http import HTTPStatus

import pytest

from test.common_helper import TEST_FW, TEST_TEXT_FILE, CommonDatabaseMock


def test_app_download_raw_invalid(test_client):
    rv = test_client.get('/download/invalid_uid')
    assert rv.status_code == HTTPStatus.NOT_FOUND
    assert b'File not found in database: invalid_uid' in rv.data


def test_app_download_raw_error(test_client):
    rv = test_client.get('/download/error')
    assert rv.status_code == HTTPStatus.NOT_FOUND
    assert b'<strong>Error!</strong>  file not found' in rv.data


class DbMock(CommonDatabaseMock):
    def get_analysis(self, uid, plugin):
        return {'mime': 'application/x-foobar'}

    def is_firmware(self, uid):
        return uid == TEST_FW.uid

    def get_file_name(self, uid):
        if uid == TEST_FW.uid:
            return TEST_FW.file_name
        if uid == TEST_TEXT_FILE.uid:
            return TEST_TEXT_FILE.file_name
        raise RuntimeError('This line should not be reached')


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_app_download_raw(test_client):
    rv = test_client.get(f'/download/{TEST_FW.uid}')
    assert TEST_FW.file_path.read_bytes() in rv.data
    assert 'attachment; filename=test.zip' in rv.headers['Content-Disposition']
    assert rv.headers['Content-Type'] == 'application/x-foobar'


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_app_download_missing_mime(test_client, monkeypatch):
    monkeypatch.setattr(DbMock, 'get_analysis', lambda *_: None)  # simulate missing file type analysis
    rv = test_client.get(f'/download/{TEST_TEXT_FILE.uid}')
    assert TEST_TEXT_FILE.file_path.read_bytes() in rv.data
    assert rv.headers['Content-Type'] == 'text/plain', 'MIME data should be generated if the DB entry is missing'


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_app_tar_download(test_client):
    rv = test_client.get(f'/tar-download/{TEST_FW.uid}')
    assert TEST_FW.file_path.read_bytes() in rv.data
    assert 'attachment; filename=test.zip' in rv.headers['Content-Disposition']
    assert rv.headers['Content-Type'] == 'application/gzip'


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_app_recursive_tar_download(test_client):
    rv = test_client.get(f'/recursive-tar-download/{TEST_FW.uid}')
    assert TEST_FW.file_path.read_bytes() in rv.data
    assert 'attachment; filename=test.zip.tar.gz' in rv.headers['Content-Disposition']
    assert rv.headers['Content-Type'] == 'application/gzip'


@pytest.mark.WebInterfaceUnitTestConfig(database_mock_class=DbMock)
def test_app_recursive_tar_download_not_firmware(test_client):
    rv = test_client.get(f'/recursive-tar-download/{TEST_TEXT_FILE.uid}')
    assert rv.status_code == HTTPStatus.BAD_REQUEST
    assert b'only available for firmware' in rv.data
