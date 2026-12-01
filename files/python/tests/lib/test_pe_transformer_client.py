import pytest
from unittest.mock import Mock
from src.lib.pe_transformer_client import register_host


@pytest.fixture
def pe_params():
    return {
        "name": "test_host",
        "description": "A test host",
        "token": "test_token",
        "host": "test_host.com",
        "transformer_id": "12345",
        "port": "8080",
    }


def test_register_host_success(monkeypatch, pe_params):
    mock_response = {"status": 200, "data": "Host registered successfully"}

    mock_call_rest_api = Mock(return_value=mock_response)

    monkeypatch.setattr(
        "src.lib.pe_transformer_client.call_rest_api", mock_call_rest_api
    )

    response = register_host(pe_params)
    assert response == mock_response
    mock_call_rest_api.assert_called_once_with(
        "test_host.com",
        "/vrs/v1/command/register-transformer/12345",
        port=8080,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Authentication": "test_token",
        },
        body='{"name": "test_host", "description": "A test host"}',
        cert_verify=1,
        cert_file=None,
        key_file=None,
        ca_cert=None
    )


def test_register_host_failure(monkeypatch, pe_params):
    mock_call_rest_api = Mock(return_value={"status": 500, "data": "Error occured"})
    monkeypatch.setattr(
        "src.lib.pe_transformer_client.call_rest_api", mock_call_rest_api
    )

    response = register_host(pe_params)
    assert response == {"status": 500, "data": "Error occured"}
    mock_call_rest_api.assert_called_once_with(
        "test_host.com",
        "/vrs/v1/command/register-transformer/12345",
        port=8080,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Authentication": "test_token",
        },
        body='{"name": "test_host", "description": "A test host"}',
        cert_verify=1,
        cert_file=None,
        key_file=None,
        ca_cert=None
    )
