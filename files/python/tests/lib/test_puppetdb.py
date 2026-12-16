import json
from unittest.mock import patch

from lib.puppetdb import kernel_releases

PARAMS = dict(host="pe.example", ca_cert="ca", cert_file="cert", key_file="key")


@patch("lib.puppetdb.ssl.create_default_context")
@patch("lib.puppetdb.http.client.HTTPSConnection")
def test_kernel_facts(connection, context):
    conn = connection.return_value
    response = conn.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps([
        {"certname": "a", "facts.kernelrelease": "kernel-a", "timestamp": "2026-01-02T00:00:00Z"},
        {"certname": "b", "facts.kernelrelease": "kernel-b", "timestamp": "2025-12-30T00:00:00Z"},
    ])
    with patch("lib.puppetdb.time.time", return_value=1767312100):
        assert kernel_releases(PARAMS, ["b", "a"]) == {"a": "kernel-a"}
    assert json.loads(conn.request.call_args.args[2])["query"][2] == ["in", "certname", ["array", ["a", "b"]]]
    context.return_value.load_cert_chain.assert_called_once_with("cert", "key")
    conn.close.assert_called_once()


@patch("lib.puppetdb.ssl.create_default_context", side_effect=OSError("unavailable"))
def test_unavailable_puppetdb(context):
    assert kernel_releases(PARAMS, ["a"]) == {}
