import json
import pytest
from unittest.mock import patch

from lib.puppetdb import patch_facts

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
        assert patch_facts(PARAMS, ["b", "a"], pe_adv_patch_available=False, ignore_old_kernels=True) == ({"a": "kernel-a"}, None)
    assert json.loads(conn.request.call_args.args[2])["query"][2] == ["in", "certname", ["array", ["a", "b"]]]
    context.return_value.load_cert_chain.assert_called_once_with("cert", "key")
    conn.close.assert_called_once()


@patch("lib.puppetdb.ssl.create_default_context", side_effect=OSError("unavailable"))
def test_unavailable_puppetdb(context):
    assert patch_facts(PARAMS, ["a"], pe_adv_patch_available=False, ignore_old_kernels=True) == ({}, None)
    with pytest.raises(RuntimeError):
        patch_facts(PARAMS, ["a"], pe_adv_patch_available=True, ignore_old_kernels=True)


@patch("lib.puppetdb.ssl.create_default_context")
@patch("lib.puppetdb.http.client.HTTPSConnection")
def test_package_lookup(connection, context):
    response = connection.return_value.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps([
        {"certname": "a", "facts.pe_patch.package_updates": ["nss.x86_64", "curl", "Update (KB5012170)"],
         "timestamp": "2026-01-02T00:00:00Z"},
        {"certname": "b", "facts.pe_patch.package_updates": [], "timestamp": "2026-01-02T00:00:00Z"},
    ])
    with patch("lib.puppetdb.time.time", return_value=1767312100):
        assert patch_facts(PARAMS, ["a", "b"], pe_adv_patch_available=True, ignore_old_kernels=False) == (
            {}, {"a": {"nss", "curl", "5012170"}, "b": set()})
    with patch("lib.puppetdb.time.time", return_value=1767512100), pytest.raises(RuntimeError):
        patch_facts(PARAMS, ["a", "b"], pe_adv_patch_available=True, ignore_old_kernels=False)


def test_filters_disabled_no_puppetdb():
    assert patch_facts({}, ["a"], pe_adv_patch_available=False, ignore_old_kernels=False) == ({}, None)
