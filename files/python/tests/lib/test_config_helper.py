import pytest
from unittest.mock import patch, MagicMock
from lib.config_helper import load_transformer_parameters, decrypt


@pytest.fixture
def mock_config():
    return {"transformer": {"param1": "value1", "param2": "value2 PKCS7"}}


def test_load_transformer_parameters_section_not_found():
    with patch("lib.config_helper.configparser.ConfigParser.read"), patch(
        "lib.config_helper.configparser.ConfigParser.__contains__", return_value=False
    ):
        with pytest.raises(ValueError):
            load_transformer_parameters(section="nonexistent_section")


def test_decrypt():
    with patch(
        "lib.config_helper.run", return_value=MagicMock(stdout="decrypted_value\n")
    ):
        decrypted_value = decrypt("encrypted_value PKCS7")
        assert decrypted_value == "decrypted_value"


def test_decrypt_exception():
    with patch("lib.config_helper.run", side_effect=Exception("Decryption error")):
        decrypted_value = decrypt("invalid_value PKCS7")
        assert decrypted_value is None
