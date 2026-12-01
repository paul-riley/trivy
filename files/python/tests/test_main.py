import sys
import os
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from src.main import handle_registration


def test_handle_registration_defaults():
    params = {
        "name": "value",
        "description": "value",
        "token": "value",
        "host": "value",
        "port": 1,
        "endpoint": "value",
        "transformer_id": 1,
    }
    result = handle_registration(params)
    print(result)
    assert result == {"status": 500, "data": "Error occured"}
