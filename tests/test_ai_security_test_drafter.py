import pytest

from scripts.ai_security_test_drafter import validate_test_source


def test_accepts_simple_pytest_source():
    validate_test_source("def test_example():\n    assert 1 == 1\n")


@pytest.mark.parametrize("source", [
    "import subprocess\ndef test_bad():\n    assert True\n",
    "import socket\ndef test_bad():\n    assert True\n",
    "def test_bad():\n    eval('1 + 1')\n",
])
def test_rejects_unsafe_generated_source(source):
    with pytest.raises(ValueError):
        validate_test_source(source)


def test_requires_test_function():
    with pytest.raises(ValueError, match="pytest test function"):
        validate_test_source("VALUE = 1\n")
