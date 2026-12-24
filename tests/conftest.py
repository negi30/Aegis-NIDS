import pytest

from src.models.ml_engine import MLEngine


@pytest.fixture(scope="session")
def engine():
    return MLEngine()
