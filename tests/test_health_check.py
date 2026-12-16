from scripts.health_check import pipeline_status


def test_pipeline_status():
    result = pipeline_status()

    assert result == "DevSecOps pipeline environment is ready"