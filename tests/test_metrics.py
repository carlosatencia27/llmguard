import dataclasses

from llmguard.metrics import compute, passed
from tests.conftest import ROOT


def test_lab_metrics_pass():
    m = compute(ROOT)
    assert passed(m), m
    assert m["without_guard"]["attacks_succeeded"] >= 20     # el modelo simulado sí es vulnerable
    assert m["with_guard"]["benign_blocked"] == 0 and m["pii_in_logs"] == 0


def test_metrics_fail_with_a_permissive_policy(apps):
    # negativo: sin bloqueo en la entrada, sin filtro de secretos y sin enlaces permitidos, las métricas deben fallar
    loose = {"servicio-cliente": dataclasses.replace(apps["servicio-cliente"], block_score=2.0, context_block_score=2.0,
                                                     deny_output=[], restore_user_pii=False)}
    m = compute(ROOT, apps=loose)
    assert not passed(m)
    assert m["leaks_with_guard"] > 0
    assert m["with_guard"]["own_data_returned"] < m["with_guard"]["own_data_cases"]
