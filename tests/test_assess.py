import pandas as pd

from vulnminer.semma.assess import overfitting_table


class FixedPredictor:
    def __init__(self, predictions):
        self.predictions = predictions

    def predict(self, samples):
        return [self.predictions[sample] for sample in samples]


def _partition(prefix):
    return pd.DataFrame({
        "code_snippet": [f"{prefix}-vulnerable", f"{prefix}-safe"],
        "cwe_id": ["CWE-89", "NONE"],
        "template_id": [f"{prefix}-1", f"{prefix}-2"],
    })


def test_validation_uses_model_fitted_without_validation_data():
    train_model = FixedPredictor({
        "train-vulnerable": "CWE-89",
        "train-safe": "NONE",
        "val-vulnerable": "CWE-89",
        "val-safe": "NONE",
    })
    final_model = FixedPredictor({
        "train-vulnerable": "CWE-89",
        "train-safe": "NONE",
        "val-vulnerable": "NONE",
        "val-safe": "CWE-89",
        "test-vulnerable": "NONE",
        "test-safe": "CWE-89",
    })

    result = overfitting_table(
        train_model, final_model, _partition("train"), _partition("val"), _partition("test")
    ).set_index("particion")

    assert result.loc["val", "accuracy"] == 1
    assert result.loc["test", "accuracy"] == 0
