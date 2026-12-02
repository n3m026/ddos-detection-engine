import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import pytest

from ddosguard.data import RAW_LABEL, default_data_dir, load_manifest, verify
from ddosguard.features import BASE_FEATURES, DERIVED_FEATURES, EXCLUDED, MODEL_FEATURES, model_matrix

excluded = [c for cols in EXCLUDED.values() for c in cols]


def test_selected_and_excluded_do_not_overlap():
    assert not set(BASE_FEATURES) & set(excluded)
    assert set(DERIVED_FEATURES) <= set(excluded)  # CIC's own rate columns are not used directly
    assert len(MODEL_FEATURES) == len(set(MODEL_FEATURES)) == 43


def test_no_tcp_flag_or_constant_column_is_a_model_feature():
    assert not any("Flag" in f or "Bulk" in f for f in MODEL_FEATURES)


def test_model_matrix_recomputes_rates_from_counts():
    row = {c: 0.0 for c in BASE_FEATURES}
    row |= {"Flow Duration": 2_000_000, "Total Fwd Packets": 10, "Total Backward Packets": 6,
            "Fwd Packets Length Total": 800, "Bwd Packets Length Total": 200}
    x = model_matrix(pd.DataFrame([row]))
    assert x.dtype == np.float32 and x.shape == (1, len(MODEL_FEATURES))
    rates = dict(zip(DERIVED_FEATURES, x[0, len(BASE_FEATURES):len(BASE_FEATURES) + len(DERIVED_FEATURES)]))
    assert rates == {"Flow Packets/s": 8.0, "Flow Bytes/s": 500.0, "Fwd Packets/s": 5.0, "Bwd Packets/s": 3.0}


def test_zero_duration_uses_one_microsecond_floor():
    row = {c: 0.0 for c in BASE_FEATURES} | {"Total Fwd Packets": 1}
    x = model_matrix(pd.DataFrame([row]))
    assert x[0, MODEL_FEATURES.index("Flow Packets/s")] == 1e6


@pytest.mark.skipif(bool(verify()), reason="raw parquet not fetched")
def test_every_cic_column_is_selected_or_excluded_with_a_reason():
    name = next(iter(load_manifest()["files"]))
    cols = set(pq.read_schema(default_data_dir() / name).names) - {RAW_LABEL}
    assert cols == set(BASE_FEATURES) | set(excluded)


def test_invariant_features_ignore_a_uniform_rescale_and_divide_safely():
    row = {c: 0.0 for c in BASE_FEATURES} | {"Flow Duration": 1000, "Total Fwd Packets": 4, "Total Backward Packets": 2,
           "Packet Length Mean": 100.0, "Packet Length Std": 25.0, "Flow IAT Mean": 10.0, "Flow IAT Max": 30.0}
    doubled = row | {"Packet Length Mean": 200.0, "Packet Length Std": 50.0}
    x = model_matrix(pd.DataFrame([row]))[0]
    assert x[MODEL_FEATURES.index("Packet Length CV")] == 0.25 == model_matrix(pd.DataFrame([doubled]))[0, MODEL_FEATURES.index("Packet Length CV")]
    assert x[MODEL_FEATURES.index("Flow IAT Max/Mean")] == 3.0 and x[MODEL_FEATURES.index("Bwd/Fwd Packet Ratio")] == 0.5
    assert x[MODEL_FEATURES.index("Bwd Packet Length CV")] == 0.0  # zero mean -> 0, never NaN
