"""Pruebas automáticas: python -m pytest -q"""
import asyncio

import pandas as pd

from ejecutar import run_system
from sma80211.features import build_dataset, window_features
from sma80211.frames import BEACON, BROADCAST, DEAUTH, QOS_DATA, normalize
from sma80211.models import train
from sma80211.synthetic import generate

AP = "02:00:00:00:00:01"


def _row(**kw):
    base = dict(ts=0.0, subtype=QOS_DATA, sa="aa", da="bb", bssid=AP, seq=0, frag=0, more_frag=0,
                protected=1, ds=1, rssi=-50, reason=0, amsdu=0, mfpc=0, mfpr=0, label="normal")
    base.update(kw)
    return base


def test_normaliza_campos_de_wireshark():
    raw = pd.DataFrame({"frame.time_epoch": ["1.5"], "wlan.fc.type_subtype": ["0x000c"],
                        "wlan.fc.protected": ["True"], "radiotap.dbm_antsignal": ["-40,-42"],
                        "Label": ["Deauth"]})
    df = normalize(raw, "Label")
    assert df.loc[0, "subtype"] == DEAUTH and df.loc[0, "protected"] == 1 and df.loc[0, "rssi"] == -40


def test_caracteristicas_deauth():
    g = pd.DataFrame([_row(subtype=BEACON, seq=100, rssi=-50, mfpr=0)] +
                     [_row(subtype=DEAUTH, da=BROADCAST, seq=3000, rssi=-30, reason=7) for _ in range(20)])
    f = window_features(g)
    assert f["n_deauth"] == 20 and f["bcast_ratio"] == 1.0
    assert f["rssi_gap"] == 20 and f["seq_gap"] > 1000 and f["pmf_required"] == 0


def test_caracteristicas_fragmentos_mixtos():
    g = pd.DataFrame([_row(sa="m1", seq=5, frag=0, more_frag=1, protected=1, ds=3, amsdu=1),
                      _row(sa="m1", seq=5, frag=1, more_frag=0, protected=0, ds=3, amsdu=1),
                      _row(sa="m1", seq=9, frag=1, more_frag=0, protected=1, ds=3)])
    f = window_features(g)
    assert f["mixed_prot_groups"] == 1 and f["orphan_frags"] == 1 and f["amsdu_on_4addr"] == 2


def test_pmf_se_actualiza_con_las_balizas():
    g_on = pd.DataFrame([_row(subtype=BEACON, mfpr=1)])
    g_off = pd.DataFrame([_row(subtype=BEACON, mfpr=0)])
    g_none = pd.DataFrame([_row()])
    assert window_features(g_on)["pmf_required"] == 1
    assert window_features(g_off, pmf_known=1)["pmf_required"] == 0
    assert window_features(g_none, pmf_known=1)["pmf_required"] == 1


def test_sistema_multiagente_de_punta_a_punta(tmp_path):
    bundle, report = train(build_dataset(generate(seconds_per_scenario=60, seed=1)))
    assert report["deauth"]["modelo_random_forest"]["recall"] > 0.8
    source = generate(seconds_per_scenario=20, seed=2).to_dict("records")
    bus, risk, response = asyncio.run(run_system(source, bundle, str(tmp_path / "a.jsonl"), 0, False))
    d = pd.DataFrame(risk.decisions)
    # E3: con PMF obligatorio, la desautenticación se clasifica como mitigada (nivel bajo)
    e3 = d[(d["escenario"] == "E3") & (d["label"] == "deauth")]
    assert (e3["nivel"] == "bajo").all() and (e3["amenaza"] == "deauth_mitigado").all()
    # E2: sin PMF, nivel medio o superior
    e2 = d[(d["escenario"] == "E2") & (d["label"] == "deauth")]
    assert e2["nivel"].isin(["medio", "alto", "critico"]).mean() > 0.9
    assert len(response.alerts) > 0
