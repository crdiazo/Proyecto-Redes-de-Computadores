"""Entrenamiento, evaluación y línea base de reglas (fases 4 y 5 de CRISP-DM)."""
from __future__ import annotations

import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from .features import ALL_FEATURES, DEAUTH_FEATURES, FRAG_FEATURES

TARGETS = {"deauth": DEAUTH_FEATURES, "frag": FRAG_FEATURES}


def baseline_predict(df: pd.DataFrame) -> dict[str, np.ndarray]:
    """Reglas fijas tipo IDS de firmas, para comparar con el modelo (como en [5])."""
    return {
        "deauth": (df["deauth_rate"] >= 10).astype(int).values,
        "frag": ((df["mixed_prot_groups"] > 0) | (df["orphan_frags"] > 1)).astype(int).values,
    }


def _metrics(y, pred, proba=None) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    m = {
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred, zero_division=0), 4),
        "f1": round(f1_score(y, pred, zero_division=0), 4),
        "fpr": round(fp / max(fp + tn, 1), 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if proba is not None and len(set(y)) > 1:
        m["roc_auc"] = round(roc_auc_score(y, proba), 4)
    return m


def split(ds: pd.DataFrame, test_size: float = 0.3, seed: int = 42):
    """Partición por bloques de 20 ventanas: evita que ventanas vecinas de una
    misma ráfaga queden a la vez en entrenamiento y en prueba."""
    groups = ds["win"] // 20
    tr, te = next(GroupShuffleSplit(1, test_size=test_size, random_state=seed).split(ds, groups=groups))
    return ds.iloc[tr], ds.iloc[te]


def train(ds: pd.DataFrame, seed: int = 42) -> tuple[dict, dict]:
    ds = ds[ds["label"] != "other"].reset_index(drop=True)
    train_df, test_df = split(ds, seed=seed)
    bundle, report = {"features": TARGETS, "all_features": ALL_FEATURES}, {}
    base = baseline_predict(test_df)

    for target, feats in TARGETS.items():
        y_tr = (train_df["label"] == target).astype(int)
        y_te = (test_df["label"] == target).astype(int)
        clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                     min_samples_leaf=2, random_state=seed, n_jobs=-1)
        clf.fit(train_df[feats], y_tr)
        proba = clf.predict_proba(test_df[feats])[:, 1]
        bundle[target] = clf
        report[target] = {
            "modelo_random_forest": _metrics(y_te, (proba >= 0.5).astype(int), proba),
            "linea_base_reglas": _metrics(y_te, base[target]),
            "importancia_caracteristicas": dict(sorted(
                zip(feats, np.round(clf.feature_importances_, 4).tolist()),
                key=lambda kv: -kv[1])),
            "ventanas_prueba": int(len(y_te)), "positivas_prueba": int(y_te.sum()),
        }

    # Detector no supervisado entrenado SOLO con tráfico normal (amenazas no vistas)
    iso = IsolationForest(n_estimators=200, contamination=0.02, random_state=seed)
    iso.fit(train_df.loc[train_df["label"] == "normal", ALL_FEATURES])
    bundle["iforest"] = iso
    flagged = (iso.predict(test_df[ALL_FEATURES]) == -1).astype(int)
    y_any = (test_df["label"] != "normal").astype(int)
    report["anomalia_isolation_forest"] = _metrics(y_any, flagged)
    report["resumen_dataset"] = ds["label"].value_counts().to_dict()
    return bundle, report


def save(bundle: dict, report: dict, model_path: str, report_path: str):
    joblib.dump(bundle, model_path)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
