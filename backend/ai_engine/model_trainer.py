"""
ThreadLen AI - Model Training & Evaluation Engine
Trains an ensemble ML classifier on real online & curated forensic datasets.
"""

import os
import joblib
import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from backend.ai_engine.dataset_fetcher import fetch_and_build_dataset, DATASET_PATH
from backend.ai_engine.feature_extractor import extract_threat_features

MODELS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models")
os.makedirs(MODELS_DIR, exist_ok=True)
MODEL_SAVE_PATH = os.path.join(MODELS_DIR, "threatlen_model.joblib")
METRICS_SAVE_PATH = os.path.join(MODELS_DIR, "model_metrics.json")

def train_threat_detection_model():
    """Trains the NLP + Forensic feature ensemble model."""
    print("[*] Loading dataset for model training...")
    if not os.path.exists(DATASET_PATH):
        df = fetch_and_build_dataset()
    else:
        df = pd.read_csv(DATASET_PATH)

    df["full_text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    
    # 1. TF-IDF Vectorizer for deep text semantics
    tfidf = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        sublinear_tf=True,
        stop_words="english"
    )
    
    X_tfidf = tfidf.fit_transform(df["full_text"]).toarray()
    
    # 2. Extract engineered forensic features
    extra_features = []
    for _, row in df.iterrows():
        feat_dict, _ = extract_threat_features(
            str(row.get("subject", "")),
            str(row.get("body", "")),
            str(row.get("sender", "")),
            bool(row.get("has_attachment", 0))
        )
        extra_features.append(list(feat_dict.values()))
        
    X_extra = np.array(extra_features)
    X_combined = np.hstack([X_tfidf, X_extra])
    
    # Labels
    y = df["label"].values
    
    # Train-test split
    X_train, X_test, y_train, y_test = train_test_split(
        X_combined, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Train Random Forest / Extra Trees Classifier
    clf = RandomForestClassifier(
        n_estimators=120,
        max_depth=20,
        random_state=42,
        class_weight="balanced"
    )
    clf.fit(X_train, y_train)
    
    # Evaluate
    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)
    
    print("==================================================")
    print(f"[+] Model Training Complete!")
    print(f"    - Accuracy:  {acc * 100:.2f}%")
    print(f"    - Precision: {prec * 100:.2f}%")
    print(f"    - Recall:    {rec * 100:.2f}%")
    print(f"    - F1 Score:  {f1 * 100:.2f}%")
    print("==================================================")
    
    model_package = {
        "model": clf,
        "tfidf": tfidf,
        "classes": clf.classes_.tolist(),
        "metrics": {
            "accuracy": round(float(acc), 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1": round(float(f1), 4),
            "dataset_size": len(df),
            "classes": clf.classes_.tolist()
        }
    }
    
    joblib.dump(model_package, MODEL_SAVE_PATH)
    print(f"[+] Saved model bundle to: {MODEL_SAVE_PATH}")
    return model_package["metrics"]

if __name__ == "__main__":
    train_threat_detection_model()
