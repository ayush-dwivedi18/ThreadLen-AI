"""
ThreadLen AI - Real-time AI Threat Classifier & XAI Explainer
Performs inference and extracts Explainable AI evidence tokens.
"""

import os
import joblib
import numpy as np
from backend.ai_engine.feature_extractor import extract_threat_features
from backend.ai_engine.model_trainer import MODEL_SAVE_PATH, train_threat_detection_model

_MODEL_CACHE = None

def get_model():
    """Loads and caches the serialized model bundle."""
    global _MODEL_CACHE
    if _MODEL_CACHE is None:
        if not os.path.exists(MODEL_SAVE_PATH):
            train_threat_detection_model()
        _MODEL_CACHE = joblib.load(MODEL_SAVE_PATH)
    return _MODEL_CACHE

def classify_email(subject: str, body: str, sender: str = "", has_attachment: bool = False, attachments: list = None):
    """
    Classifies email text and returns predictions, probabilities, and XAI evidence.
    """
    bundle = get_model()
    clf = bundle["model"]
    tfidf = bundle["tfidf"]
    classes = bundle["classes"]
    
    full_text = f"{subject or ''} {body or ''}"
    
    # Extract features
    feat_dict, xai_tokens = extract_threat_features(subject, body, sender, has_attachment, attachments)
    
    X_text = tfidf.transform([full_text]).toarray()
    X_extra = np.array([list(feat_dict.values())])
    X_comb = np.hstack([X_text, X_extra])
    
    pred_label = clf.predict(X_comb)[0]
    probs = clf.predict_proba(X_comb)[0]
    
    prob_dict = {cls_name: round(float(probs[i]), 4) for i, cls_name in enumerate(classes)}
    
    # Calculate AI Threat Score (0-100)
    # If ham, threat is low; if phishing/bec/malware, threat is high
    ham_prob = prob_dict.get("ham", 0.0)
    ai_threat_score = round((1.0 - ham_prob) * 100, 1)
    
    # Refine classification label if strong threat indicators present
    if feat_dict["mismatched_executive"] > 0.5 and pred_label == "ham":
        pred_label = "bec"
        ai_threat_score = max(ai_threat_score, 82.0)
    elif feat_dict["risky_attachment"] > 0.5 and pred_label == "ham":
        pred_label = "malware"
        ai_threat_score = max(ai_threat_score, 88.0)
        
    return {
        "predicted_label": pred_label,
        "ai_threat_score": ai_threat_score,
        "probabilities": prob_dict,
        "features": feat_dict,
        "xai_tokens": xai_tokens
    }
