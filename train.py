"""
train.py -- Train and evaluate the Threat Intel NLP baseline.

Part 1: IOC extraction
  Runs the regex extractor from extract.py against every report and compares
  found IOCs to the ground-truth IOCs embedded by generate_data.py.
  Reports per-type and overall precision / recall.

Part 2: Report classification
  TfidfVectorizer + LogisticRegression to classify reports as
  phishing / malware / apt.
  Prints accuracy, per-class precision/recall/F1.

Saves the trained classifier pipeline to classifier.joblib.

Usage:
  python train.py
"""

import joblib
from collections import defaultdict

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.pipeline import Pipeline

from generate_data import load_dataset
from extract import extract_iocs


# ---------------------------------------------------------------------------
# Part 1: IOC extraction evaluation
# ---------------------------------------------------------------------------

def _set_of_iocs(ioc_dict: dict) -> set:
    """Flatten an IOC dict to a set of (type, value) pairs."""
    out = set()
    for ioc_type, values in ioc_dict.items():
        for v in values:
            out.add((ioc_type, v.lower()))
    return out


def evaluate_extractor(texts, gt_iocs):
    """
    Compare extract_iocs() output against ground-truth for each report.
    Returns (precision, recall) as floats in [0, 1].
    """
    total_tp = 0
    total_fp = 0
    total_fn = 0

    per_type_tp = defaultdict(int)
    per_type_fp = defaultdict(int)
    per_type_fn = defaultdict(int)

    for text, gt in zip(texts, gt_iocs):
        found = _set_of_iocs(extract_iocs(text))
        truth = _set_of_iocs(gt)

        tp = found & truth
        fp = found - truth
        fn = truth - found

        total_tp += len(tp)
        total_fp += len(fp)
        total_fn += len(fn)

        for ioc_type, val in tp:
            per_type_tp[ioc_type] += 1
        for ioc_type, val in fp:
            per_type_fp[ioc_type] += 1
        for ioc_type, val in fn:
            per_type_fn[ioc_type] += 1

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    recall    = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0

    print("=" * 55)
    print("PART 1: IOC Extraction vs Ground Truth")
    print("=" * 55)
    print("{:<10} {:>6} {:>6} {:>6}  {:>9} {:>8}".format(
        "Type", "TP", "FP", "FN", "Precision", "Recall"))
    print("-" * 55)
    for t in ["ipv4", "domain", "url", "md5", "sha1", "sha256", "cve"]:
        tp = per_type_tp[t]
        fp = per_type_fp[t]
        fn = per_type_fn[t]
        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        print("{:<10} {:>6} {:>6} {:>6}  {:>8.3f}  {:>8.3f}".format(
            t, tp, fp, fn, p, r))
    print("-" * 55)
    print("{:<10} {:>6} {:>6} {:>6}  {:>8.3f}  {:>8.3f}".format(
        "OVERALL", total_tp, total_fp, total_fn, precision, recall))
    print()
    return precision, recall


# ---------------------------------------------------------------------------
# Part 2: Report classification
# ---------------------------------------------------------------------------

def train_classifier(texts, labels):
    """
    Train a TF-IDF + LogisticRegression pipeline.
    Returns the fitted pipeline.
    """
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=5000,
            sublinear_tf=True,
        )),
        ("clf", LogisticRegression(
            max_iter=1000,
            random_state=42,
            C=1.0,
        )),
    ])

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    print("=" * 55)
    print("PART 2: Report Category Classification")
    print("=" * 55)
    print("Accuracy: {:.3f}".format(accuracy_score(y_test, y_pred)))
    print()
    print(classification_report(y_test, y_pred,
                                target_names=sorted(set(labels))))
    return pipeline


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("Loading dataset...")
    texts, labels, gt_iocs = load_dataset()
    print("  {} reports, {} categories\n".format(len(texts), len(set(labels))))

    evaluate_extractor(texts, gt_iocs)

    pipeline = train_classifier(texts, labels)

    out_path = "classifier.joblib"
    joblib.dump(pipeline, out_path)
    print("Classifier saved to {}.".format(out_path))


if __name__ == "__main__":
    main()
