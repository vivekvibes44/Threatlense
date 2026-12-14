from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from sklearn.metrics import roc_auc_score

from app.detection.ml.features import WindowFeatures
from app.models.security_event import BENIGN_LABEL


def label_windows(
    windows: Sequence[WindowFeatures], event_labels: Mapping[int, str | None]
) -> list[str | None]:
    """Ground-truth label for each window, taken from the simulator.

    A window is "benign" only if every labelled event in it is benign;
    otherwise it carries the most common attack label. Windows with no labelled
    events get None and are excluded from evaluation.
    """
    labels: list[str | None] = []
    for window in windows:
        known = [
            label for event_id in window.event_ids if (label := event_labels.get(event_id))
        ]
        if not known:
            labels.append(None)
            continue
        attacks = [label for label in known if label != BENIGN_LABEL]
        labels.append(Counter(attacks).most_common(1)[0][0] if attacks else BENIGN_LABEL)
    return labels


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def evaluate_predictions(
    labels: Sequence[str], flagged: Sequence[bool], raw_scores: Sequence[float]
) -> dict[str, Any]:
    """Compare what the model flagged with the ground truth.

    "Positive" means an attack window. Precision answers "of the windows we
    flagged, how many were attacks?"; recall answers "of the attack windows,
    how many did we flag?".
    """
    tp = fp = tn = fn = 0
    per_scenario: dict[str, dict[str, int]] = defaultdict(lambda: {"windows": 0, "detected": 0})
    for label, is_flagged in zip(labels, flagged, strict=True):
        if label != BENIGN_LABEL:
            per_scenario[label]["windows"] += 1
            if is_flagged:
                tp += 1
                per_scenario[label]["detected"] += 1
            else:
                fn += 1
        elif is_flagged:
            fp += 1
        else:
            tn += 1

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and precision + recall > 0
        else None
    )

    auc = None
    if tp + fn > 0 and fp + tn > 0:
        # Lower raw score = more anomalous, so negate it for the "attack" ranking.
        auc = round(
            float(
                roc_auc_score(
                    [int(label != BENIGN_LABEL) for label in labels],
                    [-score for score in raw_scores],
                )
            ),
            4,
        )

    return {
        "evaluated_windows": len(labels),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
        "roc_auc": auc,
        "per_scenario": {
            name: {**counts, "recall": _ratio(counts["detected"], counts["windows"])}
            for name, counts in sorted(per_scenario.items())
        },
    }