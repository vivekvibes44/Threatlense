# ML anomaly detection

An Isolation Forest (scikit-learn) finds source addresses whose behaviour in a 60-second window differs
from normal. It complements the rules: it can flag unusual activity no rule describes, at the cost of
explainability.

## Features (per source address, per 60-second window)
Nine numbers: event count, failed logins, successful logins, distinct usernames, distinct destination
addresses, distinct destination ports, distinct assets, bytes transferred, and share of failures.

## Training
1. An administrator calls `POST /api/anomaly-detection/train`.
2. Windows are built from stored events. Windows containing simulator-labelled attack events are removed
   from the **training** set only, so the model learns normal behaviour.
3. The model is fitted (contamination 0.02 by default) and a score threshold is chosen from a percentile.
4. The model is saved under `ml_models/` (ignored by Git) with metadata in `ml_model_metadata`.

## Evaluation
`POST /models/{id}/evaluate` scores held-out windows against simulator labels and reports precision, recall,
F1, false-positive rate and ROC-AUC, overall and per scenario. Labels exist only because the data is
simulated; real systems rarely have them. Labels are never used at detection time.

## Detection
When a model is active, each new batch is scored. Windows beyond the threshold become `ml_anomaly` alerts with
the top contributing features in the alert details.

## Limitations
- Quality depends on the simulator's definition of "normal"; real networks differ.
- Slow attacks that look normal per window are missed.
- Metrics from simulated data show the pipeline works, not that it would work on production traffic.
- Models are retrained manually; there is no drift monitoring.