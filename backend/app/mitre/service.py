import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "mitre_attack.json"


@lru_cache
def _data() -> dict[str, Any]:
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def source_info() -> dict[str, str]:
    return _data()["source"]


def list_tactics() -> list[dict[str, Any]]:
    return list(_data()["tactics"])


def _tactics_by_id() -> dict[str, dict[str, Any]]:
    return {tactic["id"]: tactic for tactic in _data()["tactics"]}


def list_techniques(tactic_id: str | None = None) -> list[dict[str, Any]]:
    techniques = _data()["techniques"]
    if tactic_id is not None:
        techniques = [t for t in techniques if tactic_id in t["tactics"]]
    return [_with_tactic_names(technique) for technique in techniques]


def get_technique(technique_id: str) -> dict[str, Any] | None:
    for technique in _data()["techniques"]:
        if technique["id"].upper() == technique_id.upper():
            return _with_tactic_names(technique)
    return None


def _with_tactic_names(technique: dict[str, Any]) -> dict[str, Any]:
    tactics = _tactics_by_id()
    return {
        **technique,
        "tactics": [
            {"id": tactic_id, "name": tactics[tactic_id]["name"]}
            for tactic_id in technique["tactics"]
            if tactic_id in tactics
        ],
    }


def list_mappings(kind: str | None = None) -> list[dict[str, Any]]:
    mappings = _data()["mappings"]
    return [m for m in mappings if kind is None or m["kind"] == kind]


def describe(technique_ids: list[str]) -> list[dict[str, Any]]:
    """Details for technique IDs found on alerts and incidents.

    Every technique on an alert comes from a rule's mapping, so each one is
    reported as an observed mapping. Unknown IDs are skipped (and logged).
    """
    described = []
    for technique_id in technique_ids:
        technique = get_technique(technique_id)
        if technique is None:
            logger.warning("Unknown MITRE technique %s", technique_id)
            continue
        described.append({**technique, "mapping_type": "observed"})
    return described