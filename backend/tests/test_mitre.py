from app.detection.defaults import DEFAULT_RULES
from app.mitre import service as mitre
from app.simulator.scenarios import SCENARIO_INFO, SCENARIO_KEYS


def test_every_rule_maps_only_to_known_techniques():
    for rule in DEFAULT_RULES:
        for technique_id in rule["mitre_techniques"]:
            assert mitre.get_technique(technique_id) is not None, (rule["rule_key"], technique_id)


def test_rule_mappings_match_the_rule_definitions():
    mappings = {m["key"]: m["techniques"] for m in mitre.list_mappings("rule")}
    for rule in DEFAULT_RULES:
        if rule["mitre_techniques"]:
            assert mappings[rule["rule_key"]] == rule["mitre_techniques"]
        else:
            assert rule["rule_key"] not in mappings  # no technique is invented


def test_every_scenario_is_mapped_and_matches_its_description():
    mappings = {m["key"]: m["techniques"] for m in mitre.list_mappings("scenario")}

    assert set(mappings) == set(SCENARIO_KEYS)
    for key in SCENARIO_KEYS:
        assert mappings[key] == SCENARIO_INFO[key]["techniques"]


def test_all_mappings_are_observed_and_use_known_techniques():
    for mapping in mitre.list_mappings():
        assert mapping["mapping_type"] == "observed"
        assert all(mitre.get_technique(t) for t in mapping["techniques"])


def test_subtechniques_point_to_an_existing_parent():
    for technique in mitre.list_techniques():
        if technique["parent"]:
            assert mitre.get_technique(technique["parent"]) is not None


def test_lookups_ignore_case_and_resolve_tactic_names():
    technique = mitre.get_technique("t1078")

    assert technique["id"] == "T1078"
    assert {"Initial Access", "Persistence"} <= {t["name"] for t in technique["tactics"]}


def test_describe_marks_observed_mappings_and_skips_unknown_ids():
    described = mitre.describe(["T1110", "T9999"])

    assert [(t["id"], t["mapping_type"]) for t in described] == [("T1110", "observed")]