import json

from app.services.normalization import normalize_event

raw = {
    "type": "LOGIN_FAILURE",
    "ts": 1_700_000_000,
    "src_ip": "203.0.113.7",
    "dst_ip": "10.0.0.5",
    "dport": "22",
    "user": "Admin\nFAKE LOG LINE",
    "host": "SRV-WEB-01",
    "details": {"Auth Method": "password", "nested": {"x": 1}},
}

event = normalize_event(raw)

for name in (
    "event_type", "event_category", "timestamp", "ingested_at", "source_ip",
    "destination_ip", "destination_port", "username", "asset_id", "status", "severity",
):
    print(f"{name:18} {getattr(event, name)}")
print("normalized_details:", json.dumps(event.normalized_details, indent=2))
print("raw_event:", json.dumps(event.raw_event))