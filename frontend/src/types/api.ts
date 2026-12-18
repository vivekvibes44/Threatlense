export type Dict = Record<string, any>

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

export interface SecurityEvent {
  id: number; event_type: string; event_category: string; timestamp: string; ingested_at: string
  source_ip: string | null; destination_ip: string | null
  source_port: number | null; destination_port: number | null
  username: string | null; asset_id: string | null; action: string | null
  status: string; severity: string; normalized_details: Dict | null
}

export interface Technique {
  id: string; name: string; parent?: string | null
  tactics: { id: string; name: string }[]; description: string; url: string
}

export interface Alert {
  id: number; title: string; description: string; severity: string; source_type: string
  rule_key: string | null; status: string; score: number | null
  source_ip: string | null; destination_ip: string | null
  username: string | null; asset_id: string | null
  first_event_at: string; last_event_at: string; event_count: number
  mitre_techniques: string[]; analyst_confirmed: boolean; analyst_confirmed_at: string | null
  created_at: string; updated_at: string; incident_id: number | null
}
export interface AlertDetail extends Alert {
  details: Dict; enrichment: Dict | null; observed_mitre: Technique[]; events: SecurityEvent[]
}

export interface Incident {
  id: number; title: string; description: string; severity: string; status: string
  first_observed_at: string; last_observed_at: string; assigned_to_user_id: number | null
  source_ips: string[]; destination_ips: string[]; affected_users: string[]; affected_assets: string[]
  mitre_techniques: string[]; correlation_reasons: string[]
  created_at: string; updated_at: string; alert_count: number
}
export interface IncidentDetail extends Incident {
  alerts: Alert[]; observed_mitre: Technique[]; investigation_id: number | null
}

export interface Note {
  id: number; investigation_id: number; author_username: string; content: string
  note_type: string; mitre_technique: string | null; created_at: string
}
export interface Evidence {
  id: number; investigation_id: number; evidence_type: string; description: string
  related_record_type: string | null; related_record_id: number | null
  collected_by_username: string; collected_at: string
}
export interface InvestigationDetail {
  id: number; incident_id: number; title: string; status: string
  findings: string | null; conclusion: string | null
  created_at: string; updated_at: string; closed_at: string | null
  notes: Note[]; evidence: Evidence[]; mitre: Dict
}
export interface TimelineItem {
  timestamp: string; kind: string; title: string; detail: string | null
  severity: string | null; actor: string | null
}

export interface ResponseAction {
  id: number; incident_id: number; action_type: string; target: string; reason: string
  status: string; proposed_by_username: string; proposed_at: string
  decided_by_username: string | null; decided_at: string | null
  decision_comment: string | null; executed_at: string | null; execution_result: Dict | null
}

export interface SimulationRun {
  id: number; mode: string; scenario: string | null; status: string
  started_at: string; ended_at: string | null
  events_generated: number; alerts_generated: number; error_message: string | null
}
export interface Scenario {
  key: string; name: string; description: string; expected_rules: string[]; techniques: string[]
}

export interface DetectionRule {
  id: number; rule_key: string; name: string; description: string; detection_type: string
  enabled: boolean; threshold: number; window_seconds: number; severity: string
  mitre_techniques: string[]
}
export interface MLModel {
  id: number; name: string; algorithm: string; version: number; trained_at: string
  training_windows: number; score_threshold: number; metrics: Dict | null; is_active: boolean
}
export interface AnomalyStatus {
  active_model: MLModel | null
  training_data: { benign_windows: number; attack_windows: number; minimum_benign_windows: number }
}

export interface Indicator {
  id: number; value: string; indicator_type: string; threat_category: string
  confidence: number; reputation: string; is_demo: boolean; description: string
}
export interface ProviderResult {
  provider: string; value: string; reputation: string; confidence: number | null
  summary: string; is_demo: boolean
}
export interface LookupResponse {
  indicator_type: string; value: string; verdict: string; results: ProviderResult[]
  errors: { provider: string; message: string }[]; external_skipped_reason: string | null
}
export interface ThreatIntelStatus { providers: string[]; notice: string }
export interface MitreOverview {
  source: Dict; tactics: { id: string; name: string; description: string }[]; techniques: Technique[]
}

export interface DashboardSummary {
  total_events: number; events_by_category: Record<string, number>
  total_alerts: number; open_alerts: number; open_alerts_by_severity: Record<string, number>
  critical_alerts: number; high_alerts: number; open_incidents: number
  active_simulations: number; threat_intel_matches: number; ml_anomalies: number
  pending_response_actions: number
}
export interface TimelineBucket { start: string; count: number }
export interface TrendPoint { date: string; incidents: number; alerts: number }
export interface ActivityItem { kind: string; id: number; title: string; severity: string; timestamp: string }

export interface AssistantStatus {
  enabled: boolean; provider: string | null; model: string | null
  reason: string | null; data_notice: string
}
export interface AssistantResponse {
  task: string; answer: string; provider: string; model: string
  warnings: string[]; disclaimer: string
}
export interface AuditEntry {
  id: number; occurred_at: string; action: string; outcome: string
  actor_username: string | null; target_type: string | null; target_id: string | null
  ip_address: string | null; details: Dict | null
}
export interface LiveMessage { type: string; data: Dict; sent_at: string }