export type UserRole = "Admin" | "Security Analyst" | "Viewer";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active?: boolean;
  created_at?: string;
}

export interface NetworkEvent {
  event_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  direction: string;
  packet_count: number;
  src_bytes: number;
  dst_bytes: number;
  duration: number;
  sensor: string;
  threat_category: string;
  risk_score: number;
  severity: "Critical" | "High" | "Medium" | "Low";
  confidence: number;
  is_anomaly: boolean;
  latency_ms?: number;
}

export interface FeatureExplanation {
  feature: string;
  value: number;
  baseline_mean: number;
  z_score: number;
  importance: number;
  contribution_score: number;
  direction: "elevated" | "depressed" | "nominal";
}

export interface DetectionPrediction {
  model_name: string;
  model_version: string;
  detection_result: string;
  threat_category: string;
  confidence: number;
  risk_score: number;
  severity: "Critical" | "High" | "Medium" | "Low";
  is_anomaly: boolean;
  anomaly_score: number;
  latency_ms: number;
  class_probabilities: Record<string, number>;
  explanations: FeatureExplanation[];
  extracted_features: Record<string, number>;
}

export interface SecurityAlert {
  alert_id: string;
  event_id?: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  attack_type: string;
  risk_score: number;
  severity: "Critical" | "High" | "Medium" | "Low";
  confidence: number;
  status: "Open" | "Acknowledged" | "Investigating" | "Resolved" | "False Positive";
  explanations?: FeatureExplanation[];
  model_name?: string;
  model_version?: string;
  sensor?: string;
  incident_id?: string;
  analyst_notes?: string;
}

export type IncidentStage =
  | "NEW"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "CONTAINED"
  | "RESOLVED";

export interface IncidentTimelineEntry {
  timestamp: string;
  stage: IncidentStage;
  actor: string;
  message: string;
}

export interface IncidentNote {
  timestamp: string;
  author: string;
  role: string;
  text: string;
}

export interface SecurityIncident {
  incident_id: string;
  title: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  status: IncidentStage;
  assigned_analyst: string;
  source_alert_id?: string;
  src_ip?: string;
  dst_ip?: string;
  attack_type?: string;
  risk_score?: number;
  evidence: string[];
  notes: IncidentNote[];
  timeline: IncidentTimelineEntry[];
  resolution_details: string;
  created_at: string;
  updated_at: string;
}

export interface ThreatIOC {
  ioc_id: string;
  indicator: string;
  indicator_type: string;
  source_classification: string;
  external_reputation_status: string;
  threat_category: string;
  risk_score: number;
  first_detected: string;
  last_detected: string;
  observation_count: number;
  related_alerts: string[];
}

export interface DashboardSummary {
  metrics: {
    total_network_events: number;
    threats_detected: number;
    critical_alerts: number;
    active_incidents: number;
    network_health: number;
    ai_model_status: string;
    ai_model_name: string;
    ai_model_version: string;
  };
  traffic_series: Array<{
    time: string;
    full_time: string;
    packets: number;
    bytes_kb: number;
    threats: number;
    benign: number;
  }>;
  threat_categories: Array<{ name: string; value: number }>;
  severity_breakdown: Array<{ severity: string; count: number }>;
  recent_alerts: SecurityAlert[];
  system_health: {
    database_mode: string;
    mongodb_connected: boolean;
    ml_engine_loaded: boolean;
    websocket_clients: number;
    model_accuracy: number;
  };
}
