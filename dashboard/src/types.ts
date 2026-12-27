export interface ClassDistribution {
  real: Record<'legit' | 'spam' | 'scam', number>;
  synthetic: Record<'legit' | 'spam' | 'scam', number>;
}

export interface FeatureImportanceItem {
  feature: string;
  importance: number;
}

export interface ModelMetrics {
  macro_f1: number;
  legit_f1: number;
  spam_f1: number;
  scam_f1: number;
}

export interface MetricsByModel {
  baseline: ModelMetrics;
  lightgbm: ModelMetrics;
  fasttext: ModelMetrics;
  ensemble: ModelMetrics;
}

export interface ConfusionMatrixData {
  labels: string[];
  matrix: number[][];
}

export interface LatencyPercentiles {
  p50: number;
  p95: number;
  p99: number;
}

export interface DashboardData {
  class_distribution: ClassDistribution;
  feature_importance: FeatureImportanceItem[];
  metrics_by_model: MetricsByModel;
  confusion_matrix: ConfusionMatrixData;
  latency_percentiles: LatencyPercentiles;
}

export interface SignalDetail {
  id: string;
  label: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'safe' | string;
  evidence: string;
  score_impact: number;
}

export interface ModelBreakdown {
  lightgbm: Record<'legit' | 'spam' | 'scam', number>;
  fasttext: Record<'legit' | 'spam' | 'scam', number>;
  ml_ensemble: Record<'legit' | 'spam' | 'scam', number>;
  hybrid_final: Record<'legit' | 'spam' | 'scam', number>;
  threat_boost: number;
}

export interface SenderAnalysis {
  raw_sender: string | null;
  normalized_header: string | null;
  sender_type: string;
  dlt_category: string | null;
  is_verified_dlt: boolean;
  spoofed_target: string | null;
  brand_mismatch: string | null;
}

export interface LinkCheck {
  domain: string;
  verdict: 'LIKELY_SCAM' | 'SUSPICIOUS' | 'UNKNOWN' | 'NO_OBVIOUS_RISK';
  reasons: string[];
  signals: string[];
}

export interface UrlAnalysis {
  links?: LinkCheck[];
  only_links?: boolean;
  urls: string[];
  domains: string[];
  shortened_urls: string[];
  suspicious_tld_domains: string[];
  ip_literal_urls: string[];
  punycode_domains: string[];
  off_platform_lures: string[];
  impersonated_brands: Array<{ brand: string; domain: string; source?: string }>;
}

export interface ObfuscationInfo {
  normalized_text: string;
  deobfuscated_text: string;
  obfuscation_score: number;
  techniques: string[];
}

export interface ScoreResponse {
  prediction: 'legit' | 'spam' | 'scam' | string;
  probabilities: Record<'legit' | 'spam' | 'scam', number>;
  top_signals: string[];
  latency_ms: number;
  verdict?: 'ALLOW' | 'FLAG_REVIEW' | 'BLOCK';
  risk_score?: number;
  scam_category?: string;
  policy_reason?: string;
  matched_rules?: string[];
  signal_details?: SignalDetail[];
  model_breakdown?: ModelBreakdown;
  sender_analysis?: SenderAnalysis;
  url_analysis?: UrlAnalysis;
  obfuscation?: ObfuscationInfo;
  redacted_message?: string;
  pii_detected?: boolean;
  pii_entities?: Record<string, number>;
  audit_id?: string | null;
}

export interface BatchScoreResponse {
  results: ScoreResponse[];
  summary: {
    total: number;
    prediction_counts: Record<'legit' | 'spam' | 'scam', number>;
    verdict_counts: Record<'ALLOW' | 'FLAG_REVIEW' | 'BLOCK', number>;
    avg_latency_ms?: number;
    total_latency_ms?: number;
  };
}

export interface AuditEntry {
  id: string;
  created_at: string;
  sender_id: string | null;
  redacted_message: string;
  message_hash: string;
  prediction: string;
  verdict: 'ALLOW' | 'FLAG_REVIEW' | 'BLOCK';
  risk_score: number;
  scam_category: string;
  probabilities: Record<string, number>;
  signals: string[];
  pii_redacted: Record<string, number>;
  latency_ms: number;
  tenant_id: string;
  reviewed: boolean;
  reviewed_label: string | null;
}

export interface AuditListResponse {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface CustomRule {
  id: string;
  name: string;
  pattern: string;
  match_type: 'keyword' | 'regex' | 'domain' | 'sender';
  action: 'ALLOW' | 'FLAG_REVIEW' | 'BLOCK';
  category: string;
  enabled: boolean;
  created_at: string;
}

export interface PolicyConfig {
  scam_block_threshold: number;
  scam_review_threshold: number;
  spam_block_threshold: number;
  protect_verified_dlt_otps: boolean;
  allowlist_senders: string[];
  allowlist_domains: string[];
  blocklist_senders: string[];
  blocklist_domains: string[];
  custom_rules: CustomRule[];
}

export interface OpsSummary {
  total_scored: number;
  verdict_counts: Record<'ALLOW' | 'FLAG_REVIEW' | 'BLOCK', number>;
  prediction_counts: Record<'legit' | 'spam' | 'scam', number>;
  category_counts: Record<string, number>;
  review_queue_size: number;
  feedback_count: number;
  false_positive_count: number;
  false_negative_count: number;
  agreement_rate: number | null;
  avg_latency_ms: number;
  p95_latency_ms: number;
  top_signals: Array<{ signal: string; count: number }>;
}

export interface BenchmarkPerClass {
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface BenchmarkLatency {
  avg: number;
  p50: number;
  p95: number;
  p99: number;
}

export interface BenchmarkSystemMetrics {
  macro_f1: number;
  accuracy: number;
  per_class: Record<'legit' | 'spam' | 'scam', BenchmarkPerClass>;
  legit_otp_fp_rate: number;
  legit_transactional_fp_rate: number;
  scam_recall: number;
  adversarial_evasion_recall: number;
  latency_ms: BenchmarkLatency;
  verdict_distribution?: Record<'ALLOW' | 'FLAG_REVIEW' | 'BLOCK', number>;
}

export interface BenchmarkSubcategory {
  subcategory: string;
  expected_label: string;
  count: number;
  raw_ml_accuracy: number;
  hybrid_accuracy: number;
}

export interface BenchmarkMetrics {
  benchmark_version: string;
  total_cases: number;
  raw_ml: BenchmarkSystemMetrics;
  hybrid_engine: BenchmarkSystemMetrics;
  by_subcategory: BenchmarkSubcategory[];
  generated_at: string;
  external_benchmarks?: ExternalBenchmarkReport;
  trained_models?: TrainedModelsReport;
}

export interface TrainedModelMetrics {
  accuracy: number;
  macro_f1: number;
  legit_false_positive_rate: number;
  per_class: Record<string, BenchmarkPerClass>;
  test_cases: number;
  latency_ms_avg: number;
  scam_recall?: number;
}

export interface TrainedModelsReport {
  generated_at: string;
  seed: number;
  split: string;
  email: TrainedModelMetrics & { source: string; model: string };
  url: TrainedModelMetrics & { source: string; model: string };
}

export interface ExternalDatasetResult {
  name: string;
  source: string;
  mode: 'message' | 'link_only';
  total_cases: number;
  class_counts: Record<string, number>;
  deduplicated_total: number;
  legit_false_positive_rate: number;
  hybrid?: BenchmarkSystemMetrics;
  raw_ml?: BenchmarkSystemMetrics;
  hybrid_binary_accuracy?: number;
  raw_ml_binary_accuracy?: number;
  unknown_destination?: number;
  unknown_rate?: number;
  scam_recall?: number;
  note?: string;
}

export interface ExternalBenchmarkReport {
  generated_at: string;
  seed: number;
  cap_per_class: number;
  note: string;
  datasets: ExternalDatasetResult[];
}
