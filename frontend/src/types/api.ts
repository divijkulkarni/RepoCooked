export type SeverityLevel = "critical" | "high" | "medium" | "low";

export interface RiskFactors {
  formula: string;
  scoring_method: "heuristic";
  is_ml_prediction: false;
  severity_s: number;
  confidence_c: number;
  exploitability_e: number;
  exposure_x: number;
  raw_score: number;
  mapped_severity: SeverityLevel;
  exploitability_reason: string;
  exposure_reason: string;
}

export interface AIExplanation {
  summary: string;
  technical_explanation: string;
  potential_impact: string;
  confidence: "high" | "medium" | "low";
  evidence_assessment: string;
  remediation_recommendation: string;
  suggested_code_fix: string | null;
  false_positive_risk: "high" | "medium" | "low";
  provider: string;
  is_ai_generated: boolean;
  generated_at?: string | null;
  warnings: string[];
}

export interface AnalyzerStatus {
  diagnostics?: { queue_wait_ms?: number; execution_ms?: number };
  name: string;
  display_name: string;
  target_languages: string[];
  status:
    | "completed"
    | "partial"
    | "unavailable"
    | "failed"
    | "timeout"
    | "skipped"
    | "not_applicable";
  version?: string | null;
  findings_count: number;
  duration_seconds: number;
  message: string;
}

export interface LanguageEntry {
  language: string;
  files: number;
  bytes: number;
  lines: number;
  percentage: number;
  is_primary_target: boolean;
  is_code: boolean;
}

export interface ScanSummary {
  profile?: "standard" | "quantum" | "comprehensive";
  id: string;
  repository_id: string;
  repository_name: string;
  repository_owner: string;
  repository_url: string;
  status: string;
  progress_stage: string;
  progress_percent: number;
  branch?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
  duration_seconds?: number | null;
  overall_risk_score: number;
  overall_severity: SeverityLevel;
  total_findings: number;
  files_scanned: number;
  severity_counts: Record<string, number>;
  detected_languages: {
    primary_language?: string;
    distribution?: LanguageEntry[];
    other_files?: LanguageEntry[];
    total_code_files?: number;
    total_code_bytes?: number;
  };
  error_message?: string | null;
}

export interface TreeNode {
  name: string;
  path: string;
  type: "dir" | "file";
  children?: TreeNode[];
}

export interface ClusterSummary {
  cluster_id: number;
  label: string;
  count: number;
  max_severity: SeverityLevel;
  files: string[];
  analyzers: string[];
  avg_risk_score?: number;
  finding_fingerprints: string[];
}

export interface ScanDetail extends ScanSummary {
  commit_sha?: string | null;
  total_bytes: number;
  analyzer_statuses: AnalyzerStatus[];
  intelligence_summary: {
    exposure?: {
      score: number | null;
      severity: string | null;
      counts: Record<string, number>;
      groups: {
        context: string;
        analyzer: string;
        rule: string;
        severity: string;
        count: number;
      }[];
    };
    incremental?: {
      mode: string;
      baseline?: string;
      compatible: boolean;
      added: number;
      deleted: number;
      modified: number;
      unchanged: number;
      tools: Record<string, { reused_findings: number; verified?: boolean }>;
    };
    source_groups?: Record<
      string,
      {
        files: number;
        parsed: number;
        complexity: number;
        findings: number;
        loc: number;
        languages: ScanSummary["detected_languages"];
      }
    >;
    file_origins?: Record<string, { kind: string; reason: string }>;
    directory_tree?: {
      tree: TreeNode;
      total_files: number;
      truncated: boolean;
    };
    dependencies?: {
      graph?: {
        coverage: string;
        advisories: string;
        issues: Record<string, number>;
        nodes: Array<{
          id: number;
          name: string;
          version: string;
          ecosystem: string;
          lock: string;
          depth: number | null;
          advisories?: Array<{
            id: string;
            fixes: string[];
            cves?: string[];
            cvss?: string[];
          }>;
        }>;
        edges: Array<[number, number]>;
      };
      total: number;
      manifests: string[];
      by_ecosystem: Record<string, number>;
      items: Array<{
        ecosystem: string;
        name: string;
        version: string;
        scope: string;
        manifest: string;
      }>;
      truncated: boolean;
    };
    ast_summary?: {
      tree_sitter_available: boolean;
      loaded_grammars: string[];
      files_parsed: number;
      syntax_reused?: number;
      module_edges?: Array<{ source: string; target: string; calls: number }>;
      files_tree_sitter_parsed: number;
      total_non_empty_loc: number;
      total_functions: number;
      total_classes: number;
      total_imports: number;
      call_relationships_sample: Array<{
        source_file: string;
        line: number;
        callee: string;
        target_file: string;
      }>;
      file_metrics: Array<{
        file_path: string;
        language: string;
        loc: number;
        non_empty_loc: number;
        comment_lines: number;
        function_count: number;
        class_count: number;
        import_count: number;
        call_count: number;
        complexity_proxy: number;
      }>;
    };
    skipped_files?: number;
    skipped_reasons?: Record<string, number>;
    analyzer_counts?: Record<string, number>;
  };
  ml_summary: {
    deduplication?: {
      method: string;
      raw_findings_count: number;
      unique_findings_count: number;
      duplicates_removed: number;
    };
    clustering?: {
      method: string;
      similarity_threshold: number;
      cluster_count: number;
      clusters: ClusterSummary[];
    };
    anomaly_detection?: {
      enabled: boolean;
      experimental: boolean;
      is_supervised_trained_model: boolean;
      model: string;
      status: string;
      files_analyzed?: number;
      message: string;
      anomalous_files: Array<{
        file_path: string;
        anomaly_score: number;
        loc: number;
        complexity_proxy: number;
        finding_count: number;
        note: string;
      }>;
    };
    ai_explanations_generated?: number;
    ai_provider_effective?: string;
  };
}

export interface Finding {
  suppression_reason?: string | null;
  actionable?: boolean | null;
  pull_request?: number | null;
  priority?: number | null;
  id: string;
  scan_id: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  description: string;
  category: string;
  severity: SeverityLevel;
  confidence: "high" | "medium" | "low";
  file_path: string;
  start_line: number;
  end_line: number;
  analyzer: string;
  cwe_id?: string | null;
  owasp_category?: string | null;
  evidence: string;
  code_snippet: string;
  context_info: {
    exposure?: {
      context: string;
      reason: string;
      weight: number;
      review: string;
      score: number;
    };
    origin?: { kind: string; reason: string };
    enclosing_function?: {
      name: string;
      start_line: number;
      end_line: number;
    } | null;
    enclosing_class?: {
      name: string;
      start_line: number;
      end_line: number;
    } | null;
    imports?: string[];
    related_call_sites?: string[];
    snippet_redacted?: boolean;
  };
  is_secret: boolean;
  risk_score: number;
  risk_factors: RiskFactors;
  cluster_id?: number | null;
  duplicate_count: number;
  merged_analyzers: string[];
  ai_explanation?: AIExplanation | null;
  remediation: string;
  source_type: string;
  created_at: string;
}

export interface FindingListResponse {
  feedback_active: boolean;
  feedback_count: number;
  scan_id: string;
  total: number;
  filtered_total: number;
  severity_counts: Record<string, number>;
  analyzer_counts: Record<string, number>;
  clusters: ClusterSummary[];
  findings: Finding[];
}

export interface DashboardSummary {
  total_repositories: number;
  total_scans: number;
  completed_scans: number;
  total_findings: number;
  critical_findings: number;
  high_findings: number;
  average_risk_score: number;
  severity_distribution: Record<string, number>;
  language_distribution: Array<{
    language: string;
    bytes: number;
    percentage: number;
  }>;
  repository_health: Array<{
    repository_id: string;
    name: string;
    scan_id: string;
    risk_score: number;
    severity: SeverityLevel;
    total_findings: number;
    health_score: number;
    completed_tools?: number;
    reported_tools?: number;
    applicable_tools?: number;
    last_scan_at?: string | null;
  }>;
  recent_scans: ScanSummary[];
}

export interface SampleRepo {
  name: string;
  description: string;
  languages: string[];
  file_count: number;
}

export interface SettingsStatus {
  offline_runner?: boolean;
  benchmark?: {
    suite: string;
    generated: string;
    rows: Array<{
      tool: string;
      status: string;
      version?: string;
      seconds: number;
      tp?: number;
      fp?: number;
      tn?: number;
      fn?: number;
      precision?: number | null;
      recall?: number | null;
      f1?: number | null;
      fpr?: number | null;
      cases?: Array<{
        file: string;
        rule: string;
        expected: boolean;
        detected: boolean;
      }>;
    }>;
  } | null;
  app_name: string;
  app_env: string;
  database_dialect: string;
  ai_provider_configured: string;
  ai_key_present: boolean;
  effective_ai_provider: string;
  ai_max_auto_explain: number;
  github_token_present: boolean;
  allow_local_samples: boolean;
  limits: Record<string, number>;
  analyzers: Array<{
    name: string;
    display_name: string;
    target_languages: string[];
    available: boolean;
    version?: string | null;
  }>;
  usage: { repositories: number; scans: number; findings: number };
  privacy_policy: {
    temp_files_deleted_after_scan: boolean;
    executes_repository_code: boolean;
    installs_repository_dependencies: boolean;
    sends_secrets_to_llm: boolean;
    retention_days: number;
    max_snippet_lines_stored: number;
    summary: string;
  };
  github_app_enabled: boolean;
}
