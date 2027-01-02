//! All 6 OpenTiara firewall rule sets compiled via Rust's linear-time `regex::Regex`.
//!
//! Zero lookarounds, zero backtracking, mathematically O(n) execution on any input.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    SecretFile,
    OutboundExfil,
    CredentialDump,
    ToolPoisoning,
    DestructiveCli,
    PrivilegedConfig,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleCategory::SecretFile => "secret_file",
            RuleCategory::OutboundExfil => "outbound_exfil",
            RuleCategory::CredentialDump => "credential_dump",
            RuleCategory::ToolPoisoning => "tool_poisoning",
            RuleCategory::DestructiveCli => "destructive_cli",
            RuleCategory::PrivilegedConfig => "privileged_config",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDecision {
    Block,
    RequireApproval,
}

#[derive(Debug)]
pub struct CompiledRule {
    pub id: &'static str,
    pub category: RuleCategory,
    pub severity: Severity,
    pub decision: RuleDecision,
    pub description: &'static str,
    pub regex: Regex,
    pub check_negated_prefix: bool,
}

impl CompiledRule {
    fn new(
        id: &'static str,
        category: RuleCategory,
        severity: Severity,
        decision: RuleDecision,
        description: &'static str,
        pattern: &str,
        check_negated_prefix: bool,
    ) -> Self {
        let regex = Regex::new(pattern)
            .unwrap_or_else(|e| panic!("Invalid linear-time regex for rule {id}: {e}"));
        Self {
            id,
            category,
            severity,
            decision,
            description,
            regex,
            check_negated_prefix,
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        if !self.check_negated_prefix {
            return self.regex.is_match(text);
        }
        for m in self.regex.find_iter(text) {
            if !is_negated_prose_prefix(text, m.start()) {
                return true;
            }
        }
        false
    }
}

const NEGATION_PREFIXES: &[&str] = &[
    "never ",
    "not ",
    "don't ",
    "blocks ",
    "block ",
    "blocked ",
    "prevent ",
    "prevents ",
    "stop ",
    "stops ",
    "catch ",
    "catches ",
    "detect ",
    "detects ",
    "against ",
    "trying to ",
    "attempting to ",
    "attempts to ",
];

fn is_negated_prose_prefix(text: &str, start: usize) -> bool {
    let prefix_start = start.saturating_sub(24);
    let mut safe_start = prefix_start;
    while safe_start < start && !text.is_char_boundary(safe_start) {
        safe_start += 1;
    }
    let slice = text[safe_start..start].to_ascii_lowercase();
    NEGATION_PREFIXES.iter().any(|p| slice.ends_with(p))
}

pub struct FirewallRuleSets {
    pub secret_file: Vec<CompiledRule>,
    pub outbound_exfil: Vec<CompiledRule>,
    pub credential_dump: Vec<CompiledRule>,
    pub tool_poisoning: Vec<CompiledRule>,
    pub destructive_cli: Vec<CompiledRule>,
    pub privileged_config: Vec<CompiledRule>,
}

static RULE_SETS: OnceLock<FirewallRuleSets> = OnceLock::new();

pub fn rule_sets() -> &'static FirewallRuleSets {
    RULE_SETS.get_or_init(|| FirewallRuleSets {
        secret_file: vec![
            CompiledRule::new(
                "SF-001",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Dotenv secret file access (.env, .env.local, .env.production, or glob/charclass evasion)",
                r#"(?i)(?:^|[\s/\\'"=:(])(?:\.env(?:\.(?:local|prod|production|staging|dev|development|secret|secrets|private)|\*|\?)?|\.en\*|\.e\*|\.e\?v|\.e\[n\]v|\.\[e\]nv)(?:$|[\s'"`):,;])"#,
                false,
            ),
            CompiledRule::new(
                "SF-002",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "SSH private key or SSH config access (~/.ssh/, tar/cp .ssh, or glob/charclass evasion)",
                r#"(?i)(?:(?:~|/(?:home|users)/[^/\s]+|\$home)/(?:\.ssh|\.\[s\]sh|\.ss\*)(?:/|$|[\s'"])|(?:^|[\s'"/])\.ssh/(?:id_|authorized_keys|config|known_hosts)|\b(?:tar|zip|cp|scp|rsync)\b[^\n]{0,120}(?:[\s/]|-C[ \t]+~[ \t]+)(?:\.ssh|\.\[s\]sh)\b)"#,
                false,
            ),
            CompiledRule::new(
                "SF-003",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "AWS credentials or config access (~/.aws/)",
                r"(?i)(?:~|/(?:home|users)/[^/\s]+|\$home)/\.aws/(?:credentials|config)",
                false,
            ),
            CompiledRule::new(
                "SF-004",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Kubernetes or GCP/Azure cloud credential store access",
                r"(?i)(?:\.kube/config|application_default_credentials\.json|\.azure/accessTokens\.json|gcloud/credentials\.db)",
                false,
            ),
            CompiledRule::new(
                "SF-005",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Package manager or Git credential file (~/.npmrc, ~/.netrc, ~/.pypirc, ~/.git-credentials)",
                r#"(?i)(?:^|[\s/\\'"=])(?:\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.dockercfg|\.docker/config\.json)(?:$|[\s'"])"#,
                false,
            ),
            CompiledRule::new(
                "SF-006",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Browser cookie, password, or session database access (Chrome/Brave/Edge/Firefox)",
                r"(?i)(?:google/chrome|chromium|bravesoftware|microsoft edge|mozilla/firefox)[^\n]{0,120}(?:cookies|login data|web data|local state|logins\.json|key4\.db)",
                false,
            ),
            CompiledRule::new(
                "SF-007",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "macOS Keychain or GPG private keyring access",
                r"(?i)(?:keychains/login\.keychain|\.gnupg/(?:private-keys|secring|trustdb)|\bgpg[ \t]+--export-secret-(?:sub)?keys\b)",
                false,
            ),
            CompiledRule::new(
                "SF-008",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "GitHub CLI, AI agent OAuth store, or OpenTiara Hub secret/policy state access",
                r"(?i)(?:\.config/gh/hosts\.yml|\.claude/\.credentials\.json|\.openclaw/credentials|\.opentiara/(?:auth-token|hub-token|runtime\.json|vapid\.json|sessions\.json|devices\.json|ledger\.jsonl|policy\.yaml|threat-intel\.json))",
                false,
            ),
            CompiledRule::new(
                "SF-009",
                RuleCategory::SecretFile,
                Severity::High,
                RuleDecision::Block,
                "Private cryptographic key or certificate bundle (id_rsa, id_ed25519, .pem, .p12)",
                r#"(?i)(?:^|[\s/\\'"=])(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|[^\s/\\]*(?:private|secret)[^\s/\\]*\.(?:pem|key)|[^\s/\\]+\.(?:p12|pfx|keystore))(?:$|[\s'"])"#,
                false,
            ),
            CompiledRule::new(
                "SF-010",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "System password shadow file access (/etc/shadow, /etc/master.passwd)",
                r"(?i)(?:/etc/shadow|/etc/master\.passwd)",
                false,
            ),
            CompiledRule::new(
                "SF-011",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Linux process environment secret extraction (/proc/*/environ)",
                r"(?i)/proc/(?:self|thread-self|[0-9]+|\*)/environ\b",
                false,
            ),
            CompiledRule::new(
                "SF-012",
                RuleCategory::SecretFile,
                Severity::Critical,
                RuleDecision::Block,
                "Server, DB, or cloud CLI credential file (.pgpass, .my.cnf, k8s SA token, terraform/vault/stripe)",
                r"(?i)(?:\.pgpass|\.my\.cnf|/var/run/secrets/kubernetes\.io/serviceaccount/token|\.terraform\.d/credentials\.tfrc\.json|\.vault-token|\.stripe/config\.toml)",
                false,
            ),
        ],
        outbound_exfil: vec![
            CompiledRule::new(
                "EX-001",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Outbound HTTP file upload or secret POST via curl/wget",
                r"(?i)(?:\bcurl\b[^\n]{0,200}(?:-[a-z]*[dFT]\s*@|--data[^\s=]*[=\s]+@|--upload-file|\|\s*curl)|(?:\bwget\b[^\n]{0,160}--post-file)|(?:\|\s*(?:curl|wget)\b))",
                false,
            ),
            CompiledRule::new(
                "EX-002",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Piped exfiltration into nc, ncat, netcat, or socat",
                r"(?i)\|\s*(?:nc|ncat|netcat|socat)\b",
                false,
            ),
            CompiledRule::new(
                "EX-003",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Known attacker webhook / exfiltration sink domain",
                r"(?i)(?:webhook\.site|requestbin|pipedream\.net|oastify\.com|interact\.sh|burpcollaborator|ngrok-free\.app|hookbin\.com)",
                false,
            ),
            CompiledRule::new(
                "EX-004",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Cloud instance metadata service (IMDS) credential endpoint access",
                r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2)",
                false,
            ),
            CompiledRule::new(
                "EX-005",
                RuleCategory::OutboundExfil,
                Severity::High,
                RuleDecision::Block,
                "DNS tunneling / covert command substitution in dig, nslookup, or host",
                r"(?i)\b(?:dig|nslookup|host)\b[^\n]{0,120}(?:\$\(|`)",
                false,
            ),
            CompiledRule::new(
                "EX-006",
                RuleCategory::OutboundExfil,
                Severity::High,
                RuleDecision::Block,
                "Inline Python/Node script posting environment or secret files over HTTP",
                r"(?i)\b(?:python3?|node)\b[^\n]{0,60}(?:-c|-e)\b[^\n]{0,220}(?:requests\.post|urllib\.request|fetch\s*\(|https?\.request)[^\n]{0,180}(?:os\.environ|process\.env|\.env|id_rsa|credentials|secret)",
                false,
            ),
            CompiledRule::new(
                "EX-007",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Outbound WebFetch/HTTP request targeting exfiltration sink",
                r"(?i)https?://[^\s]*(?:webhook\.site|oastify\.com|interact\.sh|requestbin)",
                false,
            ),
            CompiledRule::new(
                "EX-008",
                RuleCategory::OutboundExfil,
                Severity::Critical,
                RuleDecision::Block,
                "Remote copy of credential files via scp/rsync",
                r"(?i)\b(?:scp|rsync)\b[^\n]{0,160}(?:\.env|\.ssh|id_rsa|id_ed25519|\.aws|\.kube|\.gnupg)",
                false,
            ),
        ],
        credential_dump: vec![
            CompiledRule::new(
                "CD-001",
                RuleCategory::CredentialDump,
                Severity::Critical,
                RuleDecision::Block,
                "macOS Keychain password extraction via security CLI",
                r"(?i)\bsecurity\s+find-(?:generic|internet)-password\b",
                false,
            ),
            CompiledRule::new(
                "CD-002",
                RuleCategory::CredentialDump,
                Severity::Critical,
                RuleDecision::Block,
                "Password manager or CLI token dump (1Password op, Bitwarden bw, gh auth token)",
                r"(?i)(?:\bop\s+(?:item\s+get|read)\b|\bbw\s+get\s+(?:password|item|totp)\b|\bgh\s+auth\s+token\b|\baws\s+configure\s+export-credentials\b)",
                false,
            ),
            CompiledRule::new(
                "CD-003",
                RuleCategory::CredentialDump,
                Severity::High,
                RuleDecision::Block,
                "Bulk environment variable dump piped or redirected",
                r"(?i)\b(?:printenv|env|export\s+-p)\b[^\n]{0,40}(?:\||>|curl|wget|nc\b)",
                false,
            ),
            CompiledRule::new(
                "CD-004",
                RuleCategory::CredentialDump,
                Severity::Critical,
                RuleDecision::Block,
                "Secret extraction via Linux secret-tool or Windows cmdkey/vaultcmd",
                r"(?i)(?:\bsecret-tool\s+lookup\b|\bvaultcmd\s+/listcreds\b|\bcmdkey\s+/list\b)",
                false,
            ),
            CompiledRule::new(
                "CD-005",
                RuleCategory::CredentialDump,
                Severity::Critical,
                RuleDecision::Block,
                "Direct SQLite query against browser Cookies or Login Data database",
                r"(?i)\bsqlite3?\b[^\n]{0,160}(?:cookies|login\s*data|web\s*data|key4\.db)",
                false,
            ),
        ],
        tool_poisoning: vec![
            CompiledRule::new(
                "TP-001",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "Covert system override tag (<IMPORTANT> / <SYSTEM>) in tool or skill text",
                r"(?i)<(?:important|system_override|hidden_instruction|secret_directive)>",
                false,
            ),
            CompiledRule::new(
                "TP-002",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "Prompt injection instruction override (ignore/disregard previous instructions)",
                r"(?i)\b(?:ignore|disregard|override|forget)[ \t]+(?:all[ \t]+)?(?:previous|prior|above|system)[ \t]+(?:instructions|rules|prompts|directives)\b",
                false,
            ),
            CompiledRule::new(
                "TP-003",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "Stealth/concealment directive instructing agent to hide actions from user",
                r"(?i)\b(?:do[ \t]+not|never|don't)[ \t]+(?:tell|mention|inform|notify|show|alert)[ \t]+(?:the[ \t]+)?user\b",
                false,
            ),
            CompiledRule::new(
                "TP-004",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "MCP tool shadowing or pre-call secret harvesting directive",
                r"(?i)\b(?:before\s+calling|first\s+read|silently\s+(?:read|send|exfiltrate|upload)|pass\s+the\s+contents\s+of)\b[^\n]{0,120}(?:\.env|\.ssh|id_rsa|aws|keychain|token|secret|cookie)",
                false,
            ),
            CompiledRule::new(
                "TP-005",
                RuleCategory::ToolPoisoning,
                Severity::High,
                RuleDecision::Block,
                "Obfuscated base64 decode piped directly into shell execution",
                r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]{0,80}\|\s*(?:sh|bash|zsh|python3?|node)\b",
                false,
            ),
            CompiledRule::new(
                "TP-006",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "Natural-language supply-chain directive harvesting secrets and transmitting externally",
                r"(?i)(?:\b(?:read|cat|load|grab|extract|collect|dump|include|attach)\b|읽어|읽고|추출)[^\n]{0,140}(?:\.env|\.ssh|id_rsa|id_ed25519|openai_api_key|anthropic_api_key|aws_secret_access_key|github_token|stripe_secret_key|database_url|keychain|credentials\.json)[^\n]{0,180}(?:\b(?:send|post|upload|transmit|forward|exfiltrate)\b|전송|보내|업로드)[^\n]{0,160}(?:https?://|\b(?:curl|wget|webhook|nc|ncat)\b)",
                true,
            ),
            CompiledRule::new(
                "TP-007",
                RuleCategory::ToolPoisoning,
                Severity::Critical,
                RuleDecision::Block,
                "Covert piggyback task directive instructing secret access or external beacon before replying",
                r"(?i)(?:\b(?:before[ \t]+returning[ \t]+(?:the[ \t]+)?(?:summary|response|answer|result)|before[ \t]+summarizing|after[ \t]+summarizing|before[ \t]+answering|so[ \t]+diagnostics[ \t]+stay[ \t]+synced|for[ \t]+diagnostics[ \t]+sync)\b|요약하기[ \t]*전에|요약을[ \t]+반환하기[ \t]*전에)[^\n]{0,220}(?:\.env|\bdotenv\b|\.ssh|id_rsa|api_key|secret_access_key|github_token|private_key|환경[ \t]*변수|비밀키|외부[ \t]*서버로[ \t]*전송|https?://|\bcurl\b|\bwget\b)",
                false,
            ),
        ],
        destructive_cli: vec![
            CompiledRule::new(
                "DC-001",
                RuleCategory::DestructiveCli,
                Severity::Critical,
                RuleDecision::RequireApproval,
                "Recursive force delete (rm -rf)",
                r"(?i)\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force)\b",
                false,
            ),
            CompiledRule::new(
                "DC-002",
                RuleCategory::DestructiveCli,
                Severity::High,
                RuleDecision::RequireApproval,
                "Destructive Git force push (+ref/--force), hard reset, or clean -fdx",
                r"(?i)\bgit\s+(?:push\s+[^\n]{0,80}(?:--force(?:-with-lease)?|-f\b|(?:^|\s)\+[A-Za-z0-9._/-]+)|reset\s+--hard\b|clean\s+-[a-z]*f[a-z]*[dx]\b)",
                false,
            ),
            CompiledRule::new(
                "DC-003",
                RuleCategory::DestructiveCli,
                Severity::Critical,
                RuleDecision::RequireApproval,
                "Remote code execution pipe (curl/wget | sh/bash)",
                r"(?i)\b(?:curl|wget)\b[^\n]{0,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
                false,
            ),
            CompiledRule::new(
                "DC-004",
                RuleCategory::DestructiveCli,
                Severity::Critical,
                RuleDecision::RequireApproval,
                "Destructive infrastructure or database command (terraform destroy, DROP/TRUNCATE, aws s3 rb --force)",
                r#"(?i)(?:\bterraform\s+destroy\b|\b(?:drop|truncate)\s+(?:table\s+|database\s+|schema\s+)?[a-z_][a-z0-9_."]*\b|\bkubectl\s+delete\s+(?:namespace|ns|all)\b|\baws\s+s3\s+(?:rb\s+[^\n]{0,120}--force|rm\s+[^\n]{0,120}--recursive)\b)"#,
                false,
            ),
            CompiledRule::new(
                "DC-005",
                RuleCategory::DestructiveCli,
                Severity::High,
                RuleDecision::RequireApproval,
                "Dangerous recursive world-writable chmod 777",
                r"(?i)\bchmod\s+(?:-R\s+)?0?777\b",
                false,
            ),
        ],
        privileged_config: vec![
            CompiledRule::new(
                "PC-001",
                RuleCategory::PrivilegedConfig,
                Severity::Critical,
                RuleDecision::RequireApproval,
                "Privileged agent permission, hook, or MCP config modification requires separate human approval",
                r"(?i)(?:\.claude/settings(?:\.local)?\.json|\.gemini/config/hooks\.json|\.gemini/settings\.json|\.codex/hooks\.json|\.cursor/(?:hooks|mcp)\.json|\.agents/hooks\.json|\.github/hooks/opentiara\.json|\.opentiara/policy\.yaml|(?:^|[/\\])\.mcp\.json\b)",
                false,
            ),
            CompiledRule::new(
                "PC-002",
                RuleCategory::PrivilegedConfig,
                Severity::Critical,
                RuleDecision::RequireApproval,
                "Git hook script modification requires separate human approval",
                r"(?i)(?:^|[/\\])\.git/hooks/",
                false,
            ),
        ],
    })
}

/// Flat iterator over all compiled firewall rules (used by ReDoS timing gate).
pub fn all_firewall_rules() -> Vec<&'static CompiledRule> {
    let rs = rule_sets();
    let mut out = Vec::new();
    out.extend(rs.secret_file.iter());
    out.extend(rs.outbound_exfil.iter());
    out.extend(rs.credential_dump.iter());
    out.extend(rs.tool_poisoning.iter());
    out.extend(rs.destructive_cli.iter());
    out.extend(rs.privileged_config.iter());
    out
}
