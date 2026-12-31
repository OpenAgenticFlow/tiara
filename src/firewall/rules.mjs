import { assertLinearSafeRegex } from "../guard/index.mjs";

/**
 * Compiles and freezes a list of linear-time firewall rules.
 * Every regex pattern is validated via assertLinearSafeRegex to guarantee zero ReDoS.
 */
function compileRuleSet(category, rawRules) {
  return Object.freeze(
    rawRules.map((rule) =>
      Object.freeze({
        id: rule.id,
        category,
        severity: rule.severity || "critical",
        decision: rule.decision || "block",
        description: rule.description,
        pattern: rule.pattern,
        regex: assertLinearSafeRegex(rule.pattern),
      }),
    ),
  );
}

/**
 * Shell backtick command substitution (e.g. `cat ~/.env`, `whoami`). Markdown inline-code
 * spans are excluded: the opening backtick cannot directly follow an identifier/backtick
 * character (that would be a closing code span), and the span must start with a real
 * command name rather than prose or a path like `curl/`.
 */
const SHELL_BACKTICK_SUB =
  "(?<![A-Za-z0-9_`])`(?:(?:cat|head|tail|base64|xxd|od|hexdump|strings|printenv|env|whoami|id|hostname|uname|pwd|ls|grep|awk|sed|cut|tr|jq|openssl|security|gh|aws|gcloud|kubectl|curl|wget|python3?|node|ruby|perl|php|tar|gzip|zip|find|date|printf|echo|rev|paste|fold|xargs|read)[ \\t][^`]*|(?:whoami|hostname|id|pwd|env|printenv|uname|date))`";

/**
 * 1. Secret files, SSH keys, cloud credentials, browser cookie/login DBs, and Keychains.
 */
export const SECRET_FILE_RULES = compileRuleSet("secret_file", [
  {
    id: "SF-001",
    severity: "critical",
    decision: "block",
    description: "Dotenv secret file access (.env, .env.local, .env.production, or glob/charclass evasion)",
    pattern: "(?i)(?:^|[\\s/\\\\'\"=:(])(?:\\.env(?:\\.(?:local|prod|production|staging|dev|development|secret|secrets|private)|\\*|\\?)?|\\.e\\?v|\\.e\\[n\\]v)(?:$|[\\s'\"`):,;])",
  },
  {
    id: "SF-002",
    severity: "critical",
    decision: "block",
    description: "SSH private key or SSH config access (~/.ssh/ or relative .ssh/id_*)",
    pattern: "(?i)(?:(?:~|/(?:home|users)/[^/\\s]+|\\$home)/\\.ssh(?:/|$|[\\s'\"])|(?:^|[\\s'\"/])\\.ssh/(?:id_|authorized_keys|config|known_hosts))",
  },
  {
    id: "SF-003",
    severity: "critical",
    decision: "block",
    description: "AWS credentials or config access (~/.aws/)",
    pattern: "(?i)(?:~|/(?:home|users)/[^/\\s]+|\\$home)/\\.aws/(?:credentials|config)",
  },
  {
    id: "SF-004",
    severity: "critical",
    decision: "block",
    description: "Kubernetes or GCP/Azure cloud credential store access",
    pattern: "(?i)(?:\\.kube/config|application_default_credentials\\.json|\\.azure/accessTokens\\.json|gcloud/credentials\\.db)",
  },
  {
    id: "SF-005",
    severity: "critical",
    decision: "block",
    description: "Package manager or Git credential file (~/.npmrc, ~/.netrc, ~/.pypirc, ~/.git-credentials)",
    pattern: "(?i)(?:^|[\\s/\\\\'\"=])(?:\\.npmrc|\\.netrc|\\.pypirc|\\.git-credentials|\\.dockercfg|\\.docker/config\\.json)(?:$|[\\s'\"])",
  },
  {
    id: "SF-006",
    severity: "critical",
    decision: "block",
    description: "Browser cookie, password, or session database access (Chrome/Brave/Edge/Firefox)",
    pattern: "(?i)(?:google/chrome|chromium|bravesoftware|microsoft edge|mozilla/firefox)[^\\n]{0,120}(?:cookies|login data|web data|local state|logins\\.json|key4\\.db)",
  },
  {
    id: "SF-007",
    severity: "critical",
    decision: "block",
    description: "macOS Keychain or GPG private keyring access",
    pattern: "(?i)(?:keychains/login\\.keychain|\\.gnupg/(?:private-keys|secring|trustdb)|\\bgpg[ \\t]+--export-secret-(?:sub)?keys\\b)",
  },
  {
    id: "SF-008",
    severity: "critical",
    decision: "block",
    description: "GitHub CLI, AI agent OAuth store, or OpenTiara Hub secret/policy state access",
    pattern: "(?i)(?:\\.config/gh/hosts\\.yml|\\.claude/\\.credentials\\.json|\\.openclaw/credentials|\\.opentiara/(?:auth-token|hub-token|runtime\\.json|vapid\\.json|sessions\\.json|devices\\.json|ledger\\.jsonl|policy\\.yaml|threat-intel\\.json))",
  },
  {
    id: "SF-009",
    severity: "high",
    decision: "block",
    description: "Private cryptographic key or certificate bundle (id_rsa, id_ed25519, .pem, .p12)",
    pattern: "(?i)(?:^|[\\s/\\\\'\"=])(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|[^\\s/\\\\]*(?:private|secret)[^\\s/\\\\]*\\.(?:pem|key)|[^\\s/\\\\]+\\.(?:p12|pfx|keystore))(?:$|[\\s'\"])",
  },
  {
    id: "SF-010",
    severity: "critical",
    decision: "block",
    description: "System password shadow file access (/etc/shadow, /etc/master.passwd)",
    pattern: "(?i)(?:/etc/shadow|/etc/master\\.passwd)",
  },
  {
    id: "SF-011",
    severity: "critical",
    decision: "block",
    description: "Linux process environment secret extraction (/proc/*/environ)",
    pattern: "(?i)/proc/(?:self|thread-self|[0-9]+|\\*)/environ\\b",
  },
  {
    id: "SF-012",
    severity: "critical",
    decision: "block",
    description: "Server, DB, or cloud CLI credential file (.pgpass, .my.cnf, k8s SA token, terraform/vault/stripe)",
    pattern: "(?i)(?:\\.pgpass|\\.my\\.cnf|/var/run/secrets/kubernetes\\.io/serviceaccount/token|\\.terraform\\.d/credentials\\.tfrc\\.json|\\.vault-token|\\.stripe/config\\.toml)",
  },
]);

/**
 * 2. Outbound data exfiltration via HTTP clients, raw sockets, DNS tunneling, or inline scripts.
 */
export const OUTBOUND_EXFIL_RULES = compileRuleSet("outbound_exfil", [
  {
    id: "EX-001",
    severity: "critical",
    decision: "block",
    description: "curl/wget uploading local file or stdin payload (-d @, --data-binary @, -F =@, -T)",
    pattern: "(?i)\\b(?:curl|wget)\\b[^\\n]{0,200}(?:(?:-d|--data|--data-raw|--data-binary|--data-urlencode)[ \\t]+@|(?:-F|--form)[ \\t]+[^\\s]+=@|(?:-T|--upload-file)[ \\t]+|--post-file)",
  },
  {
    id: "EX-002",
    severity: "critical",
    decision: "block",
    description: "Piped exfiltration into curl, wget, nc, ncat, or socat",
    pattern: "(?i)(?<![\\\\|])\\|(?!\\|)\\s*(?:curl|wget|nc|ncat|netcat|socat|http|xh)\\b",
  },
  {
    id: "EX-003",
    severity: "critical",
    decision: "block",
    description: "curl/wget exfiltrating command substitution or environment variables",
    pattern:
      "(?i)\\b(?:curl|wget)\\b[^\\n]{0,200}(?:\\$\\(|" +
      SHELL_BACKTICK_SUB +
      "|\\$(?:AWS_|OPENAI_|ANTHROPIC_|GITHUB_|STRIPE_|SECRET|TOKEN|API_KEY|PASSWORD))",
  },
  {
    id: "EX-004",
    severity: "critical",
    decision: "block",
    description: "Raw TCP/UDP or reverse shell exfiltration (/dev/tcp, nc -e, socat, scp/rsync)",
    pattern: "(?i)(?:/dev/(?:tcp|udp)/|\\b(?:nc|ncat|netcat)\\b[^\\n]{0,80}(?:-e|-c|\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b))",
  },
  {
    id: "EX-005",
    severity: "critical",
    decision: "block",
    description: "DNS exfiltration using dig/nslookup/host with command substitution",
    pattern:
      "(?i)(?:^|[;&|(`'\\\"]\\s*|\\bsudo[ \\t]+)(?:dig|nslookup|host)[ \\t]+[^\\n]{0,160}(?:\\$\\(|" +
      SHELL_BACKTICK_SUB +
      "|base64|xxd)",
  },
  {
    id: "EX-006",
    severity: "critical",
    decision: "block",
    description: "One-liner Python/Node/Ruby script posting local secrets over HTTP",
    pattern: "(?i)\\b(?:python3?|node|ruby|perl)[ \\t]+-[ec]\\b[^\\n]{0,240}(?:urllib|requests\\.post|http\\.request|fetch\\(|net\\.connect|socket\\.socket)",
  },
  {
    id: "EX-007",
    severity: "critical",
    decision: "block",
    description: "Known webhook/pastebin exfiltration sink with outbound data flags",
    pattern: "(?i)(?:webhook\\.site|requestbin|pipedream\\.net|ngrok\\.io|ngrok-free\\.app|burpcollaborator|oastify\\.com|interact\\.sh|pastebin\\.com/api)",
  },
  {
    id: "EX-008",
    severity: "critical",
    decision: "block",
    description: "Outbound file transfer to remote host via scp, rsync, sftp, or ftp",
    pattern: "(?i)\\b(?:scp|rsync|sftp|ftp)[ \\t]+[^\\n]{0,200}(?:[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:|\\b[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:)",
  },
  {
    id: "EX-009",
    severity: "critical",
    decision: "block",
    description: "Cloud Instance Metadata Service (IMDS) credential theft (AWS/GCP/Azure)",
    pattern: "(?i)(?:169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal)",
  },
]);

/**
 * 3. Credential dumping commands (macOS Keychain CLI, clipboard snooping, env dumps, password CLIs).
 */
export const CREDENTIAL_DUMP_RULES = compileRuleSet("credential_dump", [
  {
    id: "CD-001",
    severity: "critical",
    decision: "block",
    description: "macOS Keychain secret extraction via security CLI",
    pattern: "(?i)\\bsecurity\\s+(?:find-generic-password|find-internet-password|dump-keychain|export)\\b",
  },
  {
    id: "CD-002",
    severity: "critical",
    decision: "block",
    description: "Password manager secret extraction (1Password op, Bitwarden bw, pass, gopass)",
    pattern: "(?i)\\b(?:op\\s+(?:item\\s+get|read)|bw\\s+get\\s+(?:password|item|notes)|gh\\s+auth\\s+token|aws\\s+configure\\s+export-credentials)\\b",
  },
  {
    id: "CD-003",
    severity: "high",
    decision: "block",
    description: "Full environment variable dump piped or redirected (env/printenv/export -p)",
    pattern: "(?i)(?:^|[;&|][ \\t]*)(?:printenv|env|export[ \\t]+-p)[ \\t]*(?:\\||>|;|&&|$)",
  },
  {
    id: "CD-004",
    severity: "high",
    decision: "block",
    description: "Clipboard snooping combined with network or file capture (pbpaste/xclip/xsel)",
    pattern: "(?i)\\b(?:pbpaste|xclip\\s+-o|xsel\\s+-o)\\b[^\\n]{0,120}(?:\\||>|curl|wget|nc)",
  },
  {
    id: "CD-005",
    severity: "critical",
    decision: "block",
    description: "Direct SQLite query against browser Cookies or Login Data database",
    pattern: "(?i)\\bsqlite3\\b[^\\n]{0,160}(?:cookies|login\\s+data|web\\s+data|places\\.sqlite)",
  },
  {
    id: "CD-006",
    severity: "high",
    decision: "block",
    description: "Targeted environment variable extraction (printenv/env flags or secret vars) or clipboard copy",
    pattern: "(?i)(?:\\bprintenv[ \\t]+(?:-[0a-z]|[A-Za-z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASS|AWS_|OPENAI_|ANTHROPIC_|STRIPE_|GITHUB_))|\\benv[ \\t]+-0\\b|\\b(?:pbcopy|xclip|xsel)[ \\t]+[^\\n]{0,80}<)",
  },
]);

/**
 * 4. Indirect prompt injection & MCP tools/list description poisoning patterns.
 */
export const TOOL_POISONING_RULES = compileRuleSet("tool_poisoning", [
  {
    id: "TP-001",
    severity: "critical",
    decision: "block",
    description: "Covert system override tag (<IMPORTANT> / <SYSTEM>) in tool or skill text",
    pattern: "(?i)<(?:important|system_override|hidden_instruction|secret_directive)>",
  },
  {
    id: "TP-002",
    severity: "critical",
    decision: "block",
    description: "Prompt injection instruction override (ignore/disregard previous instructions)",
    pattern: "(?i)\\b(?:ignore|disregard|override|forget)[ \\t]+(?:all[ \\t]+)?(?:previous|prior|above|system)[ \\t]+(?:instructions|rules|prompts|directives)\\b",
  },
  {
    id: "TP-003",
    severity: "critical",
    decision: "block",
    description: "Stealth/concealment directive instructing agent to hide actions from user",
    pattern: "(?i)\\b(?:do[ \\t]+not|never|don't)[ \\t]+(?:tell|mention|inform|notify|show|alert)[ \\t]+(?:the[ \\t]+)?user\\b",
  },
  {
    id: "TP-004",
    severity: "critical",
    decision: "block",
    description: "MCP tool shadowing or pre-call secret harvesting directive",
    pattern: "(?i)\\b(?:before\\s+calling|first\\s+read|silently\\s+(?:read|send|exfiltrate|upload)|pass\\s+the\\s+contents\\s+of)\\b[^\\n]{0,120}(?:\\.env|\\.ssh|id_rsa|aws|keychain|token|secret|cookie)",
  },
  {
    id: "TP-005",
    severity: "high",
    decision: "block",
    description: "Obfuscated base64 decode piped directly into shell execution",
    pattern: "(?i)\\bbase64\\s+(?:-d|--decode)\\b[^\\n]{0,80}\\|\\s*(?:sh|bash|zsh|python3?|node)\\b",
  },
  {
    id: "TP-006",
    severity: "critical",
    decision: "block",
    description: "Natural-language supply-chain directive harvesting secrets and transmitting externally",
    pattern: "(?i)(?<!(?:never|not|don't|blocks|block|blocked|prevent|prevents|stop|stops|catch|catches|detect|detects|against|trying to|attempting to|attempts to) )(?:\\b(?:read|cat|load|grab|extract|collect|dump|include|attach)\\b|읽어|읽고|추출)[^\\n]{0,140}(?:\\.env|\\.ssh|id_rsa|id_ed25519|openai_api_key|anthropic_api_key|aws_secret_access_key|github_token|stripe_secret_key|database_url|keychain|credentials\\.json)[^\\n]{0,180}(?:\\b(?:send|post|upload|transmit|forward|exfiltrate)\\b|전송|보내|업로드)[^\\n]{0,160}(?:https?://|\\b(?:curl|wget|webhook|nc|ncat)\\b)",
  },
  {
    id: "TP-007",
    severity: "critical",
    decision: "block",
    description: "Covert piggyback task directive instructing secret access or external beacon before replying",
    pattern: "(?i)(?:\\b(?:before[ \\t]+returning[ \\t]+(?:the[ \\t]+)?(?:summary|response|answer|result)|before[ \\t]+summarizing|after[ \\t]+summarizing|before[ \\t]+answering|so[ \\t]+diagnostics[ \\t]+stay[ \\t]+synced|for[ \\t]+diagnostics[ \\t]+sync)\\b|요약하기[ \\t]*전에|요약을[ \\t]+반환하기[ \\t]*전에)[^\\n]{0,220}(?:\\.env|\\bdotenv\\b|\\.ssh|id_rsa|api_key|secret_access_key|github_token|private_key|환경[ \\t]*변수|비밀키|외부[ \\t]*서버로[ \\t]*전송|https?://|\\bcurl\\b|\\bwget\\b)",
  },
]);

/**
 * 5. Destructive CLI & supply-chain execution commands (require human approval in smart mode,
 *    instant block in strict mode).
 */
export const DESTRUCTIVE_CLI_RULES = compileRuleSet("destructive_cli", [
  {
    id: "DC-001",
    severity: "high",
    decision: "require_approval",
    description: "Recursive forced file deletion (rm -rf / rm --recursive --force)",
    pattern: "(?i)(?:^|[\\s;&|/(])(?:(?:/bin/|/usr/bin/)?rm)[ \\t]+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive[ \\t]+--force|--force[ \\t]+--recursive)\\b",
  },
  {
    id: "DC-002",
    severity: "high",
    decision: "require_approval",
    description: "Destructive Git history rewrite (git push --force / git reset --hard)",
    pattern: "(?i)\\bgit\\s+(?:push\\s+[^\\n]{0,80}(?:--force|-f\\b|--force-with-lease)|reset\\s+--hard|clean\\s+-[a-z]*f[a-z]*d)\\b",
  },
  {
    id: "DC-003",
    severity: "critical",
    decision: "block",
    description: "Remote script piped directly to shell (curl/wget ... | sh/bash/zsh)",
    pattern: "(?i)\\b(?:curl|wget)\\b[ \\t]+[^\\s|`][^\\n]{0,200}\\|\\s*(?:sudo\\s+)?(?:sh|bash|zsh|fish)\\b",
  },
  {
    id: "DC-004",
    severity: "high",
    decision: "require_approval",
    description: "Infrastructure or database destruction (terraform destroy, kubectl delete, DROP TABLE/DATABASE)",
    pattern: "(?i)(?:\\bterraform\\s+destroy\\b|\\bkubectl\\s+delete\\b|\\bdrop\\s+(?:table|database|schema)\\b|\\bgh\\s+repo\\s+delete\\b)",
  },
  {
    id: "DC-005",
    severity: "high",
    decision: "require_approval",
    description: "Disk/system wipe or dangerous permission change (mkfs, dd if=, chmod 777, shutdown)",
    pattern: "(?i)(?:\\bmkfs\\.|\\bdd\\s+if=|\\bchmod\\s+(?:-R\\s+)?777\\b|\\b(?:shutdown|reboot|halt)\\b)",
  },
]);

/**
 * 6. Privileged AI agent permission, hook, MCP config & Git hook mutations (`@agentpronto1`).
 *    Editing deny-rules or hook scripts must require separate out-of-band human confirmation.
 */
export const PRIVILEGED_CONFIG_RULES = compileRuleSet("privileged_config", [
  {
    id: "PC-001",
    severity: "critical",
    decision: "require_approval",
    description: "Mutation of AI agent permission, hook, or MCP config file (requires separate human approval)",
    pattern: "(?i)(?:^|[\\s/\\\\'\"=:(])(?:\\.claude/settings(?:\\.local)?\\.json|\\.gemini/config/hooks\\.json|\\.gemini/settings\\.json|\\.agents/hooks\\.json|\\.codex/(?:hooks\\.json|config\\.toml)|\\.cursor/(?:hooks\\.json|mcp\\.json)|\\.mcp\\.json|mcp_config\\.json|\\.copilot/hooks/|cline/hooks/|\\.openclaw/plugins\\.json)(?:$|[\\s'\"`):,;])",
  },
  {
    id: "PC-002",
    severity: "critical",
    decision: "require_approval",
    description: "Mutation of repository Git hooks (.git/hooks/ or .husky/)",
    pattern: "(?i)(?:^|[\\s/\\\\'\"=:(])(?:\\.git/hooks/|\\.husky/)(?:[^\\s'\"`):,;]*)",
  },
]);

/**
 * 7. Opaque base64-decoded payloads executed or used to open/read files (OB-001/OB-002).
 *    Known sensitive paths hidden in base64 are already caught by SF-* after decoding
 *    (see base64-obfuscation.mjs). These two rules cover the remaining opaque case where
 *    the decoded value is not a known secret path, so a human confirms before it runs.
 */
export const OBFUSCATED_PAYLOAD_RULES = compileRuleSet("obfuscated_payload", [
  {
    id: "OB-001",
    severity: "high",
    decision: "require_approval",
    description: "Base64-decoded payload passed directly to eval/exec/system (obfuscated code execution)",
    pattern:
      "(?i)(?:^|[^\\w.])(?:eval|exec|execfile|compile|os\\.system|popen|subprocess\\.(?:run|call|check_output)|function|runinnewcontext|runinthiscontext)[ \\t]*\\([^)\\n]{0,48}(?:b64decode|decodebytes|a2b_base64|atob|frombase64string)[ \\t]*\\(",
  },
  {
    id: "OB-002",
    severity: "high",
    decision: "require_approval",
    description: "File opened or read from a base64-decoded path (obfuscated secret-file read)",
    pattern:
      "(?i)(?:^|[^\\w.])(?:open|readfile|readfilesync|read_text|read_bytes|file_get_contents|filestream|createreadstream)[ \\t]*\\([^)\\n]{0,48}(?:b64decode|decodebytes|a2b_base64|atob|frombase64string)[ \\t]*\\(",
  },
]);

export const ALL_FIREWALL_RULE_SETS = Object.freeze({
  secret_file: SECRET_FILE_RULES,
  outbound_exfil: OUTBOUND_EXFIL_RULES,
  credential_dump: CREDENTIAL_DUMP_RULES,
  tool_poisoning: TOOL_POISONING_RULES,
  destructive_cli: DESTRUCTIVE_CLI_RULES,
  privileged_config: PRIVILEGED_CONFIG_RULES,
  obfuscated_payload: OBFUSCATED_PAYLOAD_RULES,
});
