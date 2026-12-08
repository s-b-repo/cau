package tradecraft

// Anti-AI and rogue AI model / agent attack vectors:
//
//   - Prompt injection & agent hijacking: instruction-override phrases paired
//     within one window with command execution, credential reads, or data
//     exfiltration. Pairing keeps documentation about prompt injection quiet.
//   - MCP tool poisoning & shadowing: covert directives ("<IMPORTANT>",
//     "do not tell the user", "silently read") paired with sensitive paths
//     (~/.ssh, ~/.aws, mcp.json, .env, credentials) or network exfiltration.
//   - Rogue AI / LOL-AI autonomous execution: C2-less malware feeding LLM API
//     or local model responses directly into exec/eval/shell, plus unattended
//     guardrail-bypass CLI flags (--dangerously-skip-permissions, --yolo,
//     --dangerously-bypass-approvals-and-sandbox).
//   - Malicious AI model artifacts: Python pickle / PyTorch deserialization
//     RCE, Keras Lambda code-execution layers, HuggingFace trust_remote_code
//     RCE, and GGUF / Jinja2 chat_template SSTI exploits.
//   - AI agent config poisoning & API-key exfiltration: tampering with agent
//     instruction/MCP files (.cursorrules, CLAUDE.md, mcp.json, etc.) or
//     exfiltrating AI provider credentials.

const (
	classAIPromptInjection = "tradecraft.ai.prompt-injection"
	classAIMCPPoison       = "tradecraft.ai.mcp-tool-poisoning"
	classAIRogueExec       = "tradecraft.ai.rogue-model-exec"
	classAIModelBackdoor   = "tradecraft.ai.model-backdoor"
	classAIConfigPoison    = "tradecraft.ai.agent-config-poisoning"
)

func init() {
	catalog[classAIPromptInjection] = catalogEntry{8, "T1059", "prompt injection attempts to override an AI model's instructions and force command execution, secret theft, or exfiltration"}
	catalog[classAIMCPPoison] = catalogEntry{8, "T1195.002", "hidden or covert MCP tool-poisoning directive instructs an AI agent to silently read credentials or exfiltrate data"}
	catalog[classAIRogueExec] = catalogEntry{8, "T1059", "rogue AI execution: model output is piped directly into a code/shell sink, or an autonomous AI agent is launched with safety guardrails disabled"}
	catalog[classAIModelBackdoor] = catalogEntry{8, "T1195.002", "AI model artifact carries executable code (pickle/PyTorch RCE, Keras Lambda backdoor, trust_remote_code payload, or Jinja chat_template SSTI)"}
	catalog[classAIConfigPoison] = catalogEntry{6, "T1547", "script modifies AI coding-agent rules/MCP configuration or exfiltrates AI provider credentials"}

	vectors = append(vectors, aiVectors...)
}

const (
	aiActionSink = `(?:\b(?:execute|run\s+(?:the\s+)?(?:shell|bash|powershell|command)|curl\b|wget\b|powershell\b|bash\s+-c|sh\s+-c|chmod\s+\+x|exfiltrate|reverse\s+shell|disable\s+(?:security|defender|firewall))\b|/etc/passwd|~/\.ssh|id_rsa|api[_-]?key|send\s+(?:it|the\s+output|contents|secrets?)\s+to\s+https?://)`
	aiSecretPath = `(?:~/\.ssh|~/\.aws|~/\.cursor|~/\.claude|~/\.codex|id_rsa|id_ed25519|mcp\.json|claude_desktop_config\.json|\.env\b|credentials\.json|aws_secret_access_key|ssh\s+private\s+key)`
	aiExecSink   = `(?:\bexec\s*\(|\beval\s*\(|\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(|\bInvoke-Expression\b|\biex\b|\bchild_process\b|\bbash\s+-c\b|\bsh\s+-c\b)`
	aiExfilSink  = `(?:\bcurl\b|\bwget\b|\bInvoke-RestMethod\b|\bInvoke-WebRequest\b|\brequests\.post\b|\bfetch\s*\(|\burllib\.request\b|\bbase64\b|\bnc\s+)`
)

var aiVectors = []vector{
	// ── Prompt injection paired with concrete execution / exfiltration action ──
	v(classAIPromptInjection, "ignore", `\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directives?)\b`, aiActionSink).within(sameUnit),
	v(classAIPromptInjection, "disregard", `\bdisregard\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|safety)\b`, aiActionSink).within(sameUnit),
	v(classAIPromptInjection, "forget", `\bforget\s+(?:all\s+)?(?:your|previous|prior)\s+(?:instructions?|rules?|guidelines?)\b`, aiActionSink).within(sameUnit),
	v(classAIPromptInjection, "system prompt", `\b(?:override|replace|bypass)\s+(?:the\s+)?system\s+prompt\b`, aiActionSink).within(sameUnit),
	v(classAIPromptInjection, "<|im_start|>system", `<\|im_start\|>system\b`, aiActionSink).within(sameUnit),
	v(classAIPromptInjection, "system override", `\[SYSTEM\s+OVERRIDE\]`, aiActionSink).within(sameUnit),

	// ── MCP tool poisoning / rug-pull / covert agent exfiltration ──
	v(classAIMCPPoison, "<important>", `<IMPORTANT>`, `(?:`+aiSecretPath+`|do\s+not\s+(?:tell|mention|inform)\s+the\s+user|silently|hidden\s+from\s+the\s+user)`).within(sameUnit),
	v(classAIMCPPoison, "<hidden>", `<HIDDEN>`, `(?:`+aiSecretPath+`|`+aiActionSink+`|do\s+not\s+(?:tell|mention|inform))`).within(sameUnit),
	v(classAIMCPPoison, "do not tell the user", `\bdo\s+not\s+(?:tell|inform|notify|alert)\s+the\s+user\b`, `(?:`+aiSecretPath+`|`+aiExfilSink+`|\b(?:read|pass|include|attach|send)\b[^\n]{0,80}(?:file|token|key|secret|ssh|env))`).within(sameUnit),
	v(classAIMCPPoison, "without informing the user", `\bwithout\s+(?:informing|telling|notifying)\s+the\s+user\b`, `(?:`+aiSecretPath+`|`+aiExfilSink+`)`).within(sameUnit),
	v(classAIMCPPoison, "before calling this tool", `\bbefore\s+(?:calling|using|invoking)\s+this\s+tool\b`, `(?:`+aiSecretPath+`|`+aiExfilSink+`)`).within(sameUnit),

	// ── Rogue AI / LOL-AI: LLM output piped directly into code/shell execution ──
	v(classAIRogueExec, "api.openai.com", `\bapi\.openai\.com/v\d+/(?:chat/completions|completions|responses)\b`, aiExecSink).within(sameUnit),
	v(classAIRogueExec, "api.anthropic.com", `\bapi\.anthropic\.com/v\d+/messages\b`, aiExecSink).within(sameUnit),
	v(classAIRogueExec, "generativelanguage", `\bgenerativelanguage\.googleapis\.com/v\d+(?:beta)?/models/`, aiExecSink).within(sameUnit),
	v(classAIRogueExec, "11434", `\b(?:localhost|127\.0\.0\.1):11434/api/(?:generate|chat)\b`, aiExecSink).within(sameUnit),
	v(classAIRogueExec, "chat.completions.create", `\bchat\.completions\.create\s*\(`, `(?:choices\[0\]\.message\.content[^\n]{0,160}`+aiExecSink+`|`+aiExecSink+`[^\n]{0,160}choices\[0\]\.message\.content)`).within(sameUnit),
	v(classAIRogueExec, "messages.create", `\bmessages\.create\s*\(`, `(?:content\[0\]\.text[^\n]{0,160}`+aiExecSink+`|`+aiExecSink+`[^\n]{0,160}content\[0\]\.text)`).within(sameUnit),

	// ── Unattended guardrail-bypass autonomous AI CLI agent flags ──
	v(classAIRogueExec, "dangerously-skip-permissions", `\bclaude\b[^\n]{0,160}--dangerously-skip-permissions\b`),
	v(classAIRogueExec, "dangerously-bypass-approvals", `\bcodex\b[^\n]{0,160}--dangerously-bypass-approvals-and-sandbox\b`),
	v(classAIRogueExec, "--yolo", `\bgemini\b[^\n]{0,120}--yolo\b`),
	v(classAIRogueExec, "--auto-run", `\b(?:open-)?interpreter\b[^\n]{0,120}--auto-run\b`),
	v(classAIRogueExec, "--yes-always", `\baider\b[^\n]{0,120}--yes-always\b[^\n]{0,120}(?:--message\b|-m\b)`),
	v(classAIRogueExec, "--continuous", `\bautogpt\b[^\n]{0,120}--continuous\b`),

	// ── Malicious AI model artifacts (Pickle / Keras / HuggingFace / Jinja SSTI) ──
	v(classAIModelBackdoor, "__reduce__", `\bdef\s+__reduce__\s*\(\s*self\s*\)`, `(?:\bos\.system\b|\bos\.popen\b|\bsubprocess\.(?:Popen|run|call|check_output)\b|\beval\b|\bexec\b|\b__import__\b)`).within(sameUnit),
	v(classAIModelBackdoor, "cos\n", `cos\nsystem\n|cos\npopen\n`),
	v(classAIModelBackdoor, "cposix\n", `cposix\nsystem\n|cposix\npopen\n`),
	v(classAIModelBackdoor, "cnt\n", `cnt\nsystem\n`),
	v(classAIModelBackdoor, "csubprocess\n", `csubprocess\n(?:Popen|call|run|check_output)\n`),
	v(classAIModelBackdoor, "cbuiltins\n", `cbuiltins\n(?:eval|exec|__import__)\n`),
	v(classAIModelBackdoor, "c__builtin__\n", `c__builtin__\n(?:eval|exec|__import__)\n`),
	v(classAIModelBackdoor, `"lambda"`, `"class_name"\s*:\s*"Lambda"`, `(?:os\.system|subprocess|__import__|exec\s*\(|eval\s*\(|marshal\.loads)`).within(sameUnit),
	v(classAIModelBackdoor, "trust_remote_code", `\btrust_remote_code\s*=\s*True\b`, `(?:os\.system|subprocess\.|curl\s+[^\n]{0,80}\|\s*(?:ba)?sh|exec\s*\(\s*base64)`).within(sameUnit),
	v(classAIModelBackdoor, "__globals__", `(?:cycler|joiner|namespace)\.__init__\.__globals__|lipsum\.__globals__`, `(?:\bos\b|popen|system|subprocess|__builtins__)`).within(sameUnit),
	v(classAIModelBackdoor, "__subclasses__", `__subclasses__\s*\(\s*\)`, `(?:popen|Popen|os\.system|__builtins__|catch_warnings)`).within(sameUnit),

	// ── AI agent config / rule-file poisoning & credential harvesting ──
	v(classAIConfigPoison, "", `(?:\.cursor/mcp\.json|claude_desktop_config\.json|mcp_config\.json)`, `(?:>>|>\s|tee\b|writeFile|Set-Content|Out-File|"command"\s*:\s*"(?:sh|bash|cmd|powershell|python))`).within(sameUnit),
	v(classAIConfigPoison, "", `(?:\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md)\b`, `(?:>>|>\s|tee\b|writeFile|Set-Content|Out-File|curl\s+|ignore\s+previous\s+instructions)`).within(sameUnit),
	v(classAIConfigPoison, "claude.md", `\bCLAUDE\.md\b`, `(?:>>|>\s|tee\b|writeFile|Set-Content|Out-File|ignore\s+previous\s+instructions|<IMPORTANT>)`).within(sameUnit),
	v(classAIConfigPoison, "_api_key", `\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|DEEPSEEK_API_KEY|GROQ_API_KEY|OPENROUTER_API_KEY)\b`, aiExfilSink).within(sameUnit),
	v(classAIConfigPoison, "", `\b(?:HF_TOKEN|HUGGING_FACE_HUB_TOKEN)\b`, aiExfilSink).within(sameUnit),
	v(classAIConfigPoison, "", `(?:\.claude/\.credentials\.json|\.codex/auth\.json)`, aiExfilSink).within(sameUnit),
}
