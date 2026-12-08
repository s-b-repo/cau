package tradecraft

// Container escape, Kubernetes cluster abuse, and CI/CD / package supply-chain
// attack detectors.

const (
	classContainerEscape = "tradecraft.container.escape"
	classK8sAbuse        = "tradecraft.kubernetes.cluster-abuse"
	classSupplyChainHook = "tradecraft.supplychain.install-or-ci-hook"
)

func init() {
	catalog[classContainerEscape] = catalogEntry{8, "T1548.001", "container breakout primitive (cgroup release_agent, docker.sock host mount, nsenter PID 1, or core_pattern escape)"}
	catalog[classK8sAbuse] = catalogEntry{8, "T1552.005", "Kubernetes ServiceAccount token theft/API abuse or privileged host-escape pod specification"}
	catalog[classSupplyChainHook] = catalogEntry{8, "T1195.002", "CI/CD workflow or package install hook (package.json, setup.py, GitHub Actions, Terraform) runs remote code or exfiltrates secrets"}

	vectors = append(vectors, containerSupplyVectors...)
}

var containerSupplyVectors = []vector{
	// ── Container Escape / Breakout ──
	v(classContainerEscape, "release_agent", `release_agent`, `(?:notify_on_release|cgroup\.procs|rdma|memory)`).within(sameUnit),
	v(classContainerEscape, "docker.sock", `/var/run/docker\.sock`, `(?:"Privileged"\s*:\s*true|"Binds"\s*:\s*\[\s*"/:/|chroot\s+/host|--privileged\b[^\n]{0,80}-v\s+/:/|-v\s+/:/[^\n]{0,80}chroot)`).within(sameUnit),
	v(classContainerEscape, "nsenter", `\bnsenter\b[^\n]{0,120}(?:-t\s*1\b|--target(?:=|\s+)1\b)[^\n]{0,120}(?:-m\b|--mount\b)`),
	v(classContainerEscape, "core_pattern", `/proc/sys/kernel/core_pattern`, `(?:\|\s*/|>>|>\s|tee\b)`).within(sameUnit),
	v(classContainerEscape, "mount", `\bmount\b[^\n]{0,80}/dev/(?:sd[a-z]\d*|nvme\d+n\d+p\d+|vd[a-z]\d*|xvd[a-z]\d*)\s+/\S+`, `\bchroot\b`).within(sameUnit),

	// ── Kubernetes ServiceAccount token & privileged pod abuse ──
	v(classK8sAbuse, "serviceaccount/token", `/var/run/secrets/kubernetes\.io/serviceaccount/token`,
		`(?:kubernetes\.default\.svc|/api/v1/(?:secrets|namespaces/[^/\s]+/pods)|/exec\?|curl\s+[^\n]{0,120}-(?:d|F|X\s+POST)\b)`).within(sameUnit),
	v(classK8sAbuse, "hostpid", `\bhostPID\s*:\s*true\b`, `(?:\bprivileged\s*:\s*true\b|\bhostPath\s*:\s*\n?\s*path\s*:\s*/\s*(?:\n|$))`).within(sameUnit),

	// ── Supply-chain: npm package.json / Python setup.py / GitHub Actions / Terraform ──
	v(classSupplyChainHook, "install", `"(?:preinstall|postinstall|install)"\s*:\s*"[^"\n]*(?:curl\s+[^\n"]*\|\s*(?:ba)?sh|wget\s+[^\n"]*\|\s*(?:ba)?sh|powershell(?:\.exe)?\b|base64\s+-d)`),
	v(classSupplyChainHook, "install", `"(?:preinstall|postinstall|install)"\s*:`, `\bprocess\.env\b`, `(?:https?://|\bfetch\s*\(|\bhttp\.request\b|\bdns\.lookup\b)`).within(sameUnit),
	v(classSupplyChainHook, "cmdclass", `\bcmdclass\s*=\s*\{[^}]{0,120}['"](?:install|develop|egg_info)['"]`,
		`(?:\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call|check_output)\s*\(|\burllib\.request\b|\brequests\.(?:get|post)\b|\bexec\s*\(\s*base64)`).within(sameUnit),
	v(classSupplyChainHook, "actions_runtime_token", `\bACTIONS_RUNTIME_TOKEN\b`, `(?:\bcurl\b|\bwget\b|\bbase64\b|\brequests\.post\b|\bfetch\s*\()`).within(sameUnit),
	v(classSupplyChainHook, "secrets.", `\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}`, `(?:\bcurl\b[^\n]{0,120}(?:-d\b|--data|https?://[^\s]+\?)|\bbase64\b[^\n]{0,80}\|\s*curl\b|\bwebhook\.site\b|\boast\.)`).within(sameUnit),
	v(classSupplyChainHook, "github.event.", `\brun\s*:\s*\|?[^\n]{0,160}\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}`),
	v(classSupplyChainHook, "local-exec", `provisioner\s+"local-exec"`, `(?:curl\s+[^\n]{0,120}\|\s*(?:ba)?sh|wget\s+[^\n]{0,120}\|\s*(?:ba)?sh|AWS_SECRET_ACCESS_KEY[^\n]{0,120}curl)`).within(sameUnit),
}
