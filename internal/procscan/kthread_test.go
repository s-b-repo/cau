package procscan

import "testing"

func TestStyledKthreadNameAvoidsUserspaceFalsePositives(t *testing.T) {
	benign := []string{
		"kvm", "kvm_stat", "kvmd", "migration", "migrations", "migration-tool",
		"bash", "sshd", "python3", "kworker-monitor",
	}
	for _, comm := range benign {
		if styledKthreadName(comm) {
			t.Errorf("styledKthreadName(%q) = true, want false (userspace false positive)", comm)
		}
	}

	malicious := []string{
		"[kworker/0:1]", "[kflushd]", "[migration/0]", "[kvm-pit/12]",
		"kworker/u8:1", "kworker", "ksoftirqd/0", "kthreadd", "kswapd0",
		"kauditd", "rcu_sched", "migration/0", "kvm-pit/1234",
	}
	for _, comm := range malicious {
		if !styledKthreadName(comm) {
			t.Errorf("styledKthreadName(%q) = false, want true", comm)
		}
	}
}

func TestTruncated15CharSystemCommIsNotExeMismatch(t *testing.T) {
	rp := rawProc{
		comm:      "systemd-journal",
		exeTarget: "/usr/lib/systemd/systemd-journald",
	}
	if cls, score, _, _, _ := masquerade(rp); cls != "" || score != 0 {
		t.Fatalf("truncated 15-char systemd-journald flagged as %q (score %d)", cls, score)
	}
}
