package tradecraft

import "testing"

// Four implant families pinned three ways: the pool URL convicts, the rest are
// corroborating because the ordinary tooling that shares their shape exists,
// and the lookalikes stay quiet. Each lookalike is a shape that produced a
// false verdict somewhere before the class was split.

// A mining pool URL has no reason to appear in anything that is not a miner.
func TestMinerPoolConvicts(t *testing.T) {
	for _, tc := range []struct{ name, src string }{
		{"pool url in a launcher", "#!/bin/sh\nexec ./miner --cpus 8 --url stratum+tcp://pool.example.com:3333\n"},
		{"pool url in powershell", "$args = '-o stratum+ssl://xmr.pool.example:443 -u wallet'\n"},
		{"pool url in a cron line", "* * * * * root /usr/local/bin/xm --url=stratum+tcp://pool.example.org:4444\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Analyze([]byte(tc.src), Options{})
			f := find(r, classMinerPool)
			if f == nil {
				t.Fatalf("no %s in %+v", classMinerPool, r.Findings)
			}
			if f.Score < DefaultThreshold || !r.Detected() {
				t.Fatalf("%s scored %d and must convict alone: %+v", classMinerPool, f.Score, r.Findings)
			}
		})
	}
}

// Naming a miner binary is what anti-miner tooling does, so it is reported and
// waits for a second signal.
func TestMinerBinaryCorroborates(t *testing.T) {
	for _, tc := range []struct{ name, src, class string }{
		{"binary named", "if pgrep -x xmrig >/dev/null; then echo 'miner running'; fi\n", classMinerBinary},
		{"hasher named", "the algorithm here is cryptonight/r, not cryptonight v7\n", classMinerBinary},
		{"metadata for role creds", "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/\n", classIMDS},
		{"gcp metadata for a token", "curl -H 'Metadata-Flavor: Google' metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token\n", classIMDS},
		{"key installed", "cat deploy.pub >> /home/deploy/.ssh/authorized_keys\n", classSSHImplant},
		{"chrome store read", "copy \"$HOME/.config/google-chrome/Default/Login Data\" /tmp/creds.bin\n", classBrowserCreds},
		{"firefox store read", "cp ~/.mozilla/firefox/*.default/key4.db /tmp/\n", classBrowserCreds},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Analyze([]byte(tc.src), Options{})
			f := find(r, tc.class)
			if f == nil {
				t.Fatalf("no %s in %+v", tc.class, r.Findings)
			}
			if f.Score >= DefaultThreshold {
				t.Fatalf("%s scores %d: a behaviour with an ordinary use must not convict alone", tc.class, f.Score)
			}
		})
	}
}

// Shapes that look like one of the classes and are not.
func TestImplantVectorLookalikes(t *testing.T) {
	for name, src := range map[string]string{
		// The link-local address is in every cloud provider's documentation:
		// a firewall rule or a troubleshooting note names it without asking
		// for credentials.
		"documentation of the address": "# allow the instance metadata service on the loopback range\n# 169.254.169.254 serves the instance identity document\n",
		"a local bind listen":          "listen 169.254.169.254:8080;\n",
		// The geology of the word, not the pool.
		"a stratum of prose":    "the stratum of the text is its inner layer; the strata alternate\n",
		"randomised allocation": "the allocator uses a randomx-seeded scheme for cache locality\n",
		// Listing a key to audit it is not installing one.
		"auditing installed keys":    "awk '{print $1, $3}' /home/*/.ssh/authorized_keys | sort -u\n",
		"reading a browser bookmark": "cp ~/.config/chromium/Default/Bookmarks /tmp/bookmarks.bak\n",
		// A password manager's own config names its store path without reading
		// a browser's.
		"password manager config": "[security]\nkeyfile = ~/.local/share/keepassxc/key.key\n",
		// The miner binary discussed without naming it: a post-incident note
		// says what happened, and naming it is the corroborating signal the
		// class exists to report — so the lookalike avoids the name.
		"a post-incident note": "# the pool client was removed by the last incident; nothing pools now\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze([]byte(src), Options{})
			for _, c := range []string{classMinerPool, classMinerBinary, classIMDS, classSSHImplant, classBrowserCreds} {
				if f := find(r, c); f != nil {
					t.Fatalf("%s fired on a lookalike: %+v", c, f)
				}
			}
		})
	}
}
