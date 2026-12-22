# fish completion for the CAU EDR command line (cau).
#
# Install (make install):     $(PREFIX)/share/fish/vendor_completions.d/cau.fish
# Install (Arch):             /usr/share/fish/vendor_completions.d/cau.fish
# Or print it from this binary: cau completion fish

# Top level: no path completion, only the verbs.
complete -c cau -f
complete -c cau -n __fish_use_subcommand -a scan -d 'scan files and directories'
complete -c cau -n __fish_use_subcommand -a hash -d 'print SHA-256, imphash, TLSH and ssdeep digests'
complete -c cau -n __fish_use_subcommand -a cluster -d 'group PE files by import-table similarity'
complete -c cau -n __fish_use_subcommand -a add-hash -d 'append a hash signature to the database'
complete -c cau -n __fish_use_subcommand -a add-fuzzy -d 'append a TLSH / ssdeep / imphash signature'
complete -c cau -n __fish_use_subcommand -a eval -d 'corpus evaluation harness'
complete -c cau -n __fish_use_subcommand -a heldout -d 'encrypted held-out recall corpus'
complete -c cau -n __fish_use_subcommand -a rules -d 'lint or list the YARA rules'
complete -c cau -n __fish_use_subcommand -a coverage -d 'ATT&CK coverage matrix of the shipped content'
complete -c cau -n __fish_use_subcommand -a honesty -d 'coverage, measurements and content integrity in one document'
complete -c cau -n __fish_use_subcommand -a quarantine -d 'vault flagged files'
complete -c cau -n __fish_use_subcommand -a canary -d 'plant decoys and detect tampering'
complete -c cau -n __fish_use_subcommand -a peel -d 'walk an obfuscation chain'
complete -c cau -n __fish_use_subcommand -a evasion -d 'measure how fragile the shipped detections are'
complete -c cau -n __fish_use_subcommand -a model -d 'the signed registry of the model artifacts'
complete -c cau -n __fish_use_subcommand -a firmware -d 'parse a UEFI firmware image'
complete -c cau -n __fish_use_subcommand -a boot-scan -d 'read the boot chain, read-only'
complete -c cau -n __fish_use_subcommand -a hwid -d 'snapshot and compare the hardware identity'
complete -c cau -n __fish_use_subcommand -a persist -d 'audit the host for persistence'
complete -c cau -n __fish_use_subcommand -a defend -d 'chain every layer into correlated incidents'
complete -c cau -n __fish_use_subcommand -a ps -d 'scan the live process table'
complete -c cau -n __fish_use_subcommand -a net -d 'scan the network plane; block confirmed peers'
complete -c cau -n '__fish_seen_subcommand_from net' -a 'block unblock blocks clear isolate unisolate dns' -d 'manage network blocks, host isolation, and resolver checks'
complete -c cau -n '__fish_seen_subcommand_from net defend' -l packet-interface -r -f -a 'any off' -d 'Linux Ethernet interface for passive capture'
complete -c cau -n '__fish_seen_subcommand_from net defend' -l packet-window -r -f -d 'packet capture duration for a one-shot scan'
complete -c cau -n __fish_use_subcommand -a installed -d 'audit installed-package maintainer scripts'
complete -c cau -n __fish_use_subcommand -a inventory -d 'list registered system software and collection coverage'
complete -c cau -n '__fish_seen_subcommand_from inventory' -l format -r -f -a 'text json' -d 'output format'
complete -c cau -n __fish_use_subcommand -a patches -d 'assess cached OS update and restart readiness'
complete -c cau -n '__fish_seen_subcommand_from patches' -l format -r -f -a 'text json' -d 'output format'
complete -c cau -n '__fish_seen_subcommand_from patches' -l online -d 'query macOS Software Update'
complete -c cau -n __fish_use_subcommand -a posture -d 'read firewall and disk encryption settings'
complete -c cau -n '__fish_seen_subcommand_from posture' -l format -r -f -a 'text json' -d 'output format'
complete -c cau -n __fish_use_subcommand -a notify -d 'show cau defend incidents as desktop notifications'
complete -c cau -n '__fish_seen_subcommand_from notify' -l log -r -F -d 'incident log to follow'
complete -c cau -n '__fish_seen_subcommand_from notify' -l from-start -d 'also show incidents already in the log'
complete -c cau -n '__fish_seen_subcommand_from notify' -l min-score -r -f -d 'ignore incidents scoring below this'
complete -c cau -n '__fish_seen_subcommand_from notify' -l max-per-minute -r -f -d 'notifications per minute before summarising'
complete -c cau -n '__fish_seen_subcommand_from notify' -l once -d 'show what the log holds now and exit'
complete -c cau -n '__fish_seen_subcommand_from notify' -l dry-run -d 'print instead of sending'
complete -c cau -n __fish_use_subcommand -a pq-icmp -d 'post-quantum multi-channel ICMP transport & Management Dashboard API'
complete -c cau -n __fish_use_subcommand -a capabilities -d 'report platform capability providers and support'
complete -c cau -n '__fish_seen_subcommand_from capabilities' -l format -r -f -a 'text json' -d 'output format'
complete -c cau -n '__fish_seen_subcommand_from capabilities' -l kernel-report -r -F -d 'saved Linux kernel drift report'
complete -c cau -n __fish_use_subcommand -a diag -d 'generate a redacted diagnostics bundle'
complete -c cau -n '__fish_seen_subcommand_from diag' -l format -r -f -a 'json tar.gz' -d 'output format'
complete -c cau -n '__fish_seen_subcommand_from diag' -l output -r -F -d 'output file path'
complete -c cau -n '__fish_seen_subcommand_from diag' -l config -r -F -d 'agent config path'
complete -c cau -n '__fish_seen_subcommand_from diag' -l log -r -F -d 'defend JSONL log to tail and redact'
complete -c cau -n '__fish_seen_subcommand_from diag' -l tail -r -f -d 'maximum log lines to include'
complete -c cau -n '__fish_seen_subcommand_from diag' -l db -r -F -d 'signature database path'
complete -c cau -n '__fish_seen_subcommand_from diag' -l rules -r -F -d 'YARA rules path'
complete -c cau -n '__fish_seen_subcommand_from diag' -l fuzzy-db -r -F -d 'fuzzy signature database path'
complete -c cau -n __fish_use_subcommand -a feed -d 'manage the abuse-intel feed'
complete -c cau -n __fish_use_subcommand -a intake -d 'ingest a threat-intel feed'
complete -c cau -n __fish_use_subcommand -a update -d 'install a signed signature-DB bundle'
complete -c cau -n __fish_use_subcommand -a selftest -d 'verify detection content integrity'
complete -c cau -n __fish_use_subcommand -a verify-self -d 'verify this binary against the release manifest'
complete -c cau -n __fish_use_subcommand -a bundle -d 'produce signed release artifacts (CI)'
complete -c cau -n __fish_use_subcommand -a version -d 'print the version'
complete -c cau -n __fish_use_subcommand -a help

# Second level: the subcommands that mirror main.go.
complete -c cau -n '__fish_seen_subcommand_from eval' -a 'validate run report diff gate policy temporal help'
complete -c cau -n '__fish_seen_subcommand_from heldout' -a 'init add pull sync remove rm list ls manifest help'
complete -c cau -n '__fish_seen_subcommand_from rules' -a 'lint list help'
complete -c cau -n '__fish_seen_subcommand_from quarantine' -a 'add list restore verify delete help'
complete -c cau -n '__fish_seen_subcommand_from canary' -a 'plant check help'
complete -c cau -n '__fish_seen_subcommand_from evasion' -a 'report bench help'
complete -c cau -n '__fish_seen_subcommand_from firmware' -a 'scan'
complete -c cau -n '__fish_seen_subcommand_from model' -a 'list verify promote rollback card score help'
complete -c cau -n '__fish_seen_subcommand_from feed' -a 'list check update help'
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -a 'keygen acl dashboard agent send fetch command tunnel deploy help'
complete -c cau -n '__fish_seen_subcommand_from bundle' -a 'update checksums sbom keygen help'

# The flags that are common to the scanning family.
complete -c cau -n '__fish_seen_subcommand_from scan' -l file -d 'a single file'
complete -c cau -n '__fish_seen_subcommand_from scan' -l dir -d 'a directory to scan recursively'
complete -c cau -n '__fish_seen_subcommand_from scan' -l external -d 'auto-discover and scan mounted external/removable storage'
complete -c cau -n '__fish_seen_subcommand_from scan' -l wine -d 'auto-discover and scan installed Wine/Proton prefixes'
complete -c cau -n '__fish_seen_subcommand_from scan' -l vms -d 'auto-discover and scan installed VM configs and shared folders'
complete -c cau -n '__fish_seen_subcommand_from scan' -l skip-vm-disks -d 'skip large virtual machine disk image blobs'
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-external -d 'do not auto-discover or watch external/removable storage'
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-wine -d 'do not auto-discover or watch Wine/Proton prefix drop zones'
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-vms -d 'do not auto-discover or watch installed VM configs and shared folders'
complete -c cau -n '__fish_seen_subcommand_from scan' -l db -d 'hash signature database'
complete -c cau -n '__fish_seen_subcommand_from scan' -l rules -d 'YARA rules directory'
complete -c cau -n '__fish_seen_subcommand_from scan' -l fuzzy-db -d 'fuzzy-hash database'
complete -c cau -n '__fish_seen_subcommand_from scan hash cluster' -l format -d 'output format' -r -f -a 'text json sarif ocsf'
complete -c cau -n '__fish_seen_subcommand_from scan' -l format -d 'SIEM sink format or STIX bundle' -r -f -a 'ecs cef leef gelf syslog syslog-ecs syslog-cef syslog-leef otlp stix'
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-url -d 'forward findings to a collector (udp/tcp/tls/https)' -r
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-format -d 'sink format for --sink-url' -r -f -a 'ecs cef leef gelf syslog syslog-ecs syslog-cef syslog-leef otlp'
complete -c cau -n '__fish_seen_subcommand_from scan' -l output -d 'write the report to a file' -r
complete -c cau -n '__fish_seen_subcommand_from scan' -l fail-on -d 'findings tier that fails the run' -r -f -a 'clean heuristic malicious none'
complete -c cau -n '__fish_seen_subcommand_from scan' -l jobs -d 'parallel workers' -r
complete -c cau -n '__fish_seen_subcommand_from scan' -l interval -d 'run as a daemon on this interval' -r
complete -c cau -n '__fish_seen_subcommand_from scan' -l quarantine -d 'vault flagged files as they are found'
complete -c cau -n '__fish_seen_subcommand_from scan' -l pretty -d 'pretty-print JSON'
complete -c cau -n '__fish_seen_subcommand_from scan' -l quiet -d 'suppress the banner and progress'
complete -c cau -f -l help -d 'print help'

# Additional flags synced with completions/cau.bash
complete -c cau -n '__fish_seen_subcommand_from scan' -l signers
complete -c cau -n '__fish_seen_subcommand_from scan' -l feed
complete -c cau -n '__fish_seen_subcommand_from scan' -l max-in-memory
complete -c cau -n '__fish_seen_subcommand_from scan' -l yara-timeout
complete -c cau -n '__fish_seen_subcommand_from scan' -l quarantine-store
complete -c cau -n '__fish_seen_subcommand_from scan' -l quarantine-level
complete -c cau -n '__fish_seen_subcommand_from scan' -l follow-symlinks
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-fail-on-scan-error
complete -c cau -n '__fish_seen_subcommand_from scan' -l heuristic-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l static-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l stego-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l encchain-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l lnk-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l ole-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l pdf-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l iso-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l pkg-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l peel-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l archive-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l chm-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l tradecraft-threshold
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-yara
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-heuristics
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-static
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-fuzzy
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-stego
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-fusion
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-encchain
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-lnk
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-ole
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-pdf
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-iso
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-pkg
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-peel
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-archive
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-chm
complete -c cau -n '__fish_seen_subcommand_from scan' -l no-tradecraft
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-index
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-auth-env
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-ca
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-insecure
complete -c cau -n '__fish_seen_subcommand_from scan' -l sink-timeout
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-url
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-user
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-password-env
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-ca
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-insecure
complete -c cau -n '__fish_seen_subcommand_from scan' -l wazuh-timeout
complete -c cau -n '__fish_seen_subcommand_from scan' -l provenance
complete -c cau -n '__fish_seen_subcommand_from scan' -l provenance-root
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l out
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l key
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l http
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l listen
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l transport
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l token-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l acl
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l audit-log
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l totp-skew
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l state
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l tls-cert
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l tls-key
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l require-enroll-token
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l bootstrap-enroll-token-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l verify-sender
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l board-pubkey
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-tunnel-hostname
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-tunnel-id
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-trusted-proxies
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-access-aud
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-access-team-domain
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-require-access
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-access-id-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cf-access-secret-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l log
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l max-alerts
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l relay-target
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l relay-pubkey
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l relay-channels
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l relay-transport
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l target
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l channels
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l message
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l file
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l url
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l limit
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l user
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l role
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l agents
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l cidrs
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l issuer
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l quorum
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l seed
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l seed-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l algo
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l totp1
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l totp2
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l action
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l targets
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l artifact
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l reason
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l approve
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l hostname
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l tunnel-id
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l service
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l credentials-file
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l systemd
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l dir
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l mode
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l bin
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l service-user
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l admin
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l admin2
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l force
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l json
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l agent-id
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l group
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l poll-interval
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l enroll-token-env
complete -c cau -n '__fish_seen_subcommand_from pq-icmp' -l insecure
complete -c cau -n '__fish_seen_subcommand_from cluster' -l min-similarity
complete -c cau -n '__fish_seen_subcommand_from cluster' -l imphashes
complete -c cau -n '__fish_seen_subcommand_from cluster' -l max-in-memory
complete -c cau -n '__fish_seen_subcommand_from eval' -l corpus
complete -c cau -n '__fish_seen_subcommand_from eval' -l db
complete -c cau -n '__fish_seen_subcommand_from eval' -l rules
complete -c cau -n '__fish_seen_subcommand_from eval' -l fuzzy-db
complete -c cau -n '__fish_seen_subcommand_from eval' -l baseline
complete -c cau -n '__fish_seen_subcommand_from eval' -l candidate
complete -c cau -n '__fish_seen_subcommand_from eval' -l policy
complete -c cau -n '__fish_seen_subcommand_from eval' -l out
complete -c cau -n '__fish_seen_subcommand_from eval' -l report
complete -c cau -n '__fish_seen_subcommand_from eval' -l json
complete -c cau -n '__fish_seen_subcommand_from eval' -l format
complete -c cau -n '__fish_seen_subcommand_from eval' -l max-drop
complete -c cau -n '__fish_seen_subcommand_from eval' -l split
complete -c cau -n '__fish_seen_subcommand_from eval' -l verify-hashes
complete -c cau -n '__fish_seen_subcommand_from eval' -l require-provenance
complete -c cau -n '__fish_seen_subcommand_from eval' -l jobs
complete -c cau -n '__fish_seen_subcommand_from eval' -l max-file-size
complete -c cau -n '__fish_seen_subcommand_from eval' -l on-error
complete -c cau -n '__fish_seen_subcommand_from eval' -l quiet
complete -c cau -n '__fish_seen_subcommand_from eval' -l heuristic-threshold
complete -c cau -n '__fish_seen_subcommand_from eval' -l static-threshold
complete -c cau -n '__fish_seen_subcommand_from eval' -l stego-threshold
complete -c cau -n '__fish_seen_subcommand_from eval' -l encchain-threshold
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-yara
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-heuristics
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-static
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-encchain
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-format-passes
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-stego
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-fusion
complete -c cau -n '__fish_seen_subcommand_from eval' -l no-hash
complete -c cau -n '__fish_seen_subcommand_from rules' -l rules
complete -c cau -n '__fish_seen_subcommand_from rules' -l profile
complete -c cau -n '__fish_seen_subcommand_from rules' -l format
complete -c cau -n '__fish_seen_subcommand_from rules' -l output
complete -c cau -n '__fish_seen_subcommand_from rules' -l strict
complete -c cau -n '__fish_seen_subcommand_from coverage' -l rules
complete -c cau -n '__fish_seen_subcommand_from coverage' -l no-yara
complete -c cau -n '__fish_seen_subcommand_from coverage' -l db
complete -c cau -n '__fish_seen_subcommand_from coverage' -l fuzzy-db
complete -c cau -n '__fish_seen_subcommand_from coverage' -l format
complete -c cau -n '__fish_seen_subcommand_from coverage' -l output
complete -c cau -n '__fish_seen_subcommand_from coverage' -l pretty
complete -c cau -n '__fish_seen_subcommand_from coverage' -l expect
complete -c cau -n '__fish_seen_subcommand_from coverage' -l record
complete -c cau -n '__fish_seen_subcommand_from coverage' -l include-info
complete -c cau -n '__fish_seen_subcommand_from coverage' -l frameworks
complete -c cau -n '__fish_seen_subcommand_from coverage' -l quiet
complete -c cau -n '__fish_seen_subcommand_from heldout' -l root
complete -c cau -n '__fish_seen_subcommand_from heldout' -l db
complete -c cau -n '__fish_seen_subcommand_from heldout' -l url
complete -c cau -n '__fish_seen_subcommand_from heldout' -l source
complete -c cau -n '__fish_seen_subcommand_from heldout' -l sha256
complete -c cau -n '__fish_seen_subcommand_from heldout' -l key-file
complete -c cau -n '__fish_seen_subcommand_from heldout' -l batch
complete -c cau -n '__fish_seen_subcommand_from heldout' -l family
complete -c cau -n '__fish_seen_subcommand_from heldout' -l label
complete -c cau -n '__fish_seen_subcommand_from heldout' -l license
complete -c cau -n '__fish_seen_subcommand_from heldout' -l limit
complete -c cau -n '__fish_seen_subcommand_from heldout' -l notes
complete -c cau -n '__fish_seen_subcommand_from heldout' -l retries
complete -c cau -n '__fish_seen_subcommand_from heldout' -l out
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l store
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l format
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l force
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l keep
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l threat
complete -c cau -n '__fish_seen_subcommand_from quarantine' -l to
complete -c cau -n '__fish_seen_subcommand_from canary' -l dir
complete -c cau -n '__fish_seen_subcommand_from canary' -l manifest
complete -c cau -n '__fish_seen_subcommand_from canary' -l count
complete -c cau -n '__fish_seen_subcommand_from canary' -l format
complete -c cau -n '__fish_seen_subcommand_from feed' -l feed
complete -c cau -n '__fish_seen_subcommand_from feed' -l from
complete -c cau -n '__fish_seen_subcommand_from feed' -l url
complete -c cau -n '__fish_seen_subcommand_from feed' -l replace
complete -c cau -n '__fish_seen_subcommand_from feed' -l allow-private-url
complete -c cau -n '__fish_seen_subcommand_from feed' -l manifest
complete -c cau -n '__fish_seen_subcommand_from feed' -l no-rebaseline
complete -c cau -n '__fish_seen_subcommand_from feed' -l sign-key
complete -c cau -n '__fish_seen_subcommand_from evasion' -l file
complete -c cau -n '__fish_seen_subcommand_from evasion' -l corpus
complete -c cau -n '__fish_seen_subcommand_from evasion' -l rules
complete -c cau -n '__fish_seen_subcommand_from evasion' -l db
complete -c cau -n '__fish_seen_subcommand_from evasion' -l format
complete -c cau -n '__fish_seen_subcommand_from evasion' -l limit
complete -c cau -n '__fish_seen_subcommand_from model' -l registry
complete -c cau -n '__fish_seen_subcommand_from model' -l sig
complete -c cau -n '__fish_seen_subcommand_from model' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from model' -l model
complete -c cau -n '__fish_seen_subcommand_from model' -l file
complete -c cau -n '__fish_seen_subcommand_from model' -l sidecar
complete -c cau -n '__fish_seen_subcommand_from model' -l fail-at
complete -c cau -n '__fish_seen_subcommand_from model' -l format
complete -c cau -n '__fish_seen_subcommand_from model' -l out
complete -c cau -n '__fish_seen_subcommand_from peel' -l format
complete -c cau -n '__fish_seen_subcommand_from peel' -l jobs
complete -c cau -n '__fish_seen_subcommand_from peel' -l stream
complete -c cau -n '__fish_seen_subcommand_from peel' -l max-depth
complete -c cau -n '__fish_seen_subcommand_from peel' -l max-nodes
complete -c cau -n '__fish_seen_subcommand_from peel' -l max-children
complete -c cau -n '__fish_seen_subcommand_from peel' -l max-output
complete -c cau -n '__fish_seen_subcommand_from peel' -l timeout
complete -c cau -n '__fish_seen_subcommand_from firmware' -l format
complete -c cau -n '__fish_seen_subcommand_from firmware' -l threshold
complete -c cau -n '__fish_seen_subcommand_from firmware' -l implants
complete -c cau -n '__fish_seen_subcommand_from firmware' -l rules
complete -c cau -n '__fish_seen_subcommand_from firmware' -l no-yara
complete -c cau -n '__fish_seen_subcommand_from firmware' -l db
complete -c cau -n '__fish_seen_subcommand_from firmware' -l fail-on
complete -c cau -n '__fish_seen_subcommand_from firmware' -l max-members
complete -c cau -n '__fish_seen_subcommand_from firmware' -l no-static
complete -c cau -n '__fish_seen_subcommand_from honesty' -l format
complete -c cau -n '__fish_seen_subcommand_from honesty' -l output
complete -c cau -n '__fish_seen_subcommand_from honesty' -l eval
complete -c cau -n '__fish_seen_subcommand_from honesty' -l expect
complete -c cau -n '__fish_seen_subcommand_from honesty' -l db
complete -c cau -n '__fish_seen_subcommand_from honesty' -l rules
complete -c cau -n '__fish_seen_subcommand_from honesty' -l fuzzy-db
complete -c cau -n '__fish_seen_subcommand_from honesty' -l manifest
complete -c cau -n '__fish_seen_subcommand_from honesty' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from honesty' -l no-timestamp
complete -c cau -n '__fish_seen_subcommand_from honesty' -l strict
complete -c cau -n '__fish_seen_subcommand_from hwid' -l sysfs
complete -c cau -n '__fish_seen_subcommand_from hwid' -l format
complete -c cau -n '__fish_seen_subcommand_from hwid' -l redact
complete -c cau -n '__fish_seen_subcommand_from hwid' -l record
complete -c cau -n '__fish_seen_subcommand_from hwid' -l check
complete -c cau -n '__fish_seen_subcommand_from hwid' -l force
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l disk
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l esp
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l efivars
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l sysfs
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l proc
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l offline
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l dbx-reference
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l format
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l threshold
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l record
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l check
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l sign-key
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from boot-scan' -l force
complete -c cau -n '__fish_seen_subcommand_from ps' -l format
complete -c cau -n '__fish_seen_subcommand_from ps' -l threshold
complete -c cau -n '__fish_seen_subcommand_from ps' -l proc-root
complete -c cau -n '__fish_seen_subcommand_from ps' -l feed
complete -c cau -n '__fish_seen_subcommand_from ps' -l respond
complete -c cau -n '__fish_seen_subcommand_from ps' -l respond-score
complete -c cau -n '__fish_seen_subcommand_from ps' -l interval
complete -c cau -n '__fish_seen_subcommand_from ps' -l block-exe
complete -c cau -n '__fish_seen_subcommand_from ps' -l kernel-bin
complete -c cau -n '__fish_seen_subcommand_from ps' -l kernel-events
complete -c cau -n '__fish_seen_subcommand_from ps' -l allow-live-pids
complete -c cau -n '__fish_seen_subcommand_from net' -l format
complete -c cau -n '__fish_seen_subcommand_from net' -l threshold
complete -c cau -n '__fish_seen_subcommand_from net' -l feed
complete -c cau -n '__fish_seen_subcommand_from net' -l proc-root
complete -c cau -n '__fish_seen_subcommand_from net' -l etc-root
complete -c cau -n '__fish_seen_subcommand_from net' -l interval
complete -c cau -n '__fish_seen_subcommand_from net' -l respond
complete -c cau -n '__fish_seen_subcommand_from net' -l block-ttl
complete -c cau -n '__fish_seen_subcommand_from net' -l sever
complete -c cau -n '__fish_seen_subcommand_from net' -l dry-run
complete -c cau -n '__fish_seen_subcommand_from net' -l backend
complete -c cau -n '__fish_seen_subcommand_from net' -l ledger
complete -c cau -n '__fish_seen_subcommand_from net' -l reason
complete -c cau -n '__fish_seen_subcommand_from net' -l allow
complete -c cau -n '__fish_seen_subcommand_from net' -l expect
complete -c cau -n '__fish_seen_subcommand_from net' -l scope
complete -c cau -n '__fish_seen_subcommand_from net' -l run-root
complete -c cau -n '__fish_seen_subcommand_from persist' -l root
complete -c cau -n '__fish_seen_subcommand_from persist' -l format
complete -c cau -n '__fish_seen_subcommand_from persist' -l threshold
complete -c cau -n '__fish_seen_subcommand_from persist' -l all
complete -c cau -n '__fish_seen_subcommand_from defend' -l once
complete -c cau -n '__fish_seen_subcommand_from defend' -l interval
complete -c cau -n '__fish_seen_subcommand_from defend' -l watch
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-watch
complete -c cau -n '__fish_seen_subcommand_from defend' -l respond
complete -c cau -n '__fish_seen_subcommand_from defend' -l quarantine
complete -c cau -n '__fish_seen_subcommand_from defend' -l quarantine-store
complete -c cau -n '__fish_seen_subcommand_from defend' -l block-exe
complete -c cau -n '__fish_seen_subcommand_from defend' -l kernel-bin
complete -c cau -n '__fish_seen_subcommand_from defend' -l kernel-events
complete -c cau -n '__fish_seen_subcommand_from defend' -l canary-manifest
complete -c cau -n '__fish_seen_subcommand_from defend' -l package-interval
complete -c cau -n '__fish_seen_subcommand_from defend' -l selftest-interval
complete -c cau -n '__fish_seen_subcommand_from defend' -l selftest-manifest
complete -c cau -n '__fish_seen_subcommand_from defend' -l selftest-pubkey
complete -c cau -n '__fish_seen_subcommand_from defend' -l feed-reload
complete -c cau -n '__fish_seen_subcommand_from defend' -l rules
complete -c cau -n '__fish_seen_subcommand_from defend' -l db
complete -c cau -n '__fish_seen_subcommand_from defend' -l fuzzy-db
complete -c cau -n '__fish_seen_subcommand_from defend' -l feed
complete -c cau -n '__fish_seen_subcommand_from defend' -l format
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-process
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-persistence
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-network
complete -c cau -n '__fish_seen_subcommand_from defend' -l no-selftest
complete -c cau -n '__fish_seen_subcommand_from defend' -l netblock
complete -c cau -n '__fish_seen_subcommand_from defend' -l block-ttl
complete -c cau -n '__fish_seen_subcommand_from defend' -l sever
complete -c cau -n '__fish_seen_subcommand_from defend' -l netblock-dry-run
complete -c cau -n '__fish_seen_subcommand_from defend' -l ingest
complete -c cau -n '__fish_seen_subcommand_from defend' -l ingest-max-age
complete -c cau -n '__fish_seen_subcommand_from defend' -l etc-root
complete -c cau -n '__fish_seen_subcommand_from defend' -l host-root
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-url
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-user
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-password-env
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-ca
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-insecure
complete -c cau -n '__fish_seen_subcommand_from defend' -l wazuh-timeout
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-url
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-format
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-index
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-auth-env
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-ca
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-insecure
complete -c cau -n '__fish_seen_subcommand_from defend' -l sink-timeout
complete -c cau -n '__fish_seen_subcommand_from defend' -l forward-queue
complete -c cau -n '__fish_seen_subcommand_from defend' -l pq-icmp-target
complete -c cau -n '__fish_seen_subcommand_from defend' -l pq-icmp-pubkey
complete -c cau -n '__fish_seen_subcommand_from defend' -l pq-icmp-channels
complete -c cau -n '__fish_seen_subcommand_from defend' -l pq-icmp-transport
complete -c cau -n '__fish_seen_subcommand_from defend' -l pq-icmp-token-env
complete -c cau -n '__fish_seen_subcommand_from defend' -l cf-access-id-env
complete -c cau -n '__fish_seen_subcommand_from defend' -l cf-access-secret-env
complete -c cau -n '__fish_seen_subcommand_from defend' -l config
complete -c cau -n '__fish_seen_subcommand_from defend' -l report-only
complete -c cau -n '__fish_seen_subcommand_from defend' -l siem
complete -c cau -n '__fish_seen_subcommand_from defend' -l persist-root
complete -c cau -n '__fish_seen_subcommand_from defend' -l dpkg-info
complete -c cau -n '__fish_seen_subcommand_from defend' -l pacman-local
complete -c cau -n '__fish_seen_subcommand_from defend' -l proc-root
complete -c cau -n '__fish_seen_subcommand_from installed' -l format
complete -c cau -n '__fish_seen_subcommand_from installed' -l threshold
complete -c cau -n '__fish_seen_subcommand_from installed' -l feed
complete -c cau -n '__fish_seen_subcommand_from installed' -l dpkg-info
complete -c cau -n '__fish_seen_subcommand_from installed' -l pacman-local
complete -c cau -n '__fish_seen_subcommand_from intake' -l input
complete -c cau -n '__fish_seen_subcommand_from intake' -l url
complete -c cau -n '__fish_seen_subcommand_from intake' -l taxii
complete -c cau -n '__fish_seen_subcommand_from intake' -l added-after
complete -c cau -n '__fish_seen_subcommand_from intake' -l taxii-state
complete -c cau -n '__fish_seen_subcommand_from intake' -l auth-env
complete -c cau -n '__fish_seen_subcommand_from intake' -l allow-http
complete -c cau -n '__fish_seen_subcommand_from intake' -l allow-private-url
complete -c cau -n '__fish_seen_subcommand_from intake' -l provenance
complete -c cau -n '__fish_seen_subcommand_from intake' -l format
complete -c cau -n '__fish_seen_subcommand_from intake' -l db
complete -c cau -n '__fish_seen_subcommand_from intake' -l output
complete -c cau -n '__fish_seen_subcommand_from intake' -l dry-run
complete -c cau -n '__fish_seen_subcommand_from selftest' -l db
complete -c cau -n '__fish_seen_subcommand_from selftest' -l rules
complete -c cau -n '__fish_seen_subcommand_from selftest' -l fuzzy-db
complete -c cau -n '__fish_seen_subcommand_from selftest' -l manifest
complete -c cau -n '__fish_seen_subcommand_from selftest' -l record
complete -c cau -n '__fish_seen_subcommand_from selftest' -l sign-key
complete -c cau -n '__fish_seen_subcommand_from selftest' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from selftest' -l canary-manifest
complete -c cau -n '__fish_seen_subcommand_from selftest' -l config
complete -c cau -n '__fish_seen_subcommand_from selftest' -l feed
complete -c cau -n '__fish_seen_subcommand_from selftest' -l kernel-guard-bin
complete -c cau -n '__fish_seen_subcommand_from selftest' -l kernel-guard-dir
complete -c cau -n '__fish_seen_subcommand_from update' -l from
complete -c cau -n '__fish_seen_subcommand_from update' -l url
complete -c cau -n '__fish_seen_subcommand_from update' -l db
complete -c cau -n '__fish_seen_subcommand_from update' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from update' -l dry-run
complete -c cau -n '__fish_seen_subcommand_from update' -l allow-downgrade
complete -c cau -n '__fish_seen_subcommand_from verify-self' -l from
complete -c cau -n '__fish_seen_subcommand_from verify-self' -l url
complete -c cau -n '__fish_seen_subcommand_from verify-self' -l name
complete -c cau -n '__fish_seen_subcommand_from verify-self' -l pubkey
complete -c cau -n '__fish_seen_subcommand_from bundle' -l db
complete -c cau -n '__fish_seen_subcommand_from bundle' -l db-version
complete -c cau -n '__fish_seen_subcommand_from bundle' -l min-engine
complete -c cau -n '__fish_seen_subcommand_from bundle' -l out
complete -c cau -n '__fish_seen_subcommand_from bundle' -l sign-key
complete -c cau -n '__fish_seen_subcommand_from bundle' -l binary
complete -c cau -n '__fish_seen_subcommand_from bundle' -l ed25519-key
complete -c cau -n '__fish_seen_subcommand_from bundle' -l hybrid
complete -c cau -n '__fish_seen_subcommand_from bundle' -l output
complete -c cau -n '__fish_seen_subcommand_from add-hash' -l hash
complete -c cau -n '__fish_seen_subcommand_from add-hash' -l type
complete -c cau -n '__fish_seen_subcommand_from add-hash' -l name
complete -c cau -n '__fish_seen_subcommand_from add-hash' -l db
complete -c cau -n '__fish_seen_subcommand_from add-fuzzy' -l file
complete -c cau -n '__fish_seen_subcommand_from add-fuzzy' -l type
complete -c cau -n '__fish_seen_subcommand_from add-fuzzy' -l hash
complete -c cau -n '__fish_seen_subcommand_from add-fuzzy' -l name
complete -c cau -n '__fish_seen_subcommand_from add-fuzzy' -l db
