#compdef cau cau-mcp
# zsh completion for the CAU EDR command line (cau).
#
# Install (make install):     $(PREFIX)/share/zsh/site-functions/_cau
# Install (Debian):           /usr/share/zsh/vendor-completions/_cau
# Install (Arch):             /usr/share/zsh/site-functions/_cau
# Or print it from this binary: cau completion zsh
#
# The subcommand table mirrors the dispatch in main.go; cmd_completion_test.go
# asserts every command in "cau help" also appears here, so the two cannot
# drift apart silently.

_cau() {
    local -a top
    top=(
        scan hash cluster add-hash add-fuzzy eval heldout rules coverage honesty
        quarantine canary peel evasion model firmware boot-scan hwid ps net persist defend installed inventory patches posture notify pq-icmp capabilities diag feed intake update
        selftest verify-self bundle version help
    )

    _arguments -C '1:command:->command' '*::arg:->args'

    case $state in
        command)
            _describe -t commands 'cau command' top
            ;;
        args)
            local -a sub
            case ${words[2]} in
                eval)
                    sub=(validate run report diff gate policy temporal help)
                    ;;
                heldout)
                    sub=(init add pull sync remove rm list ls manifest help)
                    ;;
                rules)
                    sub=(lint list help)
                    ;;
                quarantine)
                    sub=(add list restore verify delete help)
                    ;;
                canary)
                    sub=(plant check help)
                    ;;
                feed)
                    sub=(list check update help)
                    ;;
                evasion)
                    sub=(report bench help)
                    ;;
                firmware)
                    sub=(scan)
                    ;;
                model)
                    sub=(list verify promote rollback card score help)
                    ;;
                net)
                    sub=(block unblock blocks clear isolate unisolate dns)
                    if [[ ${words[CURRENT]} == -* || ${words[CURRENT-1]} == --packet-* ]]; then
                        _arguments '--packet-interface[Linux Ethernet interface for passive capture]:interface:(any off)' \
                            '--packet-window[capture duration for a one-shot scan]:duration:'
                        return
                    fi
                    ;;
                defend)
                    _arguments '--packet-interface[Linux Ethernet interface for passive capture]:interface:(any off)' \
                        '--packet-window[capture duration for a one-shot scan]:duration:' '*:path:_files'
                    return
                    ;;
                inventory|posture)
                    _arguments '--format[output format]:format:(text json)'
                    return
                    ;;
                patches)
                    _arguments '--format[output format]:format:(text json)' '--online[query macOS Software Update]'
                    return
                    ;;
                notify)
                    _arguments '--log[incident log to follow]:file:_files' '--from-start[also show incidents already in the log]' \
                        '--min-score[ignore incidents scoring below this]:score:' '--max-per-minute[notifications per minute before summarising]:count:' \
                        '--once[show what the log holds now and exit]' '--dry-run[print instead of sending]'
                    return
                    ;;
                capabilities)
                    _arguments '--format[output format]:format:(text json)' '--kernel-report[saved Linux kernel drift report]:file:_files'
                    return
                    ;;
                diag)
                    _arguments '--format[output format]:format:(json tar.gz)' '--output[output file path]:file:_files' \
                        '--config[agent config path]:file:_files' '--log[defend JSONL log to tail]:file:_files' \
                        '--tail[maximum log lines to include]:count:' '--db[signature database path]:file:_files' \
                        '--rules[YARA rules path]:file:_files' '--fuzzy-db[fuzzy signature database path]:file:_files'
                    return
                    ;;
                bundle)
                    sub=(update checksums sbom keygen help)
                    ;;
                pq-icmp)
                    sub=(keygen acl dashboard agent send fetch command tunnel deploy help)
                    ;;
                *)
                    _files
                    return
                    ;;
            esac
            _describe -t subcommands 'cau subcommand' sub
            ;;
    esac
}
