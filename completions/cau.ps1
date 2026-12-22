# PowerShell completion for the CAU EDR command line (cau).
#
# Install: add the output of `cau completion powershell` to your PowerShell $PROFILE:
#   cau completion powershell | Out-String | Invoke-Expression
#
# Every top-level command in `cau help` is registered here.

Register-ArgumentCompleter -Native -CommandName @('cau', 'cau.exe') -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $topCommands = @(
        'scan', 'hash', 'cluster', 'add-hash', 'add-fuzzy',
        'eval', 'heldout', 'rules', 'coverage', 'honesty',
        'quarantine', 'canary', 'peel', 'evasion', 'model',
        'firmware', 'boot-scan', 'hwid', 'ps', 'net',
        'persist', 'defend', 'installed', 'inventory', 'patches',
        'posture', 'notify', 'pq-icmp', 'capabilities', 'feed', 'intake',
        'update', 'selftest', 'verify-self', 'diag', 'bundle', 'completion',
        'version', 'help'
    )

    $subCommands = @{
        'eval'       = @('validate', 'run', 'report', 'diff', 'gate', 'temporal', 'policy', 'help')
        'heldout'    = @('init', 'pull', 'add', 'remove', 'list', 'manifest', 'help')
        'rules'      = @('lint', 'list')
        'quarantine' = @('add', 'list', 'restore', 'verify', 'delete', 'help')
        'canary'     = @('plant', 'check')
        'evasion'    = @('report', 'bench')
        'model'      = @('list', 'verify', 'promote', 'rollback', 'card', 'score')
        'firmware'   = @('scan')
        'net'        = @('block', 'unblock', 'blocks', 'clear', 'isolate', 'unisolate', 'dns')
        'feed'       = @('list', 'check', 'update')
        'pq-icmp'    = @('keygen', 'acl', 'dashboard', 'agent', 'send', 'fetch', 'command', 'tunnel', 'deploy', 'help')
        'bundle'     = @('update', 'checksums', 'sbom', 'keygen')
        'completion' = @('bash', 'zsh', 'fish', 'powershell')
    }

    $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })
    if ($tokens.Count -le 1 -or ($tokens.Count -eq 2 -and $wordToComplete -ne '')) {
        $topCommands | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
        return
    }

    $cmd = $tokens[1]
    if ($tokens.Count -eq 2 -or ($tokens.Count -eq 3 -and $wordToComplete -ne '' -and -not $wordToComplete.StartsWith('-'))) {
        if ($subCommands.ContainsKey($cmd)) {
            $subCommands[$cmd] | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
            return
        }
    }
}
