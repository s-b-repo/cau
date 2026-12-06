# Dot-source me: scripts/bounded.ps1
#
# Runs a native executable with a deadline, and does nothing else.
#
# A smoke test that can hang is worse than one that fails. `& $path ...` runs the
# child inside this shell, and GitHub's step timeout reaches the shell rather than
# the descendants the shell started, so a child that never returns keeps the step
# alive past its own timeout-minutes. The windows-amd64 job died exactly that way:
# its "Verify Windows MSI install, upgrade and uninstall" step carries
# timeout-minutes: 12, ran 31m46s, and the whole job was cancelled at its 35-minute
# budget — so the run reported a cancellation, and nothing about what had hung.
#
# The shape is Invoke-Msi's, which native-installer-smoke.ps1 already uses for
# msiexec and which is proven on the runners: a -PassThru handle, a WaitForExit
# with a deadline, and a Kill that takes the child with it past it. The output
# goes to a file because -PassThru does not carry it in-process, and a file is
# also what the failure path tails.

function Invoke-BoundedNative {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        # No [AllowEmpty()] on this: that attribute type does not exist — the
        # collection one is [AllowEmptyCollection()] — and an attribute that
        # fails to resolve is a parse error, which took both windows jobs down
        # on PR #23. It is also not needed: the parameter is not mandatory, so
        # a caller omitting it gets @() from the default.
        [string[]]$ArgumentList = @(),
        [int]$Seconds = 300,
        [string]$What = 'native command'
    )

    # ${What}, not $What: inside double quotes a colon after a bare name is read
    # as a scope modifier ($env:, $global:, ...), so "$What: ..." is a parse
    # error rather than a sentence. The braces delimit the name.
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "${What}: no executable at $Path" }
    $capture = Join-Path $env:RUNNER_TEMP ([Guid]::NewGuid().ToString('N') + '.out')
    # No -NoNewWindow: Invoke-Msi below does not use it either, and the two
    # redirection flags and -NoNewWindow are not a combination worth betting on.
    $result = Start-Process $Path -ArgumentList $ArgumentList -PassThru `
        -RedirectStandardOutput $capture
    if (-not $result.WaitForExit($Seconds * 1000)) {
        $result.Kill()
        if (Test-Path -LiteralPath $capture) { Get-Content -Tail 40 -LiteralPath $capture }
        throw "$What did not finish within $Seconds seconds"
    }
    $code = $result.ExitCode
    $text = ''
    if (Test-Path -LiteralPath $capture) {
        $text = Get-Content -Raw -LiteralPath $capture
        Remove-Item -LiteralPath $capture -Force -ErrorAction SilentlyContinue
    }
    return [pscustomobject]@{ ExitCode = $code; Output = @($text) }
}