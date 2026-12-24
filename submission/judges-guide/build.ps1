# Makes the judges' PDF from guide.html with Microsoft Edge.
# Asks for the view-only key, so the key is only ever in the finished PDF (which git ignores).
param([string]$Key, [string]$Out = (Join-Path $PSScriptRoot "PromptWall-guide-for-judges.pdf"))
$ErrorActionPreference = "Stop"

if (-not $Key) { $Key = Read-Host "View-only key for the judges (pw_view_...)" }
$Key = $Key.Trim()
if ($Key -notmatch '^pw_view_[A-Za-z0-9_-]+$') { throw "This is not a view-only key. It has to start with pw_view_." }

$edge = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | ForEach-Object { Join-Path $_ "Microsoft\Edge\Application\msedge.exe" } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw "Microsoft Edge was not found." }

$work = Join-Path ([IO.Path]::GetTempPath()) ("promptwall-guide-" + [guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null
try {
    $html = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "guide.html")).Replace("{{JUDGE_KEY}}", $Key)
    # The page is printed from a temporary folder, so it has to be told where the pictures are.
    $html = $html.Replace("<head>", "<head><base href=`"$(([Uri]"$PSScriptRoot\").AbsoluteUri)`">")
    [IO.File]::WriteAllText("$work\guide.html", $html)
    # Printed next to the page first, so an older PDF is never mistaken for the new one.
    $options = "--headless", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer", "--virtual-time-budget=10000",
        "--user-data-dir=`"$work\profile`"", "--print-to-pdf=`"$work\guide.pdf`"", "`"$(([Uri]"$work\guide.html").AbsoluteUri)`""
    $run = Start-Process $edge -ArgumentList $options -PassThru -WindowStyle Hidden
    if (-not $run.WaitForExit(60000)) { $run.Kill(); throw "Edge took too long. Please try again." }
    if (-not (Test-Path "$work\guide.pdf")) { throw "Edge did not make the PDF." }
    Copy-Item "$work\guide.pdf" $Out -Force
    Write-Host "Done: $Out"
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
