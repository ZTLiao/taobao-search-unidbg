$ErrorActionPreference = 'SilentlyContinue'
$root = Split-Path -Parent $PSScriptRoot
$flag = Join-Path $root 'target\native-image-search-done.flag'
if (Test-Path $flag) { exit 0 }
$api = 'http://127.0.0.1:9090'
$resultFile = Join-Path $root 'target\native-image-search-result.json'

$status = Invoke-RestMethod -Method Get -Uri "$api/api/login/status"
$loggedIn = $false
if ($status.ok -and $status.data -and $status.data.loggedIn) { $loggedIn = $true }

if (-not $loggedIn) {
    $cookieFile = Join-Path $root 'target\taobao-browser-cookie.txt'
    python (Join-Path $PSScriptRoot 'extract_opencode_cookies.py') --out $cookieFile | Out-Null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $cookieFile)) {
        $ck = (Get-Content $cookieFile -Raw).Trim()
        if ($ck -match 'cookie2=' -and $ck -match 'unb=') {
            $injected = Invoke-RestMethod -Method Post -Uri "$api/api/login/cookie" -ContentType 'application/json' `
                -Body (@{cookie=$ck} | ConvertTo-Json -Compress)
            if ($injected.ok) { $loggedIn = $true }
        }
    }
}
if (-not $loggedIn) { exit 0 }

$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root 'tools\assets\iphone18.jpg')))
$body = @{imageBase64=$b64;human=$false;signBackend='rpc';page=1;pageSize=60} | ConvertTo-Json -Compress
$r = Invoke-RestMethod -Method Post -Uri "$api/api/image_search" -ContentType 'application/json' -Body $body
if ($r.success -and $r.items -and $r.items.Count -gt 0) {
    $r | ConvertTo-Json -Depth 12 | Set-Content $resultFile -Encoding UTF8
    "success items=$($r.items.Count) at $(Get-Date -Format o)" | Set-Content $flag -Encoding UTF8
    exit 0
}
"waiting ret=$($r.ret) gateway=$($r.gatewayRet)" | Set-Content (Join-Path $root 'target\native-image-search-last.txt') -Encoding UTF8
exit 1
