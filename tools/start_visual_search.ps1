param([int]$Port = 9095, [int]$VisualPort = 9194)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    if (!(Test-Path 'target/visual-search/vectors.npy')) {
        throw '请先运行 python tools/prepare_visual_model.py 和 python tools/visual_image_search.py --build'
    }
    foreach ($candidatePort in @($Port, $VisualPort)) {
        $probe = New-Object System.Net.Sockets.TcpClient
        try {
            $probe.Connect('127.0.0.1', $candidatePort)
            throw "端口 $candidatePort 已被占用，请停止旧实例或选择其他端口"
        } catch [System.Net.Sockets.SocketException] {
            # Connection refused means the port is available.
        } finally { $probe.Dispose() }
    }
    & tools/maven/bin/mvn.cmd -q -DskipTests compile
    if ($LASTEXITCODE -ne 0) { throw 'Java 编译失败' }
    $bridge = Start-Process python -ArgumentList 'tools/visual_image_search.py', '--serve', "$VisualPort" -WorkingDirectory $root -PassThru
    try {
        $ready = $false
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            if ($bridge.HasExited) { throw '视觉服务启动失败，请检查 Python 依赖、模型和索引' }
            try {
                $health = Invoke-RestMethod "http://127.0.0.1:$VisualPort/health" -TimeoutSec 1
                if ($health.status -eq 'ready') { $ready = $true; break }
            } catch { Start-Sleep -Milliseconds 500 }
        }
        if (!$ready) { throw '视觉服务启动超时' }
        Write-Host "识图页面：http://127.0.0.1:$Port/image-search.html"
        & tools/maven/bin/mvn.cmd spring-boot:run "-Dspring-boot.run.arguments=--server.port=$Port --server.address=127.0.0.1 --image.provider=local-visual --image.visual-url=http://127.0.0.1:$VisualPort/search"
    } finally {
        if (!$bridge.HasExited) { Stop-Process -Id $bridge.Id }
    }
} finally { Pop-Location }
