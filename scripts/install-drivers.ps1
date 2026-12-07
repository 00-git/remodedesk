# 下载并安装已签名的第三方驱动（虚拟显示器 / 虚拟手柄）
#
# 只调用官方安装包，不修改、不重新签名。需要管理员权限。

param(
    [ValidateSet('vdd', 'vigem', 'all')]
    [string]$What = 'all',
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'

function Get-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Get-Admin)) {
    Write-Host "需要管理员权限，正在重新以管理员启动…" -ForegroundColor Yellow
    $args = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -What $What"
    if ($Yes) { $args += " -Yes" }
    Start-Process powershell -Verb RunAs -ArgumentList $args
    exit
}

function Fetch-LatestAsset {
    param(
        [string]$Repo,          # owner/name
        [string]$Filter         # 文件名里包含的关键字
    )
    $api = "https://api.github.com/repos/$Repo/releases/latest"
    Write-Host "查询 $Repo 最新发布…"
    $rel = Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'remodedesk' }
    $asset = $rel.assets | Where-Object { $_.name -like $Filter } | Select-Object -First 1
    if (-not $asset) {
        throw "$Repo 的最新发布里没有匹配 '$Filter' 的文件（请手动去 $($rel.html_url) 下载）"
    }
    $out = Join-Path $env:TEMP $asset.name
    Write-Host "下载 $($asset.name) …"
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $out -UseBasicParsing
    $hash = (Get-FileHash $out -Algorithm SHA256).Hash
    Write-Host "SHA256: $hash"
    Write-Host "来源  : $($asset.browser_download_url)"
    return $out
}

$ids = $What
if ($What -eq 'all') { $ids = @('vdd', 'vigem') } else { $ids = @($What) }

foreach ($id in $ids) {
    switch ($id) {
        'vdd' {
            Write-Host ""
            Write-Host "=== Virtual Display Driver（虚拟显示器，MTT 版，SignPath 签名）==="
            $file = Fetch-LatestAsset -Repo 'VirtualDrivers/Virtual-Display-Driver' -Filter '*Setup*.exe'
            if (-not $Yes) {
                $ok = Read-Host "运行安装程序？(y/N)"
                if ($ok -ne 'y') { Write-Host "跳过"; continue }
            }
            Start-Process -FilePath $file -Wait
            Write-Host "装完用 rd displays 看虚拟显示器有没有出现。"
        }
        'vigem' {
            Write-Host ""
            Write-Host "=== ViGEmBus（虚拟手柄，Nefarius 签名）==="
            $file = Fetch-LatestAsset -Repo 'nefarius/ViGEmBus' -Filter '*.exe'
            if (-not $Yes) {
                $ok = Read-Host "运行安装程序？(y/N)"
                if ($ok -ne 'y') { Write-Host "跳过"; continue }
            }
            Start-Process -FilePath $file -Wait
        }
    }
}

Write-Host ""
Write-Host "全部完成。用 rd drivers 复查状态。"
