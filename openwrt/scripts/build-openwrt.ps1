param(
    [string]$RustTarget = "aarch64-unknown-linux-musl",
    [string]$OpenWrtArch = "aarch64_cortex-a53",
    [string]$ZigTarget = "aarch64-linux-musl",
    [string]$ZigBin = "",
    [string]$Version = "0.1.0-1",
    [string]$RustCpu = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
$CoreDir = Join-Path $RepoRoot "core"
$OutDir = Join-Path $RepoRoot "openwrt\dist"

if (-not $ZigBin) {
    $z = Get-Command zig -ErrorAction SilentlyContinue
    if ($z) { $ZigBin = $z.Source }
}
if (-not $ZigBin -or -not (Test-Path $ZigBin)) {
    throw "Zig executable not found. Pass -ZigBin C:\path\to\zig.exe or add zig to PATH."
}

$WrapperDir = Join-Path $RepoRoot "openwrt\.build-wrappers"
New-Item -ItemType Directory -Force -Path $WrapperDir | Out-Null

$CcPy = Join-Path $WrapperDir "zig_cc.py"
$LdPy = Join-Path $WrapperDir "zig_ld.py"
$CcWrapper = Join-Path $WrapperDir "zig-cc.cmd"
$LdWrapper = Join-Path $WrapperDir "zig-ld.cmd"
$ArWrapper = Join-Path $WrapperDir "zig-ar.cmd"

@"
import subprocess, sys
zig = r"$ZigBin"
target = "$ZigTarget"
args = []
skip_next = False
for a in sys.argv[1:]:
    if skip_next:
        skip_next = False
        continue
    if a in ("--target", "-target"):
        skip_next = True
        continue
    if a.startswith("--target=") or a.startswith("-target="):
        continue
    args.append(a)
sys.exit(subprocess.call([zig, "cc", "-target", target, *args]))
"@ | Set-Content -Path $CcPy -Encoding UTF8

@"
import os, subprocess, sys
zig = r"$ZigBin"
target = "$ZigTarget"
drop_crts = {"crt1.o", "crti.o", "crtn.o", "crtbegin.o", "crtend.o", "crtbeginS.o", "crtendS.o", "rcrt1.o", "Scrt1.o"}
args = []
for a in sys.argv[1:]:
    if a == "-nostartfiles":
        continue
    if os.path.basename(a) in drop_crts and "self-contained" in a:
        continue
    args.append(a)
sys.exit(subprocess.call([zig, "cc", "-target", target, *args]))
"@ | Set-Content -Path $LdPy -Encoding UTF8

"@echo off`r`npython `"$CcPy`" %*`r`n" | Set-Content -Path $CcWrapper -Encoding ASCII
"@echo off`r`n`"$ZigBin`" ld.lld %*`r`n" | Set-Content -Path $LdWrapper -Encoding ASCII
"@echo off`r`n`"$ZigBin`" ar %*`r`n" | Set-Content -Path $ArWrapper -Encoding ASCII

$TargetEnv = $RustTarget.Replace("-", "_")
$TargetEnvUpper = $TargetEnv.ToUpperInvariant()

Set-Item "Env:CC_$TargetEnv" $CcWrapper
Set-Item "Env:AR_$TargetEnv" $ArWrapper
Set-Item "Env:CARGO_TARGET_${TargetEnvUpper}_LINKER" $LdWrapper
if (-not $RustCpu -and $OpenWrtArch -eq "aarch64_cortex-a53") {
    $RustCpu = "cortex-a53"
}
$RustFlags = "-C target-feature=+crt-static"
if ($RustCpu) {
    $RustFlags = "-C target-cpu=$RustCpu $RustFlags"
}
$env:RUSTFLAGS = $RustFlags

Write-Host "Building rv-openwrt for $RustTarget ($OpenWrtArch, RUSTFLAGS='$RustFlags') using $ZigBin..."
Push-Location $CoreDir
try {
    & cargo build --profile openwrt --target $RustTarget -p rv-openwrt
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$TargetBase = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $CoreDir "target" }
$BinPath = Join-Path $TargetBase "$RustTarget\openwrt\rynetd"
$SizeMB = [Math]::Round((Get-Item $BinPath).Length / 1MB, 2)
Write-Host "Built binary: $BinPath ($SizeMB MB)"

& python (Join-Path $PSScriptRoot "pack-ipk.py") `
    --repo $RepoRoot `
    --binary $BinPath `
    --arch $OpenWrtArch `
    --version $Version `
    --out-dir $OutDir
if ($LASTEXITCODE -ne 0) { throw "pack-ipk.py failed" }

Write-Host "Done! Packages in $OutDir"
Get-ChildItem $OutDir | Select-Object Name, @{N='SizeKB';E={[Math]::Round($_.Length/1KB,1)}} | Format-Table -AutoSize
