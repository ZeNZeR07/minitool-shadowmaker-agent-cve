<#
    collect-evidence.ps1
    MiniTool ShadowMaker Agent — unauthenticated JSON-RPC on TCP 6666 (CWE-306)
    Evidence collector for coordinated disclosure.

    RUN ON THE TEST VM ONLY, as Administrator:
        powershell -ExecutionPolicy Bypass -File .\collect-evidence.ps1

    Read-only. Starts no attack, sends no RPC call, changes nothing.
    Writes a timestamped folder of .txt/.json evidence plus a SHA256SUMS manifest.
#>

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out   = Join-Path (Get-Location) "evidence-$stamp"
New-Item -ItemType Directory -Path $out -Force | Out-Null

function Save($name, $data) {
    $p = Join-Path $out $name
    $data | Out-String -Width 4096 | Set-Content -Path $p -Encoding UTF8
    Write-Host "  [+] $name"
}

Write-Host "`nCollecting into $out`n"

# ---------------------------------------------------------------- 0. context
Save '00-collection-context.txt' @"
Collected      : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
Hostname       : $env:COMPUTERNAME
Collector      : $env:USERNAME
Elevated       : $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
OS             : $((Get-CimInstance Win32_OperatingSystem).Caption)
OS build       : $((Get-CimInstance Win32_OperatingSystem).BuildNumber)
OS install date: $((Get-CimInstance Win32_OperatingSystem).InstallDate)
Script purpose : read-only evidence capture for CVE coordination. No exploitation performed.
"@

# ------------------------------------------------- 1. installed MiniTool products
$keys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Save '01-installed-minitool-products.txt' (
  Get-ItemProperty $keys -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like '*MiniTool*' } |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
    Format-List
)

# ----------------------------------------------------------- 2. service state
Save '02-service-MTAgentService.txt' (
  Get-CimInstance Win32_Service -Filter "Name='MTAgentService'" |
    Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName, Description |
    Format-List
)
Save '02b-services-all-minitool.txt' (
  Get-CimInstance Win32_Service |
    Where-Object { $_.PathName -like '*MiniTool*' -or $_.Name -like 'MT*' } |
    Select-Object Name, State, StartMode, StartName, PathName |
    Format-Table -AutoSize
)

# ------------------------------------------------- 3. listening ports + owner
Save '03-netstat-6666-8080.txt' (netstat -ano | Select-String ':6666|:8080')
$conns = foreach ($p in 6666, 8080) {
    Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue |
      ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        $wmi  = Get-CimInstance Win32_Process -Filter "ProcessId=$($_.OwningProcess)" -ErrorAction SilentlyContinue
        $ownr = if ($wmi) { (Invoke-CimMethod -InputObject $wmi -MethodName GetOwner -ErrorAction SilentlyContinue) } else { $null }
        [pscustomobject]@{
          LocalAddress  = $_.LocalAddress     # expect 0.0.0.0 = all interfaces
          LocalPort     = $_.LocalPort
          State         = $_.State
          OwningProcess = $_.OwningProcess
          ProcessName   = $proc.ProcessName
          ProcessPath   = $proc.Path
          RunsAs        = if ($ownr) { "$($ownr.Domain)\$($ownr.User)" } else { 'unknown' }
        }
      }
}
Save '03b-listeners-with-owner.txt' ($conns | Format-List)
Save '03c-listeners.json'           ($conns | ConvertTo-Json -Depth 4)
$allL = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -in 6666,8080 } |
        Select-Object LocalAddress, LocalPort, OwningProcess,
          @{n='ProcessName';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}
Save '03d-listeners-ipv4-and-ipv6.txt' ($allL | Format-Table -AutoSize)

# ------------------------------------------------------ 4. firewall rules
$fw = Get-NetFirewallRule -ErrorAction SilentlyContinue |
      Where-Object { $_.DisplayName -like '*MiniTool*' -or $_.DisplayName -like '*ShadowMaker*' -or $_.DisplayName -like '*Agent*' }
$fwDetail = foreach ($r in $fw) {
    $af = $r | Get-NetFirewallAddressFilter   -ErrorAction SilentlyContinue
    $pf = $r | Get-NetFirewallPortFilter      -ErrorAction SilentlyContinue
    [pscustomobject]@{
      DisplayName   = $r.DisplayName
      Enabled       = $r.Enabled
      Direction     = $r.Direction
      Action        = $r.Action
      Profile       = $r.Profile          # expect Public + Private
      RemoteAddress = ($af.RemoteAddress -join ',')   # expect Any
      LocalPort     = ($pf.LocalPort -join ',')
      Protocol      = $pf.Protocol
      Security      = ($r | Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue).Authentication
    }
}
Save '04-firewall-rules.txt'  ($fwDetail | Format-List)
Save '04b-firewall-rules.json'($fwDetail | ConvertTo-Json -Depth 4)
$fwRaw = @()
$fwRaw += '=== netsh advfirewall firewall show rule name=all verbose (filtered) ==='
$fwRaw += (netsh advfirewall firewall show rule name=all verbose | Select-String -Context 2,18 'AgentService|SchedulerService|MiniTool|ShadowMaker' | Out-String -Width 4096)
$fwRaw += ''
$fwRaw += '=== netsh ... name="AgentService.exe" verbose ==='
$fwRaw += (netsh advfirewall firewall show rule name="AgentService.exe" verbose)
$fwRaw += ''
$fwRaw += '=== firewall profile state ==='
$fwRaw += (netsh advfirewall show allprofiles state)
Save '04c-netsh-firewall-raw.txt' $fwRaw

# ------------------------------------- 5. binary identity: hash + signature
$paths = @()
foreach ($svc in (Get-CimInstance Win32_Service | Where-Object { $_.PathName -like '*MiniTool*' })) {
    $paths += ($svc.PathName -replace '^"|"$','' -split '" ')[0].Trim('"')
}
$paths += Get-ChildItem 'C:\Program Files*\MiniTool*' -Recurse -Include 'AgentService.exe','*.exe' -ErrorAction SilentlyContinue |
          Select-Object -ExpandProperty FullName
$bin = foreach ($f in ($paths | Sort-Object -Unique)) {
    if (Test-Path $f) {
      $sig = Get-AuthenticodeSignature $f -ErrorAction SilentlyContinue
      $vi  = (Get-Item $f).VersionInfo
      [pscustomobject]@{
        Path            = $f
        SizeBytes       = (Get-Item $f).Length
        LastWriteTime   = (Get-Item $f).LastWriteTime
        FileVersion     = $vi.FileVersion
        ProductVersion  = $vi.ProductVersion
        CompanyName     = $vi.CompanyName
        SHA256          = (Get-FileHash $f -Algorithm SHA256).Hash
        SignatureStatus = $sig.Status
        SignerSubject   = $sig.SignerCertificate.Subject
        SignerThumbprint= $sig.SignerCertificate.Thumbprint
        SignerNotAfter  = $sig.SignerCertificate.NotAfter
      }
    }
}
Save '05-binaries-hash-signature.txt'  ($bin | Format-List)
Save '05b-binaries-hash-signature.json'($bin | ConvertTo-Json -Depth 4)

# ------------------------------------ 6. password-protection config state
$cfg = Get-ChildItem 'C:\Program Files*\MiniTool*','C:\ProgramData\MiniTool*','C:\Users\*\AppData\*\MiniTool*' -Recurse `
        -Include '*.ini','*.cfg','*.json','*.xml','*.dat' -ErrorAction SilentlyContinue
$hits = foreach ($c in $cfg) {
    $m = Select-String -Path $c.FullName -Pattern 'Password|HasPassword|EnablePasswordProtection|bEnablePassword' -ErrorAction SilentlyContinue
    if ($m) { [pscustomobject]@{ File = $c.FullName; Matches = ($m.Line -join ' | ') } }
}
Save '06-password-protection-config.txt' ($hits | Format-List)
Save '06b-config-file-inventory.txt'     ($cfg | Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize)

# 6c — dump the ShadowMaker cfg files verbatim (small, and this is where the agent settings live)
$dump = @()
foreach ($c in ($cfg | Where-Object { $_.FullName -like '*ShadowMaker*' -and $_.Length -lt 65536 })) {
    $dump += "===== $($c.FullName)  ($($c.Length) bytes, modified $($c.LastWriteTime)) ====="
    $dump += (Get-Content -LiteralPath $c.FullName -Raw -ErrorAction SilentlyContinue)
    $dump += ''
}
Save '06c-shadowmaker-config-dump.txt' $dump

# 6d — registry: where a password-protection flag would plausibly live
$regRoots = @(
  'HKLM:\SOFTWARE\MiniTool','HKLM:\SOFTWARE\WOW6432Node\MiniTool',
  'HKLM:\SOFTWARE\MiniTool Software','HKCU:\SOFTWARE\MiniTool'
)
$reg = foreach ($r in $regRoots) {
    if (Test-Path $r) {
      Get-ChildItem $r -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $k = $_
        $props = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
          [pscustomobject]@{ Key = $k.Name; Name = $n.Name; Value = ($n.Value -join ',') }
        }
      }
    }
}
Save '06d-registry-minitool.txt' ($reg | Format-Table -AutoSize -Wrap)

# --------------------------------------------- 7. process + autostart proof
Save '07-process-list-minitool.txt' (
  Get-CimInstance Win32_Process |
    Where-Object { $_.ExecutablePath -like '*MiniTool*' } |
    Select-Object ProcessId, Name, ExecutablePath, CommandLine |
    Format-List
)
$svcQc = @()
$svcQc += '=== sc.exe qc MTAgentService ==='
$svcQc += (sc.exe qc MTAgentService)
$svcQc += ''
$svcQc += '=== sc.exe qfailure MTAgentService ==='
$svcQc += (sc.exe qfailure MTAgentService)
Save '07b-service-recovery-and-autostart.txt' $svcQc

# --------------------------------------- 7c. install variant / edition proof
$ed = @()
foreach ($f in @('C:\Program Files\MiniTool ShadowMaker\cfg\license.ini',
                 'C:\Program Files\MiniTool ShadowMaker\builder_config.ini',
                 'C:\Program Files\MiniTool Partition Wizard 13\builder_config.ini')) {
    if (Test-Path $f) {
      $ed += "===== $f ====="
      $ed += (Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue)
      $ed += ''
    }
}
Save '07c-install-edition-markers.txt' $ed

# ---------------------------------------------------------- 8. manifest
Get-ChildItem $out -File | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash, $_.Name
} | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding UTF8

Write-Host "`nDone. Evidence in: $out"
Write-Host "Check 03b (expect LocalAddress 0.0.0.0, RunsAs NT AUTHORITY\SYSTEM)"
Write-Host "Check 04  (expect Profile Public+Private, RemoteAddress Any)"
Write-Host "Zip the folder and keep it unmodified.`n"
