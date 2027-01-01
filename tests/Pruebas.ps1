# Pruebas automáticas de RigWarden.
# Se ejecutan en Windows PowerShell 5.1 (el que trae Windows) en una máquina de GitHub cada vez que
# se sube un cambio. Cargan las funciones de RigWarden.ps1 sin abrir la ventana y comprueban que lo
# importante funciona: el registro de cambios, deshacer, la detección de cosas sospechosas, los
# ajustes de Gaming y Limpieza y la construcción de la ventana.

$ErrorActionPreference = 'Continue'
if ($env:RIGWARDEN_RESULT) { Start-Transcript -LiteralPath $env:RIGWARDEN_RESULT -Force | Out-Null }
$script:Total = 0
$script:Fallos = New-Object 'System.Collections.Generic.List[string]'

function Test-That([bool]$Condition, [string]$Name, [string]$Detail = '') {
    $script:Total++
    if ($Condition) { Write-Host "  OK     $Name" -ForegroundColor Green }
    else {
        $script:Fallos.Add($Name)
        Write-Host "  FALLO  $Name  $Detail" -ForegroundColor Red
    }
}
function Write-Section([string]$Name) { Write-Host "`n== $Name ==" -ForegroundColor Cyan }

# --- Cargar RigWarden sin abrir la ventana ---
Write-Section 'Carga del script'
Write-Host "  PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
$root = Split-Path -Parent $PSScriptRoot
$code = [IO.File]::ReadAllText((Join-Path $root 'RigWarden.ps1'), [Text.Encoding]::UTF8)
$env:RIGWARDEN_UTF8 = '1'
$env:RIGWARDEN_TEST = '1'
$loaded = $true
try { . ([scriptblock]::Create($code)) } catch { $loaded = $false; Write-Host $_ -ForegroundColor Red }
Test-That $loaded 'El script se carga sin errores de sintaxis'
if (-not $loaded) { if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }; exit 1 }
Test-That ($PSVersionTable.PSVersion.Major -eq 5) 'Se prueba con Windows PowerShell 5.1'

$tmp = Join-Path $env:TEMP ('rigwarden-pruebas-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$script:DataDir = $tmp
$script:BackupDir = Join-Path $tmp 'Copias'
$script:LogFile = Join-Path $tmp 'cambios.json'
$script:ReviewFile = Join-Path $tmp 'revisados.json'
$script:SettingsFile = Join-Path $tmp 'ajustes.json'
$script:PowerPlanFile = Join-Path $tmp 'plan-energia.txt'
New-Item -ItemType Directory -Path $script:BackupDir -Force | Out-Null

# --- Registro de cambios ---
Write-Section 'Registro de cambios'
Add-ChangeLog 'Prueba' 'Primero' 'Info' @{ A = 1 }
Add-ChangeLog 'Prueba' 'Segundo' 'Info' @{ B = 2 }
Add-ChangeLog 'Prueba' 'Tercero' 'Info' @{ C = 3 }
$l = @(Read-JsonList $script:LogFile)
Test-That ($l.Count -eq 3) 'Se guardan y se leen tres cambios por separado' "leídos: $($l.Count)"
Test-That (@($l | Where-Object { $_.Id }).Count -eq 3) 'Cada cambio tiene su identificador'
Test-That ((Get-Content -LiteralPath $script:LogFile -Raw) -notmatch '"value"\s*:') 'El archivo se guarda sin envoltorios de PowerShell 5.1'

$bad = '[ {"value":[ {"value":[{"Id":"1","Descripcion":"a"}],"Count":1}, {"Id":"2","Descripcion":"b"} ],"Count":2}, [{"Id":"3","Descripcion":"c"}] ]'
[IO.File]::WriteAllText((Join-Path $tmp 'roto.json'), $bad)
$r = @(Read-JsonList (Join-Path $tmp 'roto.json'))
Test-That (($r | ForEach-Object { $_.Id }) -join ',' -eq '1,2,3') 'Un registro dañado (anidado) se repara al leerlo' "leídos: $(($r | ForEach-Object { $_.Id }) -join ',')"

Save-JsonList $script:ReviewFile @('uno', 'dos')
Test-That ((@(Read-JsonList $script:ReviewFile) -join ',') -eq 'uno,dos') 'La lista de revisados se guarda y se lee'
Remove-Item -LiteralPath $script:LogFile -Force

# --- Detección de cosas sospechosas ---
Write-Section 'Detección de riesgos'
$unsigned = [pscustomobject]@{ Estado = 'Sin firma'; Editor = ''; EsMicrosoft = $false; Existe = $true }
$signed = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Valve Corp.'; EsMicrosoft = $false; Existe = $true }
$msSigned = [pscustomobject]@{ Estado = 'Firmado'; Editor = 'Microsoft Windows'; EsMicrosoft = $true; Existe = $true }
$win = $env:SystemRoot

$x = Get-RiskAssessment -Path "$win\SystemHealth\Update\pythonw.exe" -Command "`"$win\SystemHealth\Update\pythonw.exe`" $win\SystemHealth\Update\SysMon.py" -Sig $unsigned
Test-That ($x.Nivel -eq 'Sospechoso') 'Un script de Python escondido en la carpeta de Windows es sospechoso' $x.Nivel
$x = Get-RiskAssessment -Path "$win\System32\cmd.exe" -Command 'cmd.exe /d /c %systemroot%\system32\hpatchmonTask.cmd' -Sig $msSigned
Test-That ($x.Nivel -ne 'Sospechoso') 'La tarea de Windows Hotpatch no es sospechosa' $x.Nivel
$x = Get-RiskAssessment -Path 'C:\Program Files (x86)\Steam\steam.exe' -Command '"C:\Program Files (x86)\Steam\steam.exe" -silent https://store.steampowered.com' -Sig $signed
Test-That ($x.Nivel -eq 'Normal') 'Un programa firmado con una dirección de internet es normal' $x.Nivel
$x = Get-RiskAssessment -Path 'C:\Users\x\AppData\Roaming\upd\svc.exe' -Command '"C:\Users\x\AppData\Roaming\upd\svc.exe" http://203.0.113.5/a' -Sig $unsigned
Test-That ($x.Nivel -eq 'Sospechoso') 'Un programa sin firma en AppData que se conecta a una IP es sospechoso' $x.Nivel

$tg = @(Get-ScriptTargets 'cmd.exe /d /s /c "C:\Program^ Files\nodejs\npx.cmd -y @playwright/mcp"')
Test-That ($tg -contains 'C:\Program Files\nodejs\npx.cmd') 'Lee las rutas con el carácter de escape de la consola (^)' ($tg -join ' | ')

Write-Section 'Versiones y Windows Update'
Test-That ((Test-NewerVersion '0.10.0' '0.9.5') -and -not (Test-NewerVersion '0.7.2' '0.8.0') -and -not (Test-NewerVersion 'basura' '0.8.0')) 'Compara bien los números de versión'
$sv = Get-ScriptVersion $code
Test-That ($sv -eq $AppVersion) 'Reconoce la versión de un RigWarden.ps1 descargado' "leída: '$sv'; esperada: '$AppVersion'"
Test-That (-not (Get-ScriptVersion '<html>404: Not Found</html>')) 'Rechaza una descarga que no es RigWarden'
$rel = Get-LatestRelease
Test-That ($rel -and $rel.Version -match '^\d+\.\d+\.\d+$' -and $rel.Url) 'Consulta en GitHub la última versión publicada' "$($rel.Version) $($rel.Url)"
$wu = Get-WindowsUpdateStatus
Test-That ($null -ne $wu -and $null -ne $wu.Dias) 'Lee cuándo se instaló la última actualización de Windows' "días: $($wu.Dias); reinicio pendiente: $($wu.Reinicio)"

Write-Section 'Actualizaciones de programas (winget)'
$ell = [char]0x2026
$tabla = @(
    "   - `r   \ `r",
    'Nombre                                  Id                               Versión       Disponible    Origen',
    '------------------------------------------------------------------------------------------------------------',
    'Discord                                 Discord.Discord                  1.0.9175      1.0.9176      winget',
    'Mozilla Firefox (x64 es-ES)             Mozilla.Firefox.es-ES            133.0         134.0.1       winget',
    ('Epic Games Launcher                     EpicGames.EpicGamesLaunch' + $ell + '       1.3.80.0      1.3.93.0      winget'),
    '3 actualizaciones disponibles.'
)
$up = @(ConvertFrom-WingetTable $tabla)
Test-That ($up.Count -eq 3 -and $up[1].Id -eq 'Mozilla.Firefox.es-ES' -and $up[1].Disponible -eq '134.0.1') 'Lee la tabla de actualizaciones de winget (en español, con tildes)' (($up | ForEach-Object { "$($_.Id) $($_.Disponible)" }) -join '; ')
$script:AllUpgrades = $up
$epic = Find-AppUpgrade ([pscustomobject]@{ Id = 'EpicGames.EpicGamesLauncher' })
Test-That ($epic -and $epic.Disponible -eq '1.3.93.0') 'Reconoce los identificadores que winget recorta'
Test-That (-not (Find-AppUpgrade ([pscustomobject]@{ Id = 'VideoLAN.VLC' }))) 'No marca actualización en un programa que no la tiene'
$script:AllUpgrades = @()

Write-Section 'Tiempo de arranque'
$d0 = Get-Date
$evs = @(
    [pscustomobject]@{ Id = 100; Fecha = $d0.AddDays(-1); Datos = @{ BootTime = '42000'; MainPathBootTime = '15000'; BootPostBootTime = '27000' } },
    [pscustomobject]@{ Id = 100; Fecha = $d0.AddDays(-5); Datos = @{ BootTime = '58000'; MainPathBootTime = '20000'; BootPostBootTime = '38000' } },
    [pscustomobject]@{ Id = 100; Fecha = $d0.AddDays(-6); Datos = @{ BootTime = '99999999' } },
    [pscustomobject]@{ Id = 101; Fecha = $d0.AddDays(-1); Datos = @{ Name = 'Discord.exe'; FriendlyName = 'Discord'; DegradationTime = '6000' } },
    [pscustomobject]@{ Id = 101; Fecha = $d0.AddDays(-5); Datos = @{ Name = 'Discord.exe'; FriendlyName = 'Discord'; DegradationTime = '4000' } },
    [pscustomobject]@{ Id = 103; Fecha = $d0.AddDays(-5); Datos = @{ Name = 'Spooler'; FriendlyName = 'Cola de impresión'; DegradationTime = '2500' } },
    [pscustomobject]@{ Id = 102; Fecha = $d0.AddDays(-5); Datos = @{ Name = 'C:\Windows\System32\drivers\x.sys'; FriendlyName = ''; DegradationTime = '200' } }
)
$bootP = ConvertFrom-BootEvents $evs
Test-That (@($bootP.Arranques).Count -eq 2 -and $bootP.Arranques[0].Segundos -eq 42) 'Se leen los arranques y se descartan los imposibles'
Test-That (@($bootP.Lentos).Count -eq 2 -and $bootP.Lentos[0].Nombre -eq 'Discord' -and $bootP.Lentos[0].Veces -eq 2 -and $bootP.Lentos[0].Media -eq 5) 'Lo que retrasa el arranque se agrupa y se ignoran retrasos mínimos'
Test-That ((Get-BootRating 30) -eq 'rápido' -and (Get-BootRating 70) -eq 'normal' -and (Get-BootRating 200) -eq 'lento') 'Valoración del tiempo de arranque'
Test-That ((Format-Seconds 42) -eq '42 s' -and (Format-Seconds 125) -eq '2 min 05 s') 'Formato de los segundos'
$script:BootData = [pscustomobject]@{ Lentos = @($bootP.Lentos) }
$de = Get-BootDelayFor ([pscustomobject]@{ Nombre = 'Discord'; Ruta = 'C:\Users\x\AppData\Local\Discord\app-1.0\Discord.exe' })
Test-That ($de -and $de.Media -eq 5) 'Un elemento de inicio automático se relaciona con su retraso en el arranque'
$script:BootData = $null
$real = Get-BootPerformance 30
Test-That ($real -and -not $real.Error) "Se lee el registro (o se detecta que no existe: $($real.SinRegistro)) de arranques de Windows ($(@($real.Arranques).Count) arranques, $(@($real.Lentos).Count) retrasos)" "$($real.Error)"

Write-Section 'Red: evaluación de riesgos'
$norm = [pscustomobject]@{ Nivel = 'Normal'; Motivos = @(); Sig = [pscustomobject]@{ Estado = 'Firmado'; Existe = $true } }
Test-That ((Get-ConnectionRisk 'svc.exe' 3333 'Normal' @()).Nivel -eq 'Sospechoso') 'Una conexión al puerto de minería 3333 es sospechosa'
Test-That ((Get-ConnectionRisk 'mshta.exe' 443 'Normal' @()).Nivel -eq 'Sospechoso') 'mshta.exe con conexión abierta es sospechoso'
Test-That ((Get-ConnectionRisk 'powershell.exe' 443 'Normal' @()).Nivel -eq 'Revisar') 'PowerShell con conexión abierta se marca para revisar'
Test-That ((Get-ConnectionRisk 'chrome.exe' 443 'Normal' @()).Nivel -eq 'Normal') 'Un navegador conectado por HTTPS es normal'
Test-That ((Get-ListenRisk 'svchost.exe' 3389 'TCP' $true $norm).Nivel -eq 'Revisar') 'El escritorio remoto abierto a la red se marca para revisar'
Test-That ((Get-ListenRisk 'svchost.exe' 135 'TCP' $true $norm).Nivel -eq 'Normal') 'Un puerto normal de Windows no se marca'
$fr = { param($d, $a, $p, $e, $f, $pt, $pf) Get-FirewallRuleRisk ([pscustomobject]@{ Direccion = $d; Accion = $a; Programa = $p; Existe = $e; Firmado = $f; Puertos = $pt; Perfiles = $pf; Activa = $true }) }
Test-That ((& $fr 'Outbound' 'Block' 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe' $true $true 'Any' 'Any').Nivel -eq 'Sospechoso') 'Una regla que bloquea al antivirus es sospechosa'
Test-That ((& $fr 'Inbound' 'Allow' 'C:\Users\x\AppData\Local\Temp\a.exe' $true $true '4444' 'Any').Nivel -eq 'Sospechoso') 'Una regla de entrada para un programa en Temp es sospechosa'
Test-That ((& $fr 'Inbound' 'Allow' 'C:\Users\x\AppData\Roaming\Spotify\Spotify.exe' $true $true 'Any' 'Private').Nivel -eq 'Normal') 'Una regla de un programa firmado en AppData es normal'
Test-That ((& $fr 'Inbound' 'Allow' 'C:\Juegos\viejo.exe' $false $false 'Any' 'Private').Nivel -eq 'Revisar') 'Una regla de un programa que ya no existe se marca para revisar'
Test-That ((& $fr 'Inbound' 'Allow' 'Any' $true $true 'Any' 'Any').Nivel -eq 'Revisar') 'Una regla que abre todos los puertos se marca para revisar'

Write-Section 'Red: reglas del firewall (crear, desactivar, borrar y deshacer)'
$rn = 'RigWardenPrueba-' + [guid]::NewGuid().ToString('N').Substring(0, 6)
$err = ''
try {
    New-NetFirewallRule -Name $rn -DisplayName 'RigWarden prueba' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 45123 -Profile Private -ErrorAction Stop | Out-Null
    Disable-FirewallRuleLogged $rn 'RigWarden prueba'
    $off = ("$((Get-NetFirewallRule -Name $rn).Enabled)" -eq 'False')
    $c1 = @(Read-JsonList $script:LogFile) | Where-Object { $_.Tipo -eq 'ReglaDesactivada' } | Select-Object -Last 1
    Undo-Change $c1
    $on = ("$((Get-NetFirewallRule -Name $rn).Enabled)" -eq 'True')
    Test-That ($off -and $on) 'Desactivar una regla y deshacerlo'
    Remove-FirewallRuleLogged $rn
    $gone = -not (Get-NetFirewallRule -Name $rn -ErrorAction SilentlyContinue)
    $c2 = @(Read-JsonList $script:LogFile) | Where-Object { $_.Tipo -eq 'ReglaBorrada' } | Select-Object -Last 1
    Undo-Change $c2
    $back = Get-NetFirewallRule -Name $rn -ErrorAction SilentlyContinue
    $bp = $back | Get-NetFirewallPortFilter
    Test-That ($gone -and $back -and (@($bp.LocalPort) -contains '45123')) 'Borrar una regla y volver a crearla igual desde Deshacer'
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $psn = New-BackgroundPowerShell
    [void]$psn.AddScript('Get-NetworkScan 0')
    $scanAll = @($psn.Invoke())[0]
    $scanR = @($scanAll.Reglas | Where-Object { $_.RuleName -eq $rn })
    if ($psn.Streams.Error.Count) { Write-Host ("    errores del análisis: " + (($psn.Streams.Error | Select-Object -First 3 | ForEach-Object { $_.ToString() }) -join ' | ')) }
    Write-Host ("    reglas vistas: $(@($scanAll.Reglas).Count); " + (@($scanAll.Errores) -join ' | '))
    $psn.Runspace.Dispose(); $psn.Dispose()
    Test-That ($scanR.Count -eq 1 -and $scanR[0].B -match '45123') 'El análisis de red encuentra las reglas añadidas por programas' "encontradas: $($scanR.Count) $($scanR[0].B) $(@($scanAll.Errores) -join ' ')"
    $br = Add-BlockRuleLogged "$env:SystemRoot\System32\notepad.exe"
    $c3 = @(Read-JsonList $script:LogFile) | Where-Object { $_.Tipo -eq 'ReglaCreada' } | Select-Object -Last 1
    Undo-Change $c3
    Test-That (-not (Get-NetFirewallRule -Name $br.Name -ErrorAction SilentlyContinue)) 'Bloquear un programa en el firewall y quitarlo desde Deshacer'
} catch { $err = $_.Exception.Message; Test-That $false 'Reglas del firewall' $err }
finally { Remove-NetFirewallRule -Name $rn -ErrorAction SilentlyContinue }

Write-Section 'Archivo hosts'
$h = Get-HostsAnalysis @('# comentario', '127.0.0.1 localhost', '0.0.0.0 ic.adobe.io', '192.168.1.20 nas.local', '203.0.113.5 www.mibanco.es', '0.0.0.0 wdcp.microsoft.com')
Test-That ($h.Bloqueos -eq 2 -and $h.Adobe -eq 1) 'Cuenta los bloqueos y los de Adobe'
Test-That ($h.RedirLocal.Count -eq 1) 'Reconoce las direcciones de la red local'
Test-That ($h.RedirExterna.Count -eq 1) 'Detecta la redirección a otro servidor'
Test-That ($h.Seguridad.Count -eq 1) 'Detecta el bloqueo de una web de seguridad'

Write-Section 'Envoltorios de servicio'
$wd = Join-Path $tmp 'wrap'; New-Item -ItemType Directory -Path $wd -Force | Out-Null
Set-Content -LiteralPath (Join-Path $wd 'svc.exe') -Value 'x'
Set-Content -LiteralPath (Join-Path $wd 'svc.xml') -Value '<service><id>prueba</id><executable>%BASE%\jre\bin\java.exe</executable><arguments>-jar app.jar</arguments></service>'
$w = Get-ServiceWrapperInfo (Join-Path $wd 'svc.exe')
Test-That ($w -and $w.Executable -like '*\jre\bin\java.exe' -and $w.Arguments -eq '-jar app.jar') 'Lee qué programa arranca un envoltorio WinSW'

# --- Ajustes de Gaming y Limpieza: aplicar y deshacer desde la tarjeta ---
Write-Section 'Ajustes: aplicar y deshacer'
foreach ($t in @($script:GameTweaks) + @($script:PrivTweaks)) {
    if ($t.Id -eq 'power') { continue }
    $s = Get-TweakState $t
    if (-not $s.Disponible) { Write-Host "  --     $($t.Id): no disponible en esta máquina" -ForegroundColor DarkGray; continue }
    if ($s.Activo) { Write-Host "  --     $($t.Id): ya estaba aplicado en esta máquina" -ForegroundColor DarkGray; continue }
    $err = ''
    $script:CurrentTweak = $t.Id
    try { & $t.Apply } catch { $err = $_.Exception.Message } finally { $script:CurrentTweak = $null }
    Test-That ((-not $err) -and (Get-TweakState $t).Activo) "$($t.Id): se aplica" $err
    $ch = @(Get-TweakChanges $t)
    Test-That ($ch.Count -gt 0) "$($t.Id): sus cambios quedan apuntados"
    $err = ''
    foreach ($c in $ch) { try { Undo-TweakChange $t $c } catch { $err = $_.Exception.Message } }
    Test-That ((-not $err) -and -not (Get-TweakState $t).Activo) "$($t.Id): se deshace desde la tarjeta" $err
    Test-That (@(Get-TweakChanges $t).Count -eq 0) "$($t.Id): no quedan cambios pendientes"
}

$vrr = $script:GameTweaks | Where-Object { $_.Id -eq 'vrr' }
$wnd = $script:GameTweaks | Where-Object { $_.Id -eq 'windowed' }
if ((Get-TweakState $wnd).Disponible -and -not (Get-TweakState $vrr).Activo -and -not (Get-TweakState $wnd).Activo) {
    foreach ($t in @($vrr, $wnd)) { $script:CurrentTweak = $t.Id; try { & $t.Apply } finally { $script:CurrentTweak = $null } }
    foreach ($c in @(Get-TweakChanges $wnd)) { Undo-TweakChange $wnd $c }
    Test-That ((Get-TweakState $vrr).Activo -and -not (Get-TweakState $wnd).Activo) 'Deshacer "juegos en ventana" no quita la frecuencia variable'
    foreach ($c in @(Get-TweakChanges $vrr)) { Undo-TweakChange $vrr $c }
}

$pw = $script:GameTweaks | Where-Object { $_.Id -eq 'power' }
$before = Get-ActivePowerScheme
if ($before -and -not (Get-TweakState $pw).Activo) {
    $err = ''
    $script:CurrentTweak = 'power'
    try { & $pw.Apply } catch { $err = $_.Exception.Message } finally { $script:CurrentTweak = $null }
    if ($err) { Write-Host "  --     power: no se puede probar aquí ($err)" -ForegroundColor DarkGray }
    else {
        foreach ($c in @(Get-TweakChanges $pw)) { Undo-TweakChange $pw $c }
        Test-That ((Get-ActivePowerScheme) -eq $before) 'Plan de energía: se deshace y vuelve al plan anterior'
    }
}

# --- Ventana ---
Write-Section 'Ventana'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data
$window = $null
try {
    [xml]$xml = $script:Xaml
    $window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xml))
} catch { Write-Host $_ -ForegroundColor Red }
Test-That ($null -ne $window) 'La ventana (XAML) se carga'
if ($window) {
    $script:UI = @{ Window = $window }
    foreach ($node in $xml.SelectNodes('//*[@*[local-name()="Name"]]')) {
        $n = $node.Attributes | Where-Object { $_.LocalName -eq 'Name' } | Select-Object -First 1
        if ($n) { $script:UI[$n.Value] = $window.FindName($n.Value) }
    }
    Connect-TemplateControls
    Set-Theme 'claro'
    $used = @([regex]::Matches($code, '\$script:UI\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | Where-Object { $_ -notin @('Window', 'Values', 'Keys', 'Count', 'ContainsKey') })
    $missing = @($used | Where-Object { -not $script:UI[$_] })
    Test-That ($missing.Count -eq 0) 'Todos los controles que usa el código existen' ($missing -join ', ')

    # Tema claro y oscuro
    $tk = @($script:ThemeKeys)
    $miss = @($tk | Where-Object { -not $script:Themes.Light.ContainsKey($_) -or -not $script:Themes.Dark.ContainsKey($_) })
    Test-That ($miss.Count -eq 0 -and $script:Themes.Light.Count -eq $tk.Count -and $script:Themes.Dark.Count -eq $tk.Count) "Los dos temas tienen los mismos $($tk.Count) colores" ($miss -join ', ')
    $refs = @([regex]::Matches($code, '\bC_[A-Za-z]+') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    $undef = @($refs | Where-Object { $_ -notin $tk })
    Test-That ($undef.Count -eq 0) "Todos los colores que usan la ventana y el código existen ($($refs.Count))" ($undef -join ', ')
    function Get-Lum([string]$Hex) {
        $c = @(1, 3, 5) | ForEach-Object { $v = [Convert]::ToInt32($Hex.Substring($_, 2), 16) / 255; if ($v -le 0.03928) { $v / 12.92 } else { [math]::Pow(($v + 0.055) / 1.055, 2.4) } }
        return 0.2126 * $c[0] + 0.7152 * $c[1] + 0.0722 * $c[2]
    }
    function Get-Contrast([string]$A, [string]$B) { $l1 = Get-Lum $A; $l2 = Get-Lum $B; return ([math]::Max($l1, $l2) + 0.05) / ([math]::Min($l1, $l2) + 0.05) }
    $low = @()
    foreach ($th in @('Light', 'Dark')) {
        $P = $script:Themes[$th]
        foreach ($pair in @(@('C_Text', 'C_Surface'), @('C_Text', 'C_Window'), @('C_Muted', 'C_Surface'), @('C_Muted', 'C_Window'), @('C_Text', 'C_RowSelected'), @('C_Text', 'C_BadSoft'), @('C_Text', 'C_WarnSoft'), @('C_Text', 'C_OkRow'), @('C_Text', 'C_InfoSoft'), @('C_AccentInk', 'C_AccentSoft'), @('C_Bad', 'C_BadSoft'), @('C_Bad', 'C_Surface'), @('C_Warn', 'C_WarnSoft'), @('C_Ok', 'C_OkSoft'), @('C_Off', 'C_OffSoft'), @('C_TileInk', 'C_TileSoft'), @('C_Text', 'C_Header'), @('C_Muted', 'C_Header'))) {
            $r = Get-Contrast $P[$pair[0]] $P[$pair[1]]
            if ($r -lt 4.5) { $low += "$th $($pair[0])/$($pair[1]) $([math]::Round($r, 2))" }
        }
    }
    Test-That ($low.Count -eq 0) 'Los textos se leen bien en los dos temas (contraste 4,5:1 o más)' ($low -join '; ')
    $err = ''
    try {
        $host1 = @($script:UI.Values | Where-Object { $_ -is [System.Windows.Controls.Panel] })[0]
        $probe = New-Object System.Windows.Controls.Border
        [void]$host1.Children.Add($probe)
        Set-Color $probe 'Background' 'C_Surface'
        $c1 = "$($probe.Background.Color)"
        Set-Theme 'oscuro'
        $c2 = "$($probe.Background.Color)"
        $win = "$($script:UI.Window.Background.Color)"
        $lbl = $script:UI['TxtTheme'].Text
        Set-Theme 'claro'
        $c3 = "$($probe.Background.Color)"
        [void]$host1.Children.Remove($probe)
        if ($c1 -ne '#FFFFFFFF' -or $c2 -ne ('#FF' + $script:Themes.Dark.C_Surface.Substring(1)) -or $c3 -ne '#FFFFFFFF') { $err = "tarjeta: $c1 / $c2 / $c3" }
        if ($win -ne ('#FF' + $script:Themes.Dark.C_Window.Substring(1))) { $err += " ventana: $win" }
        if ($lbl -ne 'Tema: oscuro') { $err += " botón: $lbl" }
    } catch { $err = $_.Exception.Message }
    Test-That (-not $err) 'El tema cambia al momento, también en lo creado desde el código' $err
    $err = ''
    try {
        $prevSet = $null; if (Test-Path -LiteralPath $script:SettingsFile) { $prevSet = [IO.File]::ReadAllText($script:SettingsFile) }
        $script:ThemeMode = 'sistema'
        Switch-Theme; $m1 = $script:ThemeMode; $s1 = (Get-Settings).Tema
        Switch-Theme; $m2 = $script:ThemeMode
        Switch-Theme; $m3 = $script:ThemeMode
        if ($prevSet) { [IO.File]::WriteAllText($script:SettingsFile, $prevSet) } else { Remove-Item -LiteralPath $script:SettingsFile -ErrorAction SilentlyContinue }
        if ("$m1 $s1 $m2 $m3" -ne 'oscuro oscuro claro sistema') { $err = "$m1 $s1 $m2 $m3" }
        Set-Theme 'claro'
    } catch { $err = $_.Exception.Message }
    Test-That (-not $err) 'El botón del tema pasa por oscuro, claro y como Windows, y se recuerda' $err

    foreach ($step in @('Build-AppsPanel', 'Build-GamePanel', 'Build-PrivPanel', 'Update-CleanStatus', 'Update-GameStatus', 'Show-GamingChecks', 'Update-UndoGrid')) {
        $err = ''
        try { & $step | Out-Null } catch { $err = $_.Exception.Message }
        Test-That (-not $err) "$step funciona" $err
    }
    $err = ''
    try { Update-LocalAppInventory; [void](Update-AppsInstalledView) } catch { $err = $_.Exception.Message }
    Test-That (-not $err) 'Detección de programas instalados' $err

    $bad = @()
    foreach ($k in $script:AppLogo.Keys) { try { [void][System.Windows.Media.Geometry]::Parse($script:AppLogo[$k]) } catch { $bad += $k } }
    Test-That ($bad.Count -eq 0) "Los $($script:AppLogo.Count) logotipos se dibujan" ($bad -join ', ')
    $bad = @()
    foreach ($k in $script:AppImage.Keys) { try { [void](ConvertFrom-Base64Image $script:AppImage[$k]) } catch { $bad += $k } }
    Test-That ($bad.Count -eq 0) "Los $($script:AppImage.Count) iconos oficiales se cargan" ($bad -join ', ')
    $noTile = @($script:AppCatalog | Where-Object { -not $script:AppTiles[$_.Id] } | ForEach-Object { $_.Id })
    Test-That ($noTile.Count -eq 0) 'Todos los programas del catálogo tienen tarjeta con icono' ($noTile -join ', ')

    # Los análisis lentos se hacen en segundo plano: se comprueba que funcionan allí.
    foreach ($job in @(
        @{ N = 'Inicio automático'; W = 'Get-AutostartEntries { param($m) Set-Busy $m }' },
        @{ N = 'Procesos'; W = 'Get-ProcessScan 1' },
        @{ N = 'Seguridad'; W = 'Get-SecurityChecks' },
        @{ N = 'Archivos temporales'; W = 'Get-TempSummary' }
    )) {
        $out = $null; $err = ''
        try {
            $ps = New-BackgroundPowerShell
            [void]$ps.AddScript($job.W)
            $out = @($ps.Invoke())
            if ($ps.HadErrors -and $ps.Streams.Error.Count -gt 0 -and $out.Count -eq 0) { $err = $ps.Streams.Error[0].ToString() }
            $ps.Runspace.Dispose(); $ps.Dispose()
        } catch { $err = $_.Exception.Message }
        Test-That ((-not $err) -and $out.Count -gt 0) "En segundo plano: $($job.N) ($($out.Count) resultados)" $err
    }

    # Flujo completo como lo hace el usuario: analizar en segundo plano, seleccionar una fila y ver su descripción.
    foreach ($tab in @(
        @{ N = 'Inicio automático'; W = 'Get-AutostartEntries { param($m) Set-Busy $m }'; L = 'AutoList'; U = 'Update-AutoGrid'; G = 'GridAuto'; S = 'Show-AutoDetail'; T = 'TxtAutoDetail'; F = 'Get-SelectedAuto'; M = 'AutoById' },
        @{ N = 'Procesos'; W = 'Get-ProcessScan 1'; L = 'ProcList'; U = 'Update-ProcGrid'; G = 'GridProc'; S = 'Show-ProcDetail'; T = 'TxtProcDetail'; F = 'Get-SelectedProc'; M = 'ProcById' },
        @{ N = 'Seguridad'; W = 'Get-SecurityChecks'; L = 'SecList'; U = 'Update-SecGrid'; G = 'GridSec'; S = 'Show-SecDetail'; T = 'TxtSecDetail'; F = 'Get-SelectedSec'; M = 'SecById' }
    )) {
        $err = ''; $text = ''; $diag = ''
        try {
            $ps = New-BackgroundPowerShell
            [void]$ps.AddScript($tab.W)
            $items = @(); foreach ($r in $ps.Invoke()) { $items += $r }
            $ps.Runspace.Dispose(); $ps.Dispose()
            Set-Variable -Scope Script -Name $tab.L -Value @($items)
            & $tab.U
            $grid = $script:UI[$tab.G]
            if ($grid.ItemsSource -and $grid.ItemsSource.RowFilter) { $grid.ItemsSource.RowFilter = '' }
            $grid.SelectedIndex = 0
            & $tab.S
            $text = (@($script:UI[$tab.T].Inlines) | ForEach-Object { $_.Text }) -join ''
            $sel = $grid.SelectedItem
            if ($sel) {
                $id = $sel.Row['Id']
                $map = Get-Variable -Scope Script -Name $tab.M -ValueOnly
                $k = @($map.Keys)[0]
                $diag = "filas: $(@($grid.ItemsSource).Count); Id fila: '$id' ($($id.GetType().Name)); clave: '$k' ($($k.GetType().FullName)); encontrada: $($map.ContainsKey([string]$id))"
            } else { $diag = 'no hay fila seleccionada' }
        } catch { $err = $_.Exception.Message }
        $ok = (-not $err) -and $text -and ($text -notlike 'Selecciona*')
        Test-That $ok "$($tab.N): al seleccionar una fila aparece su descripción" "$err $diag texto: '$($text.Substring(0, [Math]::Min(60, $text.Length)))'"
    }

    # Tiempo de arranque: el análisis de Inicio automático devuelve la lista y el arranque juntos.
    $err = ''; $text = ''
    try {
        $ps = New-BackgroundPowerShell
        [void]$ps.AddScript('[pscustomobject]@{ Lista = @(Get-AutostartEntries { param($m) Set-Busy $m }); Arranque = (Get-BootPerformance 30) }')
        $res = @($ps.Invoke())[0]
        $ps.Runspace.Dispose(); $ps.Dispose()
        $script:BootData = $res.Arranque
        Show-BootInfo
        $text = (@($script:UI.TxtAutoBoot.Inlines) | ForEach-Object { $_.Text }) -join ''
        $script:BootData = [pscustomobject]@{ Arranques = @($bootP.Arranques); Ultimo = $bootP.Arranques[0]; Media = 50; Lentos = @($bootP.Lentos); InicioRapido = $true; EncendidoDesde = (Get-Date).AddDays(-12); Dias = 30; Error = '' }
        Show-BootInfo
        $text2 = (@($script:UI.TxtAutoBoot.Inlines) | ForEach-Object { $_.Text }) -join ''
        if ($text2 -notmatch 'Discord' -or $text2 -notmatch '12 días' -or $text2 -notmatch 'normal') { $err = "texto de ejemplo incompleto: $text2" }
        $script:BootData = $null
    } catch { $err = $_.Exception.Message }
    Test-That ((-not $err) -and @($res.Lista).Count -gt 0 -and $text -like 'Arranque de Windows:*') 'Inicio automático: se muestra el tiempo de arranque' "$err $text"

    # Red: análisis en segundo plano, tabla y descripción
    $err = ''; $text = ''
    try {
        $ps = New-BackgroundPowerShell
        [void]$ps.AddScript('Get-NetworkScan 2')
        $script:NetData = @($ps.Invoke())[0]
        $ps.Runspace.Dispose(); $ps.Dispose()
        foreach ($v in @('RbNetConn', 'RbNetPorts', 'RbNetRules')) {
            $script:UI[$v].IsChecked = $true
            Update-NetGrid
            if ($script:UI.GridNet.Items.Count -gt 0) {
                $script:UI.GridNet.SelectedIndex = 0
                Show-NetDetail
                $text = (@($script:UI.TxtNetDetail.Inlines) | ForEach-Object { $_.Text }) -join ''
                if ($text -like 'Selecciona*' -or -not $text) { $err += "$v sin descripción; " }
            }
        }
        Show-NetSummary
    } catch { $err += $_.Exception.Message }
    $d = $script:NetData
    Test-That ((-not $err) -and $d -and @($d.Resumen).Count -gt 0) "Red: análisis ($(@($d.Conexiones).Count) conexiones, $(@($d.Puertos).Count) puertos, $(@($d.Reglas).Count) reglas)" $err

    # Capturas de la ventana en los dos temas (solo si el flujo de pruebas pide guardarlas).
    if ($env:RIGWARDEN_CAPTURAS) {
        $err = ''; $made = 0
        try {
            New-Item -ItemType Directory -Path $env:RIGWARDEN_CAPTURAS -Force | Out-Null
            $root = $script:UI.Window.Content
            Set-Color $root 'Background' 'C_Window'
            foreach ($th in @('claro', 'oscuro')) {
                Set-Theme $th
                foreach ($tabName in @('Inicio automático', 'Red', 'Gaming', 'Programas', 'Ayuda')) {
                    $ti = @($script:UI.Tabs.Items | Where-Object { "$($_.Header)" -eq $tabName })[0]
                    if (-not $ti) { continue }
                    $script:UI.Tabs.SelectedItem = $ti
                    $sz = New-Object System.Windows.Size(1360, 860)
                    $root.Measure($sz); $root.Arrange((New-Object System.Windows.Rect(0, 0, 1360, 860))); $root.UpdateLayout()
                    $script:UI.Window.Dispatcher.Invoke([Action] {}, [System.Windows.Threading.DispatcherPriority]::Background)
                    $root.UpdateLayout()
                    $bmp = New-Object System.Windows.Media.Imaging.RenderTargetBitmap(1360, 860, 96, 96, [System.Windows.Media.PixelFormats]::Pbgra32)
                    $bmp.Render($root)
                    $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
                    $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bmp))
                    $file = Join-Path $env:RIGWARDEN_CAPTURAS (($tabName -replace '[^\w]', '') + "-$th.png")
                    $fs = [IO.File]::Create($file); $enc.Save($fs); $fs.Close(); $made++
                }
            }
            Set-Theme 'claro'
        } catch { $err = $_.Exception.Message }
        Test-That (-not $err -and $made -gt 0) "Capturas de la ventana ($made)" $err
    }

    # Informe del PC
    $err = ''; $html = ''; $txt = ''
    try {
        $ps = New-BackgroundPowerShell
        [void]$ps.AddScript('Get-PcReportData $false')
        $data = @($ps.Invoke())[0]
        $ps.Runspace.Dispose(); $ps.Dispose()
        $html = ConvertTo-PcReportHtml $data @(Get-ReportTweaks) @(Get-ReportChanges) $false
        $txt = ConvertTo-PcReportText $data $false
    } catch { $err = $_.Exception.Message }
    Test-That ((-not $err) -and $html -match '<h2>Equipo</h2>' -and $html -match '<h2>Seguridad</h2>' -and $html -match 'Procesador') 'El informe del PC se genera' $err
    Test-That ($txt -match 'Procesador') 'El resumen en texto se genera'
    $who = Protect-ReportText "C:\Users\$env:USERNAME\AppData\x.exe en $env:COMPUTERNAME" $false
    Test-That (($who -notmatch [regex]::Escape($env:USERNAME)) -and ($who -match '<usuario>') -and ($who -match '<equipo>')) 'El informe oculta el usuario y el equipo' $who
    $window.Close()
}

# --- Resultado ---
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
if ($script:Fallos.Count -eq 0) {
    Write-Host "Todo correcto: $($script:Total) comprobaciones." -ForegroundColor Green
    if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }
    exit 0
}
Write-Host "$($script:Fallos.Count) de $($script:Total) comprobaciones han fallado:" -ForegroundColor Red
$script:Fallos | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
if ($env:RIGWARDEN_RESULT) { Stop-Transcript | Out-Null }
exit 1
