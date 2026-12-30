# Dodaje do menu prawego przycisku myszy:
#   - "PowerShell tutaj"                  (zwykly uzytkownik)
#   - "PowerShell tutaj (administrator)"  (z pytaniem UAC)
#
# Uruchomienie: prawy przycisk na tym pliku -> "Uruchom z programem PowerShell".
# Wpisy trafiaja do HKCU (tylko biezace konto), wiec instalacja nie wymaga admina.
# Komunikaty sa bez polskich znakow, zeby dzialaly przy kazdym kodowaniu pliku.

param(
    [switch]$Dodaj,
    [switch]$Usun
)

$ErrorActionPreference = 'Stop'

$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

# Klik na folderze, na pustym tle folderu (i na pulpicie) oraz na dysku
$miejsca = @(
    'HKCU:\Software\Classes\Directory\shell'
    'HKCU:\Software\Classes\Directory\Background\shell'
    'HKCU:\Software\Classes\Drive\shell'
)

# %V = kliknieta sciezka, podstawia ja Eksplorator
$komendaUser = 'cmd.exe /c pushd "%V" && "' + $ps + '" -NoLogo -NoExit'

# Okno administratora startuje domyslnie w System32, dlatego sciezke przekazujemy jawnie.
# Apostrofy w nazwie folderu sa podwajane, zeby nie psuly polecenia.
$skryptAdmin = '$p = (Get-Location).ProviderPath -replace ''[\u0027\u2018-\u201B]'',''$&$&''; ' +
    '$a = ''-NoLogo -NoExit -Command '' + [char]34 + ''Set-Location -LiteralPath '' + [char]39 + $p + [char]39 + [char]34; ' +
    'Start-Process powershell.exe -Verb RunAs -ArgumentList $a'
$komendaAdmin = 'cmd.exe /c pushd "%V" && "' + $ps + '" -NoLogo -NoProfile -Command "' + $skryptAdmin + '"'

$wpisy = @(
    @{ Klucz = 'PowerShellTutajUser';  Nazwa = 'PowerShell tutaj';                 Komenda = $komendaUser;  Tarcza = $false }
    @{ Klucz = 'PowerShellTutajZAdmin'; Nazwa = 'PowerShell tutaj (administrator)'; Komenda = $komendaAdmin; Tarcza = $true }
)

function Add-Wpisy {
    foreach ($miejsce in $miejsca) {
        foreach ($w in $wpisy) {
            $klucz = "$miejsce\$($w.Klucz)"
            New-Item -Path "$klucz\command" -Force | Out-Null
            Set-ItemProperty -LiteralPath $klucz -Name 'MUIVerb' -Value $w.Nazwa
            Set-ItemProperty -LiteralPath $klucz -Name 'Icon' -Value $ps
            if ($w.Tarcza) {
                Set-ItemProperty -LiteralPath $klucz -Name 'HasLUAShield' -Value ''
            }
            Set-Item -LiteralPath "$klucz\command" -Value $w.Komenda
        }
    }
    Write-Host 'Gotowe: opcje dodane do menu.' -ForegroundColor Green
    Write-Host 'Windows 11: sa w "Pokaz wiecej opcji" (albo Shift + prawy przycisk).'
}

function Remove-Wpisy {
    foreach ($miejsce in $miejsca) {
        foreach ($w in $wpisy) {
            $klucz = "$miejsce\$($w.Klucz)"
            if (Test-Path -LiteralPath $klucz) {
                Remove-Item -LiteralPath $klucz -Recurse -Force
            }
        }
    }
    Write-Host 'Gotowe: opcje usuniete z menu.' -ForegroundColor Green
}

if ($Dodaj) { Add-Wpisy; return }
if ($Usun)  { Remove-Wpisy; return }

Write-Host 'PowerShell w menu prawego przycisku myszy'
Write-Host '  1 - dodaj'
Write-Host '  2 - usun'
$wybor = Read-Host 'Wybierz 1 lub 2'

try {
    switch ($wybor) {
        '1'     { Add-Wpisy }
        '2'     { Remove-Wpisy }
        default { Write-Host 'Nic nie zmieniono.' }
    }
}
catch {
    Write-Host "Blad: $($_.Exception.Message)" -ForegroundColor Red
}
Read-Host 'Enter zamyka okno' | Out-Null
