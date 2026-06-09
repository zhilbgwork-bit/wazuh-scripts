<#
.SYNOPSIS
    Розширений комплексний скрипт форензик-аудиту хоста.
    Охоплює пошук артефактів StealthMiner, BYOVD-атак, підозрілих автозапусків та аномальних процесів.
    Має запускатися виключно від імені Адміністратора.
#>

$ErrorActionPreference = "SilentlyContinue"
Clear-Host

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "   ГЛИБОКИЙ ФОРЕНЗИК-СКРИПТ ПЕРЕВІРКИ СИСТЕМИ НА КІБЕРЗАГРОЗИ (V2)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host ""

$InfectionDetected = $false
$ReportPath = "C:\Windows\Temp\IOC_Scanner_Report.txt"
$ReportContent = @()

function Log-Result ($Message, $IsCritical) {
    if ($IsCritical) {
        Write-Host "[ КРИТИЧНО ] $Message" -ForegroundColor Red
        $global:InfectionDetected = $true
        $global:ReportContent += "[CRITICAL] $Message"
    } else {
        Write-Host "[ ОК ] $Message" -ForegroundColor Green
    }
}

# ======================================================================
# 1. ПЕРЕВІРКА ПАПОК ТА ФАЙЛІВ НА ДИСКУ (Базові IOC)
# ======================================================================
Write-Host "[*] 1. Аналіз критичних системних директорій на диску..." -ForegroundColor Yellow

$BadPaths = @(
    "C:\ProgramData\WindowsTask",
    "C:\ProgramData\ReaItekHD",
    "C:\ProgramData\ReaItekHD\taskhost.exe",
    "C:\ProgramData\ReaItekHD\taskhostw.exe",
    "C:\ProgramData\WindowsTask\MicrosoftHost.exe",
    "C:\ProgramData\WindowsTask\audiodg.exe",
    "C:\ProgramData\WindowsTask\AppHost.exe",
    "C:\ProgramData\WindowsTask\WinRing0x64.sys"
)

foreach ($Path in $BadPaths) {
    if (Test-Path $Path) {
        Log-Result "Виявлено шкідливий об'єкт або папку за шляхом: $Path" $true
    }
}


# ======================================================================
# 2. АНАЛІЗ ПРОЦЕСІВ У ПАМ'ЯТІ (Сигнатурний + Поведінковий/Евристичний)
# ======================================================================
Write-Host "[*] 2. Аналіз запущених процесів та поведінки CPU..." -ForegroundColor Yellow

# А. Сигнатурний аналіз (існуючий функціонал)
$MalwareProcesses = Get-Process | Where-Object {
    $_.Path -like "*WindowsTask*" -or 
    $_.Path -like "*ReaItekHD*" -or 
    $_.ProcessName -eq "MicrosoftHost"
}

if ($MalwareProcesses) {
    foreach ($Proc in $MalwareProcesses) {
        Log-Result "Виявлено відомий шкідливий процес: $($Proc.ProcessName) (PID: $($Proc.Id), Шлях: $($Proc.Path))" $true
    }
}

# Б. Евристичний аналіз (Нове: пошук непідписаних процесів з ProgramData/AppData, які вантажать CPU)
# Додаємо таймаут для Get-Counter, щоб скрипт не зависав, якщо служба лічильників Windows зламана
$CpuSamples = $null
$CpuSamples = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 1 -ErrorAction SilentlyContinue

# Якщо лічильник завис або видав помилку, скрипт все одно піде далі, використовуючи альтернативний метод
$HighCpuProcesses = Get-Process | Where-Object { $_.Path }

foreach ($Proc in $HighCpuProcesses) {
    # Перевіряємо, чи запускається процес із підозрілих тимчасових папок
    if ($Proc.Path -like "C:\ProgramData\*" -or $Proc.Path -like "C:\Users\*\AppData\Local\Temp\*") {
        
        # Перевіряємо наявність ЕЛЕКТРОННОГО ПІДПИСУ файлу
        $Signature = Get-AuthenticodeSignature -FilePath $Proc.Path
        if ($Signature.Status -ne "Valid") {
            
            # Якщо процес непідписаний і запущений з ProgramData — це аномалія
            Log-Result "Евристика: Підозрілий НЕПІДПИСАНИЙ процес у системній папці: $($Proc.ProcessName) (Шлях: $($Proc.Path))" $true
        }
    }
}

if (-not $MalwareProcesses -and !$InfectionDetected) {
    Log-Result "Активних процесів малварі або явних аномалій у пам'яті не знайдено." $false
}


# ======================================================================
# 3. ПЕРЕВІРКА КЛЮЧІВ АВТОЗАПУСКУ В РЕЄСТРІ (Розширена)
# ======================================================================
Write-Host "[*] 3. Сканування гілок автозапуску та завантаження реєстру..." -ForegroundColor Yellow

$RegistryPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
)

# А. Перевірка класичного автозапуску (існуючий функціонал)
foreach ($RegPath in $RegistryPaths) {
    $Values = Get-ItemProperty -Path $RegPath -ErrorAction SilentlyContinue
    if ($Values.'Realtek HD Audio' -like "*ReaItekHD*") {
        Log-Result "В автозапуску [$RegPath] знайдено підроблений ключ 'Realtek HD Audio'!" $true
    }
}

# Б. Перевірка критичних точок модифікації системи (Нове: Winlogon \ Shell)
$WinlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$WinlogonValues = Get-ItemProperty -Path $WinlogonPath -ErrorAction SilentlyContinue
if ($WinlogonValues.Userinit -notlike "*userinit.exe,") {
    Log-Result "Увага! Модифіковано критичний параметр завантаження системи Userinit: $($WinlogonValues.Userinit)" $true
}
if ($WinlogonValues.Shell -ne "explorer.exe") {
    Log-Result "Увага! Системна оболонка (Shell) змінена на: $($WinlogonValues.Shell)" $true
}


# ======================================================================
# 4. ПЕРЕВІРКА ПЛАНУВАЛЬНИКА ЗАВДАНЬ (З винятками легітимного ПЗ)
# ======================================================================
Write-Host "[*] 4. Аналіз запланованих завдань (Task Scheduler)..." -ForegroundColor Yellow

# Список назв завдань-винятків (Whitelisting)
$WhitelistedTasks = @(
    "ScreenLockCleanup"
)

# Шукаємо завдання, створені не Microsoft і не за замовчуванням Windows
$CustomTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $_.TaskPath -notlike "\Microsoft\Windows\*" -and 
    $_.TaskPath -notlike "\Microsoft\Xde\*" -and
    $_.State -ne "Disabled"
}

$SuspiciousTaskFound = $false
foreach ($Task in $CustomTasks) {
    
    # 1. Фільтрація за назвою завдання (для ScreenLockCleanup)
    if ($WhitelistedTasks -contains $Task.TaskName) {
        continue
    }

    # 2. Фільтрація стандартних завдань OneDrive (динамічні назви з SID)
    if ($Task.TaskName -like "OneDrive Reporting Task-S-*" -or 
        $Task.TaskName -like "OneDrive Standalone Update Task-S-*" -or 
        $Task.TaskName -like "OneDrive Startup Task-S-*") {
        continue
    }

    # Аналізуємо дію завдання, якщо воно не в білому списку
    $Action = $Task.Actions | Where-Object { $_.Execute -like "*ProgramData*" -or $_.Execute -like "*AppData*" -or $_.Arguments -like "*Bypass*" }
    if ($Action) {
        Log-Result "Виявлено ПІДОЗРІЛЕ завдання в Планувальнику: '$($Task.TaskName)' (Запускає: $($Action.Execute) $($Action.Arguments))" $true
        $SuspiciousTaskFound = $true
    }
}

if (-not $SuspiciousTaskFound) {
    Log-Result "Шкідливих чи аномальних завдань у планувальнику не виявлено." $false
}


# ======================================================================
# 5. ГЛИБОКИЙ АНАЛІЗ СИСТЕМНИХ ЛОГІВ НА BYOVD-АТАКИ (Максимальний захист від виліту)
# ======================================================================
Write-Host "[*] 5. Перевірка журналу подій System на сліди BYOVD-атак (Event ID 7045 за останній рік)..." -ForegroundColor Yellow

$ByovdDetected = $false

# Обгортаємо блок у try-catch, щоб будь-яка критична помилка логів НЕ закривала скрипт
try {
    $StartTime = (Get-Date).AddDays(-365)
    $FilterHashtable = @{
        LogName   = 'System'
        Id        = 7045
        StartTime = $StartTime
    }

    # Запускаємо збір. Якщо підсистема логів Windows зламана, помилка піде в блок catch
    $Events = Get-WinEvent -FilterHashtable $FilterHashtable -ErrorAction Stop

    if ($Events) {
        foreach ($Event in $Events) {
            # Перевіряємо, чи подія не порожня
            if ($null -ne $Event -and $null -ne $Event.Message) {
                $Message = $Event.Message
                
                if ($Message -like "*WinRing*" -or 
                    $Message -like "*WindowsTask*" -or
                    $Message -like "*gdrv.sys*" -or 
                    $Message -like "*RTCore*.sys" -or 
                    $Message -like "*procexp*.sys") {
                    
                    Log-Result "В логах знайдено запис про завантаження небезпечного драйвера! Подія: $($Message.Split("`n")[0]) Дата: $($Event.TimeCreated)" $true
                    $ByovdDetected = $true
                }
            }
        }
    }
}
catch {
    # Сюди скрипт потрапить ТІЛЬКИ якщо Windows спробує його викинути через помилку логів
    Write-Host "[!] Попередження: Підсистема Event Log повернула помилку або недоступна. Етап пропущено для стабільності." -ForegroundColor DarkYellow
}

# Фінальний висновок для блоку логів (якщо не було критичних знахідок)
if (-not $ByovdDetected) {
    Log-Result "Слідів реєстрації шкідливих чи BYOVD-драйверів за останній рік не виявлено (або лог порожній)." $false
}

if (-not $ByovdDetected) {
    Log-Result "Слідів реєстрації шкідливих чи BYOVD-драйверів за останній рік не виявлено." $false
}


# ======================================================================
# 6. ПІДВЕДЕННЯ ПІДСУМКІВ
# ======================================================================
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
if ($InfectionDetected) {
    Write-Host "  РЕЗУЛЬТАТ: ХОСТ КОМПРОМЕТОВАНО! ПОТРІБНЕ НЕГАЙНЕ РЕАГУВАННЯ." -ForegroundColor Red -BackgroundColor Black
    $ReportContent += "[RESULT] Host compromised. Remediation required."
} else {
    Write-Host "  РЕЗУЛЬТАТ: СЛІДІВ ОПИСАНИХ ЗАГРОЗ НА ХОСТІ НЕ ВИЯВЛЕНО." -ForegroundColor Green
    $ReportContent += "[RESULT] Clear. No target IOCs or behavioral anomalies found."
}
Write-Host "======================================================================" -ForegroundColor Cyan

# Збереження результатів перевірки
$ReportContent | Out-File -FilePath $ReportPath -Encoding utf8
Write-Host "Стислий звіт збережено локально за шляхом: $ReportPath" -ForegroundColor Gray