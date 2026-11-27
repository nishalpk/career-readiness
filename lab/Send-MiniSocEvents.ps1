param(
    [string]$Fixture = (Join-Path $PSScriptRoot 'email-events.jsonl'),
    [string]$LogPath = 'C:\MiniSOC\logs\email-events.jsonl'
)

$ErrorActionPreference = 'Stop'
$RunId = [Guid]::NewGuid().ToString('N').Substring(0, 10)
$BatchStart = [DateTime]::UtcNow
$Source = Get-Content -LiteralPath $Fixture -Encoding UTF8 |
    Where-Object { $_.Trim() } |
    ForEach-Object { $_ | ConvertFrom-Json }
$Replayed = for ($Index = 0; $Index -lt $Source.Count; $Index++) {
    $Event = $Source[$Index]
    $Event.event_id = "$RunId-$($Event.event_id)"
    foreach ($Field in @('campaign_id', 'message_id')) {
        if ($Event.PSObject.Properties[$Field] -and $Event.$Field) {
            $Event.$Field = "$RunId-$($Event.$Field)"
        }
    }
    $Event.observed_at = $BatchStart.AddMilliseconds($Index).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    $Event | ConvertTo-Json -Compress
}

$Directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($LogPath))
$null = New-Item -Path $Directory -ItemType Directory -Force
$Utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::AppendAllLines($LogPath, [string[]]$Replayed, $Utf8)
Write-Output "Appended $($Replayed.Count) synthetic events to $LogPath. Run ID $RunId."
