
# ═══════════════════════════════════════════════════════════════════
#  Concord API & Flow Test Script
# ═══════════════════════════════════════════════════════════════════

$BASE = "http://127.0.0.1:8000"
$PASS = 0
$FAIL = 0

function Test-API {
    param($Label, $Method, $Uri, $Body, $ExpectKey, $ExpectValue)
    try {
        if ($Body) {
            $resp = Invoke-RestMethod -Method $Method -Uri $Uri -ContentType "application/json" -Body ($Body | ConvertTo-Json)
        } else {
            $resp = Invoke-RestMethod -Method $Method -Uri $Uri
        }
        if ($ExpectKey) {
            $actual = $resp.$ExpectKey
            if ($actual -eq $ExpectValue -or ($null -ne $actual -and $ExpectValue -eq "*")) {
                Write-Host "  [PASS] $Label" -ForegroundColor Green
                $script:PASS++
            } else {
                Write-Host "  [FAIL] $Label — Expected '$ExpectKey'='$ExpectValue', got '$actual'" -ForegroundColor Red
                $script:FAIL++
            }
        } else {
            Write-Host "  [PASS] $Label (no assertion)" -ForegroundColor Green
            $script:PASS++
        }
        return $resp
    } catch {
        Write-Host "  [FAIL] $Label — Error: $_" -ForegroundColor Red
        $script:FAIL++
        return $null
    }
}

Write-Host ""
Write-Host "════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  CONCORD API & FLOW TEST" -ForegroundColor Cyan
Write-Host "════════════════════════════════════════════" -ForegroundColor Cyan

# ── 1. Health ──────────────────────────────────────────────────────
Write-Host "`n[1] Core Health & Infrastructure" -ForegroundColor Yellow
Test-API "GET /health" GET "$BASE/health" $null "status" "ok"
Test-API "GET /dashboard (HTML)" GET "$BASE/dashboard" $null $null $null
Test-API "GET /api/incidents (empty list)" GET "$BASE/api/incidents" $null $null $null

# ── 2. Alert intake ────────────────────────────────────────────────
Write-Host "`n[2] Alert Intake — SQL Injection" -ForegroundColor Yellow
$alert1 = Test-API "POST /alert (sql_injection via /api/demo/trigger)" POST "$BASE/api/demo/trigger" @{scenario="sql_injection"} "status" "open"
$INC1 = $alert1.incident_id
Write-Host "     → Incident ID: $INC1"

# ── 3. Idempotence ────────────────────────────────────────────────
Write-Host "`n[3] Idempotence Check" -ForegroundColor Yellow
$alert2 = Test-API "POST /alert (same payload = already_open)" POST "$BASE/api/demo/trigger" @{scenario="sql_injection"} "status" "already_open"

# ── 4. Different scenarios ─────────────────────────────────────────
Write-Host "`n[4] Multiple Scenarios" -ForegroundColor Yellow
$r = Test-API "POST /alert (ransomware)" POST "$BASE/api/demo/trigger" @{scenario="ransomware"} "status" "open"
$INC2 = $r.incident_id
Write-Host "     → Incident ID: $INC2"

$r = Test-API "POST /alert (data_exfiltration)" POST "$BASE/api/demo/trigger" @{scenario="data_exfiltration"} "status" "open"
$INC3 = $r.incident_id
Write-Host "     → Incident ID: $INC3"

# ── 5. Unknown scenario error ─────────────────────────────────────
Write-Host "`n[5] Error Handling" -ForegroundColor Yellow
try {
    Invoke-RestMethod -Method POST -Uri "$BASE/api/demo/trigger" -ContentType "application/json" -Body '{"scenario":"unknown_xyz"}' | Out-Null
    Write-Host "  [FAIL] POST /alert (unknown scenario) — should have returned 400" -ForegroundColor Red
    $FAIL++
} catch {
    if ($_.Exception.Response.StatusCode.value__ -eq 400) {
        Write-Host "  [PASS] POST /alert (unknown scenario) → 400 Bad Request" -ForegroundColor Green
        $PASS++
    } else {
        Write-Host "  [FAIL] POST /alert (unknown scenario) — got unexpected: $_" -ForegroundColor Red
        $FAIL++
    }
}

# ── 6. Wait for simulation ─────────────────────────────────────────
Write-Host "`n[6] Simulation Progression (waiting 14s for agents to run...)" -ForegroundColor Yellow
Start-Sleep -Seconds 14

$status1 = Invoke-RestMethod -Uri "$BASE/api/incident/$INC1/status"
$agents = $status1.agents
$allComplete = ($agents.Triage -eq "complete") -and ($agents.Forensics -eq "complete") -and ($agents.Containment -eq "complete") -and ($agents.Communications -eq "complete")
if ($allComplete) {
    Write-Host "  [PASS] All 4 pipeline agents complete for $INC1" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] Agents not all complete: Triage=$($agents.Triage) Forensics=$($agents.Forensics) Containment=$($agents.Containment) Comms=$($agents.Communications)" -ForegroundColor Red
    $FAIL++
}

# ── 7. Message feed ───────────────────────────────────────────────
Write-Host "`n[7] Message Feed" -ForegroundColor Yellow
$msgs = Invoke-RestMethod -Uri "$BASE/api/incident/$INC1/messages"
$msgCount = $msgs.Count
if ($msgCount -ge 4) {
    Write-Host "  [PASS] Message feed has $msgCount messages (>= 4)" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] Message feed only has $msgCount messages (expected >= 4)" -ForegroundColor Red
    $FAIL++
}

# Check message authors
$authors = $msgs | ForEach-Object { $_.author }
foreach ($expected in @("Triage","Forensics","Containment","Communications")) {
    if ($authors -contains $expected) {
        Write-Host "  [PASS] Message from $expected present" -ForegroundColor Green
        $PASS++
    } else {
        Write-Host "  [FAIL] No message from $expected" -ForegroundColor Red
        $FAIL++
    }
}

# Incremental polling (since_id)
$firstId = $msgs[0].id
$laterId = $msgs[-1].id
$sinceFirst = Invoke-RestMethod -Uri "$BASE/api/incident/$INC1/messages?since=$firstId"
if ($sinceFirst.Count -eq ($msgCount - 1)) {
    Write-Host "  [PASS] Incremental polling since_id=$firstId returns $($sinceFirst.Count) messages" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] since_id polling returned $($sinceFirst.Count), expected $($msgCount-1)" -ForegroundColor Red
    $FAIL++
}

# ── 8. Gate presence in messages ─────────────────────────────────
Write-Host "`n[8] The Gate — Message Content Validation" -ForegroundColor Yellow
$forensicsMsg = $msgs | Where-Object { $_.author -eq "Forensics" -and $_.content -like "*FORENSICS FINDINGS*" }
$containmentMsg = $msgs | Where-Object { $_.author -eq "Containment" -and $_.content -like "*CONTAINMENT PLAN*" }
$commsMsg = $msgs | Where-Object { $_.author -eq "Communications" -and $_.content -like "*PENDING APPROVAL*" }

if ($forensicsMsg) { Write-Host "  [PASS] Forensics message contains 'FORENSICS FINDINGS'" -ForegroundColor Green; $PASS++ }
else { Write-Host "  [FAIL] Forensics message missing 'FORENSICS FINDINGS'" -ForegroundColor Red; $FAIL++ }

if ($containmentMsg) { Write-Host "  [PASS] Containment message contains 'CONTAINMENT PLAN'" -ForegroundColor Green; $PASS++ }
else { Write-Host "  [FAIL] Containment message missing 'CONTAINMENT PLAN'" -ForegroundColor Red; $FAIL++ }

if ($commsMsg) { Write-Host "  [PASS] Communications message contains 'PENDING APPROVAL'" -ForegroundColor Green; $PASS++ }
else { Write-Host "  [FAIL] Communications message missing 'PENDING APPROVAL'" -ForegroundColor Red; $FAIL++ }

# ── 9. Agent status API ────────────────────────────────────────────
Write-Host "`n[9] Agent Status API" -ForegroundColor Yellow
Test-API "GET /api/incident/$INC1/status" GET "$BASE/api/incident/$INC1/status" $null "revision_count" 1
Test-API "GET /api/incident/$INC1 (detail)" GET "$BASE/api/incident/$INC1" $null "incident_id" $INC1
Test-API "GET /api/incidents (list)" GET "$BASE/api/incidents" $null $null $null
Test-API "POST /api/agent-status (manual update)" POST "$BASE/api/agent-status" @{incident_id=$INC1; agent="Triage"; status="complete"} "ok" $true

# ── 10. Approve action → Root-Cause + Close ────────────────────────
Write-Host "`n[10] Human Approval → Close Incident" -ForegroundColor Yellow
Test-API "POST /api/demo/action (approve)" POST "$BASE/api/demo/action" @{incident_id=$INC1; action="approve"} "status" "ok"

Start-Sleep -Seconds 5
$finalStatus = Invoke-RestMethod -Uri "$BASE/api/incident/$INC1/status"
if ($finalStatus.incident.state -eq "closed") {
    Write-Host "  [PASS] Incident $INC1 is CLOSED" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] Incident state is '$($finalStatus.incident.state)', expected 'closed'" -ForegroundColor Red
    $FAIL++
}
if ($finalStatus.agents."Root-Cause Analyst" -eq "complete") {
    Write-Host "  [PASS] Root-Cause Analyst is complete" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] Root-Cause Analyst state: $($finalStatus.agents.'Root-Cause Analyst')" -ForegroundColor Red
    $FAIL++
}

# ── 11. Revise flow ────────────────────────────────────────────────
Write-Host "`n[11] Revise Flow (Ransomware incident $INC2)" -ForegroundColor Yellow
Start-Sleep -Seconds 5  # let ransomware simulation catch up
Test-API "POST /api/demo/action (revise)" POST "$BASE/api/demo/action" @{incident_id=$INC2; action="revise"; feedback="Please add estimated recovery time"} "status" "ok"
Start-Sleep -Seconds 4
$reviseMsgs = Invoke-RestMethod -Uri "$BASE/api/incident/$INC2/messages"
$revisionMsg = $reviseMsgs | Where-Object { $_.content -like "*REVISION #2*" }
if ($revisionMsg) {
    Write-Host "  [PASS] Revised Communications draft (REVISION #2) present" -ForegroundColor Green
    $PASS++
} else {
    Write-Host "  [FAIL] No REVISION #2 message found after revise action" -ForegroundColor Red
    $FAIL++
}

# ── 12. Audit log export ──────────────────────────────────────────
Write-Host "`n[12] Audit Log Export" -ForegroundColor Yellow
try {
    $export = Invoke-WebRequest -Uri "$BASE/api/incident/$INC1/export"
    $lines = $export.Content -split "`n" | Where-Object { $_ -ne "" }
    $firstLine = $lines[0] | ConvertFrom-Json
    if ($firstLine.event -eq "incident_metadata") {
        Write-Host "  [PASS] Export JSONL — first line is incident_metadata" -ForegroundColor Green
        $PASS++
    } else {
        Write-Host "  [FAIL] Export first line event: $($firstLine.event)" -ForegroundColor Red
        $FAIL++
    }
    if ($lines.Count -ge 3) {
        Write-Host "  [PASS] Export has $($lines.Count) JSONL lines" -ForegroundColor Green
        $PASS++
    } else {
        Write-Host "  [FAIL] Export only has $($lines.Count) lines" -ForegroundColor Red
        $FAIL++
    }
} catch {
    Write-Host "  [FAIL] Export endpoint error: $_" -ForegroundColor Red
    $FAIL++; $FAIL++
}

# ── 13. 404 on unknown incident ───────────────────────────────────
Write-Host "`n[13] 404 Handling" -ForegroundColor Yellow
try {
    Invoke-RestMethod -Uri "$BASE/api/incident/INC-DOESNOTEXIST/status" | Out-Null
    Write-Host "  [FAIL] Should have returned 404" -ForegroundColor Red
    $FAIL++
} catch {
    if ($_.Exception.Response.StatusCode.value__ -eq 404) {
        Write-Host "  [PASS] GET /api/incident/INC-DOESNOTEXIST → 404" -ForegroundColor Green
        $PASS++
    } else {
        Write-Host "  [FAIL] Unexpected error code: $_" -ForegroundColor Red
        $FAIL++
    }
}

# ── Results ────────────────────────────────────────────────────────
Write-Host ""
Write-Host "════════════════════════════════════════════" -ForegroundColor Cyan
$total = $PASS + $FAIL
Write-Host "  RESULTS: $PASS/$total PASSED" -ForegroundColor $(if ($FAIL -eq 0) { "Green" } else { "Yellow" })
if ($FAIL -gt 0) {
    Write-Host "  FAILURES: $FAIL" -ForegroundColor Red
}
Write-Host "════════════════════════════════════════════" -ForegroundColor Cyan
