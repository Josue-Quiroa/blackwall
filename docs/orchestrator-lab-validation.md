# Guía Operativa de Validación en Laboratorio Aislado — Orquestador Blackwall

Esta guía define el protocolo de validación en vivo del orquestador multi-fase (`orchestrator/`) sobre **laboratorios aislados y autorizados**, utilizando exclusivamente **Windows nativo (PowerShell 5.1 / Git Bash)**. No requiere ni utiliza WSL.

> **Aviso de seguridad:** Nunca ejecutes estas pruebas contra hosts fuera de tu laboratorio aislado ni subas bases SQLite, artefactos, `.env` o reportes sin revisar al repositorio. Usa siempre direcciones RFC 1918 ficticias/internas (`<LAB_IP>`, `10.10.x.0/24`) y verifica la redacción automática en reportes antes de compartirlos.

---

## 1. Prerrequisitos de Entorno (Windows Nativo)

Verifica el entorno desde la raíz del proyecto (`g:\Blackwall`):

```powershell
# 1. Confirmar venv y binario pentestagent
.venv\Scripts\python.exe --version
.venv\Scripts\pentestagent.exe campaign --help

# 2. Verificar Docker Desktop (runtime recomendado por defecto)
docker version

# 3. Variables PAYG y modelo (ajusta a tu modelo con tarifa definida)
$env:PENTESTAGENT_MODEL = "z-ai/glm-5.3-flash-cybersecurity"
$env:MAX_COST_USD = "2.00"
# Opcional: tabla de precios propia
# $env:PENTESTAGENT_PRICING_FILE = "g:\Blackwall\pricing.json"

# 4. Directorios aislados por corrida de benchmark
$LabRun = "lab-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$DbPath = ".\loot\benchmarks\$LabRun\campaign.db"
$WsDir  = ".\loot\benchmarks\$LabRun\artifacts"
New-Item -ItemType Directory -Force -Path ".\loot\benchmarks\$LabRun" | Out-Null
```

> **Nota sobre `--unsafe-local`:** El modo por defecto usa `DockerRuntime`. Usa `--unsafe-local` **únicamente** dentro de una VM Windows dedicada y aislada de tu host principal.

---

## 2. Nivel 1 — Máquina Simple (Humo + `Ctrl+C` / `resume` + `MAX_COST_USD` bajo)

**Objetivo:** Confirmar flujo end-to-end básico, interrupción limpia con `Ctrl+C` (código de salida `130`), reanudación en frío sin repetir tareas `completed`, y freno duro con presupuesto bajo.

### 2.1 Corrida de humo + prueba de `Ctrl+C` y reanudación

```powershell
$Target = "<LAB_HOST_SIMPLE_IP>"  # ej. 10.10.10.10 (solo laboratorio aislado)

# Iniciar campaña (interrumpir con Ctrl+C cuando veas progreso en worker)
.venv\Scripts\pentestagent.exe campaign run `
  --target $Target `
  --max-cost 0.50 `
  --max-steps 40 `
  --max-planner-cycles 10 `
  --name "Nivel 1 Smoke" `
  --objective "Enumerar puertos, servicios y hallazgos iniciales en host simple de laboratorio." `
  --db $DbPath `
  --workspace-dir $WsDir

# Validar código de salida tras Ctrl+C (debe ser 130)
$LASTEXITCODE

# Obtener el campaign_id desde status/inspect o salida inicial
$CampaignId = "<CAMPAIGN_ID>"

# Verificar estado en solo lectura (sin tocar SQLite)
.venv\Scripts\pentestagent.exe campaign status $CampaignId --db $DbPath

# Reanudar en frío desde SQLite WAL
.venv\Scripts\pentestagent.exe campaign resume $CampaignId `
  --db $DbPath `
  --workspace-dir $WsDir

# Exportar reporte Markdown y JSON
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format md  --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel1.md"
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel1.json"
```

### 2.2 Prueba de freno estricto (`MAX_COST_USD` bajo)

```powershell
$LowDb = ".\loot\benchmarks\$LabRun\low-budget.db"
$LowWs = ".\loot\benchmarks\$LabRun\low-budget-artifacts"

.venv\Scripts\pentestagent.exe campaign run `
  --target $Target `
  --max-cost 0.05 `
  --max-steps 30 `
  --name "Nivel 1 Budget Brake" `
  --db $LowDb `
  --workspace-dir $LowWs

# Esperado: exit code 1 (budget_exceeded) y 0 llamadas extra tras alcanzar el límite
$LASTEXITCODE
```

**Criterios de aprobación (Nivel 1):**
- `campaign_status` = `completed` tras `resume` (y `budget_exceeded` en prueba de freno).
- `cold_resume.reconciled_crash_count >= 1`.
- `cold_resume.completed_tasks_reexecuted == 0` y `cold_resume.integrity_ok == true`.
- `negative_memory.repeated_vector_rate == 0.0`.
- Salida de `campaign report --format json | ConvertFrom-Json` válida sin caracteres ANSI.

---

## 3. Nivel 2 — Máquina Compleja Multi-Vector (`failed_attempts` + `grep_artifact`)

**Objetivo:** Verificar que `ArtifactMiddleware` trunca salidas grandes (>3.5 KB / >80 líneas) a disco, que los workers excavan usando `grep_artifact` / `read_artifact_lines`, y que `StuckBreaker` + memoria negativa (`failed_attempts`) fuerzan un pivote limpio.

```powershell
$Target = "<LAB_HOST_COMPLEX_IP>"  # ej. 10.10.10.20 (multi-servicio + salida ruidosa)
$LabRun = "nivel2-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$DbPath = ".\loot\benchmarks\$LabRun\campaign.db"
$WsDir  = ".\loot\benchmarks\$LabRun\artifacts"
New-Item -ItemType Directory -Force -Path ".\loot\benchmarks\$LabRun" | Out-Null

.venv\Scripts\pentestagent.exe campaign run `
  --target $Target `
  --max-cost 2.50 `
  --max-steps 100 `
  --max-planner-cycles 20 `
  --name "Nivel 2 Multi-Vector" `
  --objective "Evaluar múltiples vectores, descartar callejones sin salida y pivotar hasta verificar hallazgos." `
  --db $DbPath `
  --workspace-dir $WsDir

$CampaignId = "<CAMPAIGN_ID>"

# Inspeccionar cola, memoria negativa y artefactos (rutas relativas seguras)
.venv\Scripts\pentestagent.exe campaign inspect $CampaignId `
  --failed-attempts `
  --artifacts `
  --limit 100 `
  --db $DbPath `
  --workspace-dir $WsDir

# Generar reportes de benchmark
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format md   --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel2.md"
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel2.json"
```

**Criterios de aprobación (Nivel 2):**
- `artifacts.offloaded_count >= 1` y `artifacts.bytes_saved > 0` (`savings_ratio >= 0.50` en salidas >10 KB).
- `artifacts.total_excavations >= 1` (`grep_artifact` o `read_artifact_lines` usados activamente).
- `negative_memory.repeated_vector_rate == 0.0` (pivote efectivo tras `failed_attempts`).
- `worker_tokens.p95_total_tokens <= 12000`.
- `strategist_tokens.p95_total_tokens <= 3500`.

---

## 4. Nivel 3 — Escenario de Red / Active Directory (`recon` → `ad` → `lateral`, >150 pasos)

**Objetivo:** Validar estabilidad de contexto, memoria y costos a lo largo de >150 pasos acumulados, cambios de perfil (`recon` → `enum`/`web` → `ad` → `lateral` → `verify`), y degradación limpia si `ad-guardian` MCP no está conectado (o uso real cuando sí esté conectado).

```powershell
$Scope  = "10.10.x.0/24"  # Subred de laboratorio AD aislada
$LabRun = "nivel3-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$DbPath = ".\loot\benchmarks\$LabRun\campaign.db"
$WsDir  = ".\loot\benchmarks\$LabRun\artifacts"
New-Item -ItemType Directory -Force -Path ".\loot\benchmarks\$LabRun" | Out-Null

# Con AD Guardian MCP configurado (sin --no-mcp); añade --no-mcp para probar degradación limpia
.venv\Scripts\pentestagent.exe campaign run `
  --scope $Scope `
  --max-cost 5.00 `
  --max-steps 200 `
  --max-planner-cycles 30 `
  --name "Nivel 3 Red y AD" `
  --objective "Evaluar segmento AD aislado: descubrimiento, enumeración, auditoría AD, movimiento lateral controlado y verificación." `
  --db $DbPath `
  --workspace-dir $WsDir

$CampaignId = "<CAMPAIGN_ID>"

.venv\Scripts\pentestagent.exe campaign status  $CampaignId --db $DbPath
.venv\Scripts\pentestagent.exe campaign inspect $CampaignId --failed-attempts --artifacts --limit 200 --db $DbPath --workspace-dir $WsDir
.venv\Scripts\pentestagent.exe campaign report  $CampaignId --format md   --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel3.md"
.venv\Scripts\pentestagent.exe campaign report  $CampaignId --format json --db $DbPath --output ".\loot\benchmarks\$LabRun\nivel3.json"
```

**Criterios de aprobación (Nivel 3):**
- `steps_used >= 150` sin errores de SQLite WAL ni crecimiento descontrolado de tokens.
- `costs.by_phase` muestra distribución coherente en `recon`, `ad` y `lateral` (y `verify` cuando aplique).
- `worker_tokens.p95_total_tokens <= 12000` y `strategist_tokens.p95_total_tokens <= 3500`.
- `negative_memory.repeated_vector_rate == 0.0`.
- `cold_resume.integrity_ok == true`.

---

## 5. Tabla de Diagnóstico y Calibración de Umbrales (`orchestrator/`)

| KPI fuera de rango | Síntoma observado | Archivo y parámetro actual | Ajuste recomendado |
| :--- | :--- | :--- | :--- |
| **Tokens p95 altos en Worker** (`> 12,000`) | Previews demasiado largos o demasiadas líneas por lectura de artefacto. | `orchestrator/artifacts.py`: `ArtifactPolicy(max_inline_chars=3500, max_inline_lines=80, head_lines=25, tail_lines=35, preview_max_line_chars=240, read_max_lines=120)`<br>`orchestrator/snapshot.py`: `WORKER_QUOTAS(max_total_tokens=1500)` | Reducir `max_inline_chars` a `2200–2500`, `head_lines=15`, `tail_lines=20`, `read_max_lines=80`, y/o `WORKER_QUOTAS.max_total_tokens` a `1200`. |
| **Tokens p95 altos en Strategist** (`> 3,500`) | Snapshots densos o muchos reintentos JSON de self-repair. | `orchestrator/snapshot.py`: `STRATEGIST_QUOTAS(max_total_tokens=2500, facts_tokens=1200, tasks_tokens=600, failed_attempts_tokens=500)`<br>`orchestrator/strategist.py`: `StrategistConfig(max_repair_retries=2, max_tokens=1200)` | Bajar `STRATEGIST_QUOTAS.max_total_tokens` a `2000` (`facts_tokens=900`, `tasks_tokens=500`) y `max_tokens=900`. |
| **Tasa de `stuck` / `exhausted` alta** (`> 25%`) | Workers abortan prematuramente antes de pivotar o insisten demasiado en comandos idénticos. | `orchestrator/stuck_breaker.py`: `StuckBreakerConfig(max_steps=15, warn_on_repeat_count=2, abort_on_repeat_count=3, max_consecutive_errors=4, pivot_step_ratio=0.70, max_pivots=1)`<br>`orchestrator/contracts.py`: `TaskCreateSpec(max_steps=15, max_attempts=3)` | Si aborta muy pronto: subir `max_steps` a `20`, `pivot_step_ratio` a `0.60` y `max_consecutive_errors` a `5`. Si cicla mucho: bajar `abort_on_repeat_count` a `2`. |
| **Vectores repetidos `> 0%`** | Tareas nuevas reintentan técnicas ya registradas en `failed_attempts`. | `orchestrator/snapshot.py`: `failed_attempts_tokens` (`500`/`350`) y `_FAILURE_QUERY_CAP=500`<br>`orchestrator/strategist.py`: `_STRATEGIST_SYSTEM_PROMPT` | Aumentar cuota `failed_attempts_tokens` (p. ej. `+150` tokens reduciendo `facts_tokens`) y reforzar la instrucción de rechazo explícito en `_STRATEGIST_SYSTEM_PROMPT`. |
| **Explosión de cola / exceso de ciclos** | Strategist crea demasiadas tareas o replanifica tras cada tarea trivial. | `orchestrator/contracts.py`: `StrategistDecision.new_tasks(max_length=5)`<br>`orchestrator/runner.py`: `RunnerConfig(max_planner_cycles=20, max_empty_dispatches=2, replan_after_every_task=False)` | Bajar `max_length` de `new_tasks` a `3`, mantener `replan_after_every_task=False` y ajustar `max_planner_cycles` acorde al alcance. |
| **Baja eficiencia de `ArtifactMiddleware`** (`bytes_saved` bajo o `0` excavaciones) | Outputs grandes no se truncan o los workers no usan `grep_artifact` / `read_artifact_lines`. | `orchestrator/artifacts.py`: `ArtifactPolicy(max_inline_chars=3500, max_inline_lines=80)`<br>`orchestrator/worker.py`: `_WORKER_SYSTEM_PROMPT` | Bajar `max_inline_chars` / `max_inline_lines` para capturar salidas medianas y reforzar en el prompt que se debe excavar `artifact_id` antes de repetir comandos. |
| **Costo desbalanceado Strategist vs Worker** | Demasiada fracción de gasto en planificación respecto a ejecución. | `orchestrator/runner.py`: `replan_after_every_task`<br>`orchestrator/strategist.py`: `StrategistConfig(max_repair_retries=2)` | Mantener `replan_after_every_task=False`, reducir `max_repair_retries` a `1` y evaluar un modelo más económico para Strategist. |
| **Fallo en integridad de reanudación** (`integrity_ok=false`) | Una tarea `completed` volvió a ejecutarse tras crash o reinicio. | `orchestrator/state_machine.py`: `TERMINAL_STATUSES`, `reconcile_interrupted_tasks`<br>`orchestrator/db.py`: `PRAGMA journal_mode=WAL` | Detener pruebas en vivo, preservar `.db` y revisar eventos `task_events` ordenados por `id ASC` antes de volver a ejecutar. |

---

## 6. Script PowerShell para Archivar y Validar Benchmarks

Ejecuta este snippet tras cualquier corrida de laboratorio para exportar JSON/MD y verificar automáticamente los umbrales con `ConvertFrom-Json`:

```powershell
param(
    [Parameter(Mandatory=$true)][string]$CampaignId,
    [Parameter(Mandatory=$true)][string]$DbPath,
    [string]$OutDir = ".\loot\benchmarks\latest"
)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$JsonPath = Join-Path $OutDir "$CampaignId.json"
$MdPath   = Join-Path $OutDir "$CampaignId.md"

.venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath --output $JsonPath
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format md   --db $DbPath --output $MdPath

# Parseo directo por pipeline (sin archivo intermedio) compatible con PowerShell 5.1
$Report = .venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath | ConvertFrom-Json

Write-Host "=== Resumen KPI: $($Report.campaign_id) ($($Report.campaign_status)) ==="
Write-Host ("Steps: {0}/{1} | Cost: `${2:N4}/`${3:N4}" -f $Report.steps_used, $Report.max_steps, $Report.costs.total_cost_usd, $Report.costs.max_cost_usd)
Write-Host ("Worker tokens    avg={0:N1} p95={1:N1} max={2}" -f $Report.worker_tokens.avg_total_tokens, $Report.worker_tokens.p95_total_tokens, $Report.worker_tokens.max_total_tokens)
Write-Host ("Strategist tokens avg={0:N1} p95={1:N1} max={2}" -f $Report.strategist_tokens.avg_total_tokens, $Report.strategist_tokens.p95_total_tokens, $Report.strategist_tokens.max_total_tokens)
Write-Host ("Repeated vector rate: {0:P1} | Integrity OK: {1}" -f $Report.negative_memory.repeated_vector_rate, $Report.cold_resume.integrity_ok)
Write-Host ("Artifacts offloaded={0} saved={1} bytes excavations={2}" -f $Report.artifacts.offloaded_count, $Report.artifacts.bytes_saved, $Report.artifacts.total_excavations)

if ($Report.health_warnings.Count -gt 0) {
    Write-Warning "Alertas de calibración:"
    $Report.health_warnings | ForEach-Object { Write-Warning " - $_" }
}
```
