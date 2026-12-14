# api-sec-auditor

[![CI](https://github.com/RogerF5-Security/Api-Sec-Auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/RogerF5-Security/Api-Sec-Auditor/actions/workflows/ci.yml)

Auditor **defensivo** y **no destructivo** de APIs para auditorías autorizadas.
Evalúa postura de seguridad, disponibilidad, autenticación/autorización,
configuración de cabeceras/CORS/TLS y superficie expuesta; consolida resultados
de herramientas externas (Postman CLI, Schemathesis, Nuclei, ZAP, **graphw00f**,
**jwt_tool**, SARIF/JSON) y genera un **reporte HTML autocontenido** y un **informe
formal en Markdown**, ambos con una **tabla de cobertura OWASP API Security Top 10
(2023)** (qué evalúa cada check y qué queda "por validar").

**graphw00f** (BSD-3) y **jwt_tool** (GPLv3) se integran **como runners** (frontera
de proceso, sin copiar su código): graphw00f hace *fingerprint* del motor GraphQL;
jwt_tool se usa **sólo** para decodificar y analizar localmente el token de prueba
(no envía peticiones al objetivo ni forja/ataca tokens). Así la licencia GPLv3 de
jwt_tool no afecta a este código y ambos *upstreams* siguen siendo actualizables.

El runner **Schemathesis** es **no destructivo por defecto** (`safe_methods: true`):
restringe la ejecución a métodos seguros (GET/HEAD/OPTIONS) de forma consciente de
la versión; si no puede garantizar esa restricción, se omite en lugar de arriesgar
peticiones mutadoras.

> ⚠️ **Uso exclusivo en auditorías autorizadas**, con permiso escrito del
> propietario del activo. No incluye rutinas de explotación ni ataques de
> denegación de servicio.

## Capturas

> Las imágenes corresponden a una **demo local con datos ficticios** (un mock
> deliberadamente inseguro en `127.0.0.1`); no muestran ningún activo real.

**GUI — panel de configuración y tabla de hallazgos**

![GUI de api-sec-auditor con la tabla de hallazgos poblada](docs/img/gui-hallazgos.png)

**GUI — detalle de un hallazgo (evidencia con secretos redactados)**

![Detalle de hallazgo mostrando la evidencia con api_key y ssn redactados](docs/img/gui-detalle-redaccion.png)

**Reporte HTML — resumen ejecutivo y cobertura OWASP API Security Top 10 (2023)**

![Reporte HTML con el resumen por severidad y la tabla de cobertura OWASP](docs/img/reporte-html.png)

## Garantías de seguridad del propio tool

- **Gate de alcance:** cada objetivo se valida contra una *allowlist* de hosts
  (`allowed_hosts`) **antes** de emitir cualquier petición. Un host fuera de
  alcance aborta la ejecución. Evita tocar por error infraestructura de
  terceros/proveedores (p. ej. SaaS de un fabricante).
- **Redacción automática:** `Authorization`, `Bearer`, API keys, cookies de
  sesión, JWT y credenciales en URL se enmascaran en **toda** la evidencia,
  logs y reporte. Los atributos de cookie (`Secure`/`HttpOnly`/`SameSite`) se
  conservan para poder auditarlos; el valor se oculta.
- **TLS verificado por defecto.** `--insecure` sólo a petición explícita.
- **Runners con `subprocess` seguro:** lista de argumentos, `shell=False`,
  `timeout`. Si el binario no está en PATH, el runner devuelve `skipped` limpio.
- **Sin endpoints inventados:** sólo se prueba lo que el auditor define en la
  configuración.

## Instalación

```powershell
cd C:\Users\R0G3R\Documents\Tools\API-Audit\api-sec-auditor
python -m pip install -r requirements.txt
# o, como paquete instalable:
python -m pip install -e .
```

Requiere Python ≥ 3.12. `httpx` es el cliente preferente (si no está, usa
`requests`). `PyYAML` sólo es necesario para configs `.yaml` (los `.json` no).

## Uso

```powershell
# 1) Copia y edita la configuración
copy config.example.yaml config.yaml

# 2) Ejecuta la auditoría (HTML + JSON + informe formal Markdown)
python -m apisecauditor -c config.yaml -o reporte_api.html --json reporte_api.json --md reporte_api.md

# Derivar el alcance de los propios targets (si no defines allowed_hosts):
python -m apisecauditor -c config.yaml --auto-scope -o reporte_api.html

# Sólo algunos checks (availability,headers_cors_tls,auth,surface,api_posture):
python -m apisecauditor -c config.yaml --checks availability,headers_cors_tls -o r.html

# Importar hallazgos de otro escáner (SARIF o JSON):
python -m apisecauditor -c config.yaml --sarif resultados.sarif -o r.html
```

## GUI

Interfaz gráfica sobre la **misma** lógica del CLI (no duplica checks ni
runners: construye la configuración y delega en `run_audit`). La auditoría corre
en un hilo aparte, con log en vivo, badges por severidad, tabla de hallazgos y
botón para abrir el reporte HTML. El switch *TLS inseguro* exige confirmación
explícita antes de desactivar la verificación de certificados.

```powershell
# Dependencia de la GUI (preferente: CustomTkinter; cae a ttk si no está)
python -m pip install .[gui]          # o:  python -m pip install customtkinter

# Arranque
python -m apisecauditor.gui
```

**Iniciadores** (doble clic, arrancan sin consola vía `pythonw`): comprueban el
entorno `.venv`, instalan `customtkinter` si falta y lanzan la GUI.

- `Iniciar-GUI.cmd`  — batch de Windows.
- `Iniciar-GUI.ps1`  — PowerShell.

### Opciones

| Opción | Descripción |
|---|---|
| `-c, --config` | Config YAML/JSON con `targets` y `allowed_hosts`. (obligatorio) |
| `-o, --output` | Ruta del reporte HTML (por defecto `reporte_api.html`). |
| `--json` | Volcado JSON adicional del resumen. |
| `--md, --markdown` | Informe formal en Markdown (convertible a DOCX/PDF con pandoc). |
| `--checks` | `availability,headers_cors_tls,auth,surface,api_posture` (por defecto, todos). |
| `--timeout` | Timeout HTTP por petición (s, por defecto 15). |
| `--insecure` | Desactiva verificación TLS (sólo autorizado). |
| `--auto-scope` | Deriva la allowlist de los hosts de los targets. |
| `--sarif` | Importa un archivo SARIF/JSON (repetible). |
| `--workdir` | Directorio para salidas crudas de runners. |

## Checks incluidos

| Módulo | Qué evalúa |
|---|---|
| `availability` | Estado HTTP, latencia, redirecciones (downgrade HTTPS→HTTP, salto fuera de host sin seguir el redirect), 200 engañosos, trazas de error, contenido mixto. |
| `headers_cors_tls` | Cabeceras de seguridad ausentes, disclosure, CORS (`*`+creds, reflejo de Origin), versión TLS obsoleta, caducidad de certificado. |
| `auth` | Exigencia de credencial (401/403 vs 200/`CWE-306`), base vs prueba, análisis estructural de JWT de prueba (`alg=none`/HS/`exp`/confusión de algoritmo asimétrico), flags de cookies. |
| `surface` | Métodos vía `OPTIONS` (incl. `TRACE`), `X-HTTP-Method-Override`, HEAD no autoritativo, rutas de documentación/_specs_ expuestas, validación de esquema OpenAPI, introspección GraphQL. |
| `api_posture` | Postura OWASP API Top 10 2023 (ver tabla abajo): secreto en URL, datos sensibles en el cuerpo, ausencia de rate-limit, listado sin paginación, caché de datos, indicador SSRF, indicador BOLA/BFLA, versión en ruta, errores verbosos, endpoints de gestión, WAF/CDN, `security.txt`. |

### Cobertura OWASP API Security Top 10 (2023)

Detección automática **sin explotación** (solo `GET`/`OPTIONS`/`HEAD`, sin payloads,
fuzzing ni verbos mutadores). Lo observable y confirmado se reporta como **FAIL**;
lo inferido, como **WARN "por validar"**, sin exagerar.

| Ítem | Categoría | Cobertura |
|---|---|---|
| **API1** | BOLA | Indicador: objeto direccionable accesible sin credencial (por validar con 2 perfiles). |
| **API2** | Broken Authentication | Credencial no exigida, JWT (`alg`/`exp`/confusión), token en URL, flags de cookie. |
| **API3** | Broken Object Property Level Auth | Datos sensibles (contraseña/secreto/PAN/CVV/SSN) en el cuerpo de la respuesta. |
| **API4** | Unrestricted Resource Consumption | Ausencia de cabeceras `RateLimit-*`; listado JSON sin paginación/acotación. |
| **API5** | BFLA | Indicador por función/ruta (por validar con 2 perfiles). |
| **API6** | Sensitive Business Flows | Fuera del alcance automático (análisis de negocio). |
| **API7** | SSRF | Indicador: parámetro con URL/host como valor (no se prueba el sink activamente). |
| **API8** | Security Misconfiguration | Cabeceras/CORS/TLS, métodos+override, errores verbosos, endpoints de gestión, caché, redirecciones. |
| **API9** | Improper Inventory Management | Versión en ruta, documentación/esquema expuesto, introspección GraphQL, `security.txt`. |
| **API10** | Unsafe Consumption of APIs | No evaluable desde el exterior. |

## Runners externos (opcionales)

Se activan en la sección `runners:` del config. Todos en modo no destructivo:

- **Postman CLI** (`postman`): ejecuta una colección y parsea fallos de aserción.
- **Schemathesis**: pruebas basadas en el esquema OpenAPI.
- **Nuclei**: plantillas `exposure,misconfig,tech,ssl`; excluye
  `intrusive,dos,fuzz,brute,sqli,xss` y limita *rate*/concurrencia.
- **ZAP** (`zap-cli`): sólo baseline/pasivo; el *active scan* queda manual.
- **graphw00f** (`graphw00f`): *fingerprint* del motor GraphQL + detección de
  endpoint. Reconocimiento pasivo; emite el motor identificado y su *attack
  surface matrix* (OWASP API9).
- **jwt_tool** (`jwt_tool`): decodificación/análisis estructural **local** del
  Bearer del objetivo (alg, claims, expiración). **Nunca** se le pasan
  `-t/-M/-X/-S/-T/-I/-C`: no envía peticiones ni forja/ataca tokens.
- **SARIF/JSON importer**: incorpora hallazgos de otros escáneres.

> **Autolocalización de graphw00f/jwt_tool.** Si este paquete vive en
> `…/API-Audit/api-sec-auditor`, los runners localizan `…/API-Audit/graphw00f` y
> `…/API-Audit/jwt_tool` y usan el `.venv` de cada uno automáticamente. Si están en
> otra ruta, indícalo con `script`/`python` en el config (o las variables de
> entorno `APISECAUDITOR_GRAPHW00F` / `APISECAUDITOR_JWT_TOOL`). jwt_tool requiere
> un `~/.jwt_tool/jwtconf.ini` válido: el runner lo **siembra** si falta o está
> corrupto (evita el fallo de `createConfig()` en Python ≥ 3.12).

## Pruebas

```powershell
python -m pytest -q
```

Cubren: redacción de secretos, parsers (Nuclei JSONL, SARIF, JSON genérico,
Postman, graphw00f, jwt_tool), siembra del `jwtconf.ini`, `subprocess` seguro
(mock), gate de alcance, checks con cliente simulado y generación/escape del
HTML y del informe Markdown.

## Estructura

```
apisecauditor/
  cli.py            # orquestación, argparse, carga de config, gate de alcance
  models.py         # dataclasses tipadas (Target, Finding, AuditSummary, ...)
  redact.py         # redacción de secretos
  scope.py          # allowlist de hosts
  http_client.py    # cliente HTTP defensivo (httpx/requests)
  checks/           # availability, headers_cors_tls, auth, surface, api_posture
  runners/          # base + postman + externos (schemathesis/nuclei/zap)
                    #   + api_tools (graphw00f, jwt_tool) + SARIF
  reporter.py       # reporte HTML autocontenido + informe formal Markdown
tests/              # pytest
config.example.yaml
```
