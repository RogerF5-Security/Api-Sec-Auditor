# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.1.0/);
versionado [SemVer](https://semver.org/lang/es/).

## [0.2.1] - 2026-12-08

### Añadido
- **Análisis de políticas de cookies** ampliado en el check `auth`: captura
  **todas** las `Set-Cookie` (antes se perdían cookies al colapsar la cabecera)
  y añade reglas `SameSite=None` con Secure (cross-site, Baja·WARN),
  `SameSite` ausente (Baja·WARN) y cookie de larga duración (Max-Age > ~6 meses,
  Info·WARN, CWE-539), además de las existentes (flags faltantes, `SameSite=None`
  sin Secure). Nuevo campo `HttpProbe.set_cookies`.

### Pruebas
- Suite ampliada a **95 pruebas**.

## [0.2.0] - 2026-12-08

### Añadido
- **Cobertura OWASP API Security Top 10 2023** ampliada en el check `api_posture`:
  - **API3:2023** — detección de datos sensibles en el cuerpo de la respuesta
    (contraseña, `client_secret`, `private_key`, PAN/`card_number`, CVV, SSN,
    nº de cuenta). CWE-213. Excluye `access_token`/`refresh_token` para no marcar
    endpoints de token legítimos.
  - **API7:2023** — indicador de SSRF por parámetro con URL/host como valor
    (`url`, `redirect_uri`, `callback`, `webhook`, valores `https://…`). CWE-918.
    No prueba el sink activamente; se marca "por validar".
- **GUI**: selector de perfiles de checks (Completo / Pasivo SaaS / Solo
  transporte / Solo auth-superficie), exportación de hallazgos a CSV y tema
  claro/oscuro con selección en vivo.
- Detecciones no destructivas añadidas en versiones previas de la rama:
  listado JSON sin paginación (API4), `security.txt` (API9), confusión de
  algoritmo JWT asimétrico (API2), análisis de redirecciones sin seguirlas
  (downgrade / salto fuera de host) y contenido mixto, `X-HTTP-Method-Override`
  y HEAD no autoritativo (API8), introspección GraphQL (API9).
- Tabla de **Cobertura OWASP API Top 10 2023** en el reporte HTML.

### Cambiado
- **Redactor** reforzado: `redact_text`/`redact_obj` enmascaran también PII
  financiera y claves (PAN, CVV, SSN, `private_key`, `secret_key`,
  `account_number`, `routing_number`), de modo que la evidencia del hallazgo
  API3 sale redactada de origen.
- GUI: la cabecera pasa a describir la capacidad de detección (OWASP API Top 10
  2023) en lugar de la etiqueta de método.
- README con la tabla completa de cobertura OWASP API 2023 y el módulo
  `api_posture` documentado.

### Seguridad
- Se mantiene la disciplina no destructiva: solo `GET`/`OPTIONS`/`HEAD`, sin
  payloads, fuzzing ni verbos mutadores; gate de alcance (allowlist), TLS
  verificado por defecto y `subprocess` seguro en los runners.

### Pruebas
- Suite ampliada a **86 pruebas** (pytest).

## [0.1.0] - 2026-12-07

### Añadido
- Versión inicial: checks `availability`, `headers_cors_tls`, `auth`, `surface`;
  runners externos (Postman, Schemathesis, Nuclei, ZAP, SARIF/JSON); reporte
  HTML autocontenido; gate de alcance y redacción de secretos; CLI y GUI.

[0.2.1]: https://github.com/RogerF5-Security/Api-Sec-Auditor/releases/tag/v0.2.1
[0.2.0]: https://github.com/RogerF5-Security/Api-Sec-Auditor/releases/tag/v0.2.0
[0.1.0]: https://github.com/RogerF5-Security/Api-Sec-Auditor/releases/tag/v0.1.0
