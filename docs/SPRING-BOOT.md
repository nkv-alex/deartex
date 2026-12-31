# Spring Boot independiente

`spring-boot/` contiene una implementación **autónoma en Java 17 / Spring Boot 3.4.1** del
contrato de `deartex` ([docs/CONTRACT.md](CONTRACT.md)). No requiere Node.js, npm ni
Express: el motor de detección, el proof-of-work, los transformadores y la sonda/emisión de
scripts de cliente están portados a Java puro, y la integración HTTP se hace con un
`OncePerRequestFilter` de Jakarta Servlet.

El paquete npm (`src/`) y el plugin PHP (`wordpress/deartex/`) permanecen intactos; esta
implementación es alternativa y no depende de ellos en tiempo de ejecución.

## Arquitectura

```text
Cliente ──► DeartexAutoConfiguration → DeartexFilter (OncePerRequestFilter, orden HIGHEST_PRECEDENCE+10)
              ├─ scope.allowedHosts fuera de alcance ──► pass-through (o error)
              ├─ /__deartex/{probe.js,challenge.js,beacon,verify,consent} ──► DeartexCore
              ├─ honeypot (/__deartex/decoy/...) ──► Respond (HTML/JSON señuelo + tarpit)
              ├─ exclusions (methods, paths) ──► pass-through intacto
              └─ DeartexCore.analyzeProfile(RequestProfile, AnalyzeOptions)
                    ├─ allow / database allowlist / SEO verificado ──► serve
                    ├─ challenge ──► Respond.buildChallengeResponse + cookie deartex_vid
                    ├─ decoy ──► tarpit + Respond.buildDecoyResponse
                    └─ serve ──► cadena real + BufferResponseWrapper (HTML → Transformers)
```

| Clase | Responsabilidad | Equivalente Node |
|-------|-----------------|------------------|
| `DeartexProperties` | `@ConfigurationProperties("deartex")`, defaults y validación | `src/config.js` |
| `RequestProfile` | Perfil inmutable de la petición (cabeceras en orden, cookies, body, TLS, handshake) | `src/context.js` |
| `UaAnalysis`, `Privacy`, `Seo`, `Reputation`, `Signals` | Utilidades de análisis y decisión | `src/utils/*`, `src/seo.js`, `src/reputation.js`, `src/signals.js` |
| `WebfetchDetector`, `CurlJsDetector`, `BrowserDetector`, `AiInputDetector`, `HandshakeDetector` | Las 8 features de detección | `src/detectors/*` |
| `PromptInjection`, `HtmlInjection`, `Metadata`, `Transformers` | Inyección HTML, prompt injection y metadatos | `src/transformers/*` |
| `Crypto` | FNV-1a PoW, nonces HMAC, clearance, SHA-256, RNG determinista, canarios | `src/challenge.js`, `src/utils/random.js` |
| `ClientScripts` | Sonda JS y script de reto (collector y solver literales) | `src/client/scripts.js` |
| `Respond` | Respuestas `decoy` (HTML/JSON) y `challenge`, cabeceras y cookies | `src/respond.js` |
| `DeartexCore` | Orquestador y API de análisis/verificación/beacon/consentimiento | `src/core.js` |
| `DeartexFilter` | Pipeline HTTP, endpoints internos, tarpit y reescritura HTML | `src/middleware.js` |
| `DeartexAutoConfiguration` | Registro automático de properties, core y filtro | — |

## Uso

### Auto-configuración (recomendado)

Añade el módulo `spring-boot/` a tu proyecto Spring Boot (o ejecútalo como aplicación
independiente con `mvn spring-boot:run`). El filtro y los beans se registran
automáticamente al estar en el classpath; `deartex.enabled=false` los desactiva.

```properties
deartex.enabled=true
deartex.identify=false
deartex.secret=${DEARTEX_SECRET}
deartex.trust-proxy=false
deartex.identify=true          # solo para depurar: X-Deartex-Tier / Score / Request-Id
deartex.scope.require-attestation=true
deartex.scope.attest-ownership=true
deartex.scope.allowed-hosts=www.example.com,*.www.example.com
deartex.scope.third-party-prompt-injection=false
deartex.seo.verify-dns=true
deartex.seo.strict-equivalence=true
deartex.privacy.require-consent=true
deartex.privacy.respect-gpc=true
```

Si `deartex.scope.require-attestation=true` pero no se declara
`deartex.scope.attest-ownership=true`, `DeartexCore` falla al arrancar. Esta atestación es
una declaración del operador, no una verificación técnica de propiedad.

### API Java directa

```java
DeartexProperties config = DeartexProperties.defaults().withSecret("clave-estable");
DeartexCore core = new DeartexCore(config);
Ctx ctx = core.analyzeProfile(profile);          // RequestProfile.from(req, config, body)
String html = core.transformHtml(originalHtml, ctx);
Map<String, String> headers = core.transformHeaders(ctx);
```

`core.setEventConsumer(Map<String,Object> -> void)` recibe eventos sanitizados sin bodies,
cookies ni tokens. `core.setDatabase(DeartexCore.Database)` conecta una whitelist y una tabla
de reputación persistentes (`isAllowlisted`, `getReputation`, `recordSuspicion`), usando
`core.databaseClientKey(profile)` (HMAC-SHA256 de IP + User-Agent).

## Endpoints internos

Igual que en el paquete Node, se atienden antes que exclusiones/allowlist:

| Ruta | Método | Respuesta |
|------|--------|-----------|
| `/__deartex/probe.js` | GET/HEAD | `application/javascript`, sonda de baja entropía (o minimizada con consentimiento) |
| `/__deartex/challenge.js` | GET/HEAD | `application/javascript`, collector + solver FNV-1a; lee `n` y `d` de su URL |
| `/__deartex/beacon` | POST | `204`; registra señales y marca reputación si detecta automatización |
| `/__deartex/verify` | POST | `200 {ok,...}` + `Set-Cookie: deartex_clearance` si PoW y señales son válidos |
| `/__deartex/consent` | POST | `204` + cookie `deartex_consent` JSON same-origin (no `sec-fetch-site: cross-site`) |
| `/__deartex/decoy/...` | cualquiera | Honeypot: HTML/JSON señuelo + `X-Robots-Tag: noindex, nofollow` |

Las respuestas `challenge`/`decoy` son `no-store` y las HTML llevan `Vary: User-Agent`.

## Propiedades y defaults

Los defaults replican `src/config.js` (umbrales `challenge=35`, `decoy=60`; dificultad PoW
14; `ttlMs=900000`; `saveDataDifficulty=6`; `mobileMaxDifficulty=8`; `maxPowBudgetMs=2500`;
`htmlInjection.level=standard`; `promptInjection.intensity=standard`;
`html/prompt/metadata/probe/applyOnServe=true`; `tarpit.enabled=false`;
`seo.verifyDns=false`; `seo.strictEquivalence=false`; `privacy.requireConsent=false`;
`privacy.minimizeFingerprinting=true`; `scope.thirdPartyPromptInjection=true`).
La configuración usa *relaxed binding* de Spring Boot, por lo que acepta
`deartex.html-injection.level` o `DEARTEX_HTML_INJECTION_LEVEL`.

Si `deartex.secret` está vacío, `DeartexCore` genera un secreto aleatorio por proceso; en
producción y en despliegues multi-instancia **fija un secreto estable** o las cookies de
clearance y los nonces no serán válidos entre réplicas ni tras reiniciar.

## Diferencias respecto al paquete Node

- **TLS local / ClientHello**: Spring Boot / Tomcat no expone el ClientHello crudo ni los
  `SETTINGS` HTTP/2 remotos de forma portable. El detector de handshake usa orden de
  cabeceras, perfiles H2 y JA3/JA4/SETTINGS aportados por un proxy de confianza mediante
  `deartex.detectors.handshake.trust-headers=true` (cabeceras configurables en
  `deartex.detectors.handshake.header-names`), con el mismo truncado y validación.
- **Compresión**: el filtro transforma respuestas HTML sin `Content-Encoding` (o `identity`)
  y hasta `deartex.transform.max-html-bytes` (2 MiB). Si se supera el límite o viene
  comprimida, el cuerpo original pasa intacto. En un proxy inverso, comprime después de
  Deartex o desactiva la compresión para las rutas HTML transformadas.
- **Reputación**: en memoria por proceso (`reputation.max-entries=5000`, `ttl-ms=1800000`),
  con el hook `DeartexCore.Database` opcional para persistencia compartida.
- **Body**: el filtro cachea el cuerpo de peticiones entrantes hasta
  `max(64 KiB, detectors.aiInput.maxScanBytes)` para que detectores y endpoints internos
  puedan leerlo sin consumir el stream de la aplicación.

## Pruebas

```bash
cd spring-boot && mvn -o test
```

Incluye `DeartexCoreTest` (calibración del contrato, PoW/nonces/clearance, GPC/consentimiento,
SEO/alcance, transformaciones, scripts), `DeartexFilterTest` (flujo HTTP completo con
`MockMvc` y auto-configuración) y `ParityTest` (comparación detector a detector contra un
fixture generado por `src/core.js` de Node para 16 perfiles que cubren las 8 features).
