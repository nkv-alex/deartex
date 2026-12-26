# SEO, privacidad y alcance

Esta guía describe controles técnicos, no asesoramiento legal ni una garantía de que un
despliegue cumpla la ley, las directrices de buscadores o los términos de un proveedor.
El operador es responsable de evaluar su caso, informar a los usuarios y obtener las
autorizaciones necesarias.

## Contenido para buscadores

Entregar HTML diferente según detección puede considerarse cloaking y entrar en conflicto
con las políticas de Google o Bing. Para reducir el riesgo:

- Mantén `seo.enabled: true`; el bypass requiere coincidencia entre una familia de
  User-Agent y rangos CIDR publicados, no solo confiar en el User-Agent.
- Activa `seo.verifyDns: true` en producción si el entorno permite consultas DNS. El
  middleware exige PTR en un sufijo aprobado y confirmación directa de que el hostname
  vuelve a resolver a la IP cliente. Las respuestas tienen timeout y caché; los fallos
  de DNS no verifican al crawler.
- `seo.extraCidrs` permite rangos administrados por el operador y acepta esas IPs sin
  una familia de User-Agent. Añádelos solo desde una fuente verificada. `extraDomains`
  amplía sufijos para la verificación DNS.
- Con `seo.strictEquivalence: true`, la respuesta del tier `serve` no se transforma.
  Los crawlers verificados continúan al handler de la aplicación sin detección,
  desafíos, cookies ni cabeceras deartex. Una petición clasificada como decoy puede
  seguir recibiendo contenido señuelo; por eso estos controles no garantizan por sí
  solos conformidad SEO.
- Revisa periódicamente la instantánea de CIDR incluida y purga cachés tras actualizarla.

## RGPD y señales del navegador

Una señal individual puede ser dato personal o formar parte de fingerprinting según el
contexto. Minimizarla no reemplaza una evaluación jurídica:

- `privacy.minimizeFingerprinting: true` reduce la sonda a `webdriver`, cantidad de
  idiomas, movimiento del puntero, tiempo en página y errores de script. Señales como
  WebGL, plugins, pantalla, timezone, plataforma y hardware no se leen en este modo.
- `privacy.requireConsent: true` impide servir la sonda y el reto hasta que exista la
  cookie `deartex_consent=granted`; configura el endpoint `POST /__deartex/consent` con
  un mecanismo de elección explícita y una política de retención adecuada. Deartex no
  presenta interfaz de consentimiento ni valida si el consentimiento es libre, informado
  o la base legal apropiada.
- El endpoint acepta JSON del mismo origen con `{ "consent": true }` para conceder y
  `{ "consent": false }` para revocar. La cookie es `HttpOnly`, `SameSite=Strict` y
  expira según `privacy.consentTtlMs`.
- `Sec-GPC: 1` y `DNT: 1` suprimen sonda, fingerprinting y desafíos PoW aunque haya una
  cookie de consentimiento. El endpoint de beacon también rechaza señales en ese caso.
- `Save-Data: on`, `Sec-CH-UA-Mobile: ?1` y User-Agents móviles reducen el trabajo PoW.
  El cliente abandona el cálculo al superar `challenge.maxPowBudgetMs` y vuelve a cargar
  la página tras una espera corta.
- Las aplicaciones deben definir una base legal, transparencia, finalidad, retención y
  atención de derechos. No uses señales para decisiones sensibles ni conserves cuerpos,
  IPs o identificadores más tiempo del necesario.

## Términos de servicio y alcance

Usa deartex solo en dominios que controlas o para los que tienes autorización escrita.
Los payloads de prompt-injection pueden afectar a agentes de terceros y sus proveedores
pueden prohibir la manipulación de sus sistemas:

- En producción habilita `scope.requireAttestation: true` junto con
  `scope.attestOwnership: true`. La segunda opción es una declaración explícita del
  operador, no una comprobación de propiedad.
- Define `scope.allowedHosts` con nombres exactos y, si procede, patrones `*.dominio`.
  Otros hosts pasan intactos (incluidos los endpoints internos de deartex). Revisa
  cuidadosamente proxy y cabecera `Host`.
- Configura `scope.thirdPartyPromptInjection: false` para suprimir instrucciones a
  fetchers de IA reconocidos. Los señuelos y honeypots pueden seguir activos; desactiva
  también `transform.prompt` si no quieres emitir payloads en ningún contexto.
- No dirijas prompt injection hacia servicios, cuentas, modelos o agentes ajenos. Un
  README que limita el uso no sustituye autorización ni controles operativos.

La configuración por defecto mantiene compatibilidad y no exige atestación ni
`allowedHosts`. El software no puede determinar por sí solo quién posee el host: configura
estos controles explícitamente antes de desplegarlo.
