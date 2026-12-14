# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** José Martínez Cascales
- **Repositorio:** https://github.com/jmartinez045-sketch/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu / Linux WSL2 (kernel 6.18.33.2-microsoft-standard-WSL2, x86_64) y Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente | 42 | Inyección SQL por concatenar `nombre_cliente` directamente en la consulta | Parámetro `cliente` de la URL en `servicio.py` (`nombre_cliente`) | `cursor.execute(query)` |
| 2 | notificar_cliente | 21-22-62 | Credenciales escritas en el código fuente (y exposición parcial de la clave en un `print`) | Constantes literales en el código fuente | `NOTIFICATION_API_KEY` / `SMTP_PASSWORD` |
| 3 | cargar_configuracion | 33 | Deserialización YAML insegura al usar `yaml.load(..., Loader=yaml.Loader)` | Archivo YAML leído en `cargar_configuracion(ruta_config)` | `yaml.load(f, Loader=yaml.Loader)` |
| 4 | convertir_a_pdf | 50-51 | Inyección de comandos en la shell mediante `os.system` y concatenación de `nombre_archivo` | Parámetro `archivo` de la URL en `servicio.py` (`nombre_archivo`) | `os.system(comando)` |
| 5 | hash_password_legacy | 57 | Uso de un algoritmo criptográfico débil y sin sal (MD5) para contraseñas | Parámetro `password` en `hash_password_legacy(password)` | `hashlib.md5(password.encode()).hexdigest()` |

Inyección SQL (`buscar_reportes_cliente`): Un atacante podría manipular la consulta SQL para leer, modificar o extraer reportes de auditoría de otros clientes almacenados en la base de datos.

Inyección de comandos (`convertir_a_pdf`): Un nombre de archivo manipulado con caracteres de shell podría ejecutar órdenes arbitrarias del sistema operativo en el servidor donde corre ReportAudit.

YAML inseguro (`cargar_configuracion`): Si el archivo de configuración pudiera ser manipulado, `yaml.Loader` permitiría instanciar objetos arbitrarios y comprometer el proceso del servicio.

Hash MD5 (`hash_password_legacy`): Al ser MD5 un algoritmo débil y rápido de crackear (y sin sal), las contraseñas o hashes generados podrían recuperarse mediante fuerza bruta o tablas precalculadas.

Credenciales en código / log (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`): Cualquiera con acceso al repositorio o a los registros del servicio podría obtener las credenciales y suplantar el envío de notificaciones o correos de clientes.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✓ | ✓ | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |

**Conclusión de la matriz** (Parte K): Ninguna herramienta por sí sola detectó el 100 % de los hallazgos (`H1`–`H6`) con el mismo alcance y conjunto de reglas. Depender de una única herramienta deja puntos ciegos, por lo que es necesario combinar revisión manual con distintas herramientas de SAST, SCA y análisis de secretos.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | `flask==3.0.0`, `pyyaml==6.0.3` |
| Componentes Python en el SBOM | 84 con PURL `pkg:pypi/...` (dentro de 268 componentes totales en `sbom.cdx.json`) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | Archivos y metadatos del directorio escaneado, incluyendo entradas `type: "file"` de paquetes instalados en el entorno `venv` (como `METADATA`, `top_level.txt` o `RECORD`) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX, versión 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| `werkzeug` | `3.0.1` | Transitiva (`# via flask`) | `GHSA-2g68-c3qc-8985` | high | `3.0.3` | No en `app/reporte_auditoria.py`, ya que entra como dependencia transitiva de `flask` y en ese módulo no se invoca directamente su funcionalidad web | Actualizar las dependencias en `requirements.in` / `requirements.txt` |

**Comparación con Dependabot** (Parte H): Dependabot (13 alertas) y Trivy sobre `requirements.txt` (13 vulnerabilidades) coinciden en el número total de fallos sobre las dependencias del manifiesto, mientras que Grype sobre el SBOM (40 hallazgos) reporta más coincidencias porque analiza todo el directorio y el entorno `venv`.

**Documento VEX:** [docs/evidencias/reportaudit.openvex.json](evidencias/reportaudit.openvex.json) — `werkzeug` 3.0.1 figura como dependencia transitiva de `flask` y no se utiliza directamente su funcionalidad web en `app/reporte_auditoria.py`, por lo que se declara `not_affected` (`vulnerable_code_not_in_execute_path`).

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 4 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 4 | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 2 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 40 | 40 |
| Alertas abiertas de Dependabot | 13 | 13 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En Windows conviven el navegador, VS Code y las descargas; en Ubuntu (WSL2) viven los proyectos, Python/`venv`, Git y las herramientas CLI; y en GitHub viven el repositorio remoto, los PR, Actions, secretos, Dependabot y CodeQL. Usamos Ubuntu porque las herramientas de seguridad y los runners de GitHub Actions son Linux, manteniendo exactamente el mismo entorno.
2. Una dependencia directa es la que se pide explícitamente en `requirements.in` (`flask==3.0.0`, `pyyaml==6.0.3`), mientras que una transitiva es la que llega arrastrada por otra librería en `requirements.txt` (`# via`), como `werkzeug==3.0.1` o `jinja2==3.1.2` (`# via flask`) visibles en `sbom.cdx.json`.
3. El *source* es el punto donde entra un dato externo no confiable y el *sink* es la operación sensible donde ese dato puede causar daño; por ejemplo, el parámetro recibido en `servicio.py` que llega hasta `cursor.execute` en `buscar_reportes_cliente` o hasta la ejecución de comandos en `convertir_a_pdf`.
4. La comilla simple rompe la cadena SQL cerrada entre comillas, alterando la sintaxis de la consulta y demostrando que la entrada del usuario se concatenaba directamente sin parametrizar, lo que abre la puerta a una inyección SQL.
5. El hook de Semgrep corre en local antes del commit y frena el fallo al instante en la máquina del desarrollador, mientras que SonarQube Cloud y CodeQL analizan en el flujo de PR/repositorio con otras reglas y análisis más profundos. El hook solo no basta porque puede saltarse (`--no-verify`) y no cubre el análisis remoto ni las dependencias.
6. No es un error de las herramientas, sino el resultado de que cada una evalúa reglas, lenguajes o contextos distintos; como muestra la matriz, ninguna cubrió `H1`–`H6` al completo por sí sola y Trivy sobre `requirements.txt` analiza dependencias, no fallos lógicos del código.
7. Son ámbitos distintos: el PR de código corrige `app/reporte_auditoria.py` (SAST) pero no actualiza versiones de paquetes en `requirements.txt` (SCA/Dependabot), y el PR de dependencias actualiza librerías pero no reescribe por sí solo la lógica del código que señala CodeQL.
8. Borrar una clave del código o de un `print` quita el texto visible del archivo actual, pero no invalida una credencial ya filtrada ni evita que siga en el historial de Git; corregir de verdad implica moverla a variables de entorno o un gestor de secretos, rotar/revocar la credencial comprometida y evitar que vuelva a entrar.
9. Ignorar en silencio oculta el aviso sin explicar el motivo, mientras que un documento VEX (`docs/evidencias/reportaudit.openvex.json`) declara formalmente el estado (`not_affected`) y justifica con evidencia técnica por qué `werkzeug` 3.0.1 (`GHSA-2g68-c3qc-8985`) no es explotable directamente en `app/reporte_auditoria.py`.
10. Un instalador que verifica versión y checksum comprueba que el binario descargado coincide con la suma esperada en el momento de la descarga, pero no garantiza a ciegas la seguridad de todo el ecosistema o etiquetas/repositorios si la cadena de suministro o las credenciales de publicación se ven comprometidas (como ocurrió en el caso Trivy de 2026); por eso importa fijar versión, verificar integridad y limitar permisos.
11. El código actual queda limpio tras eliminar los secretos del archivo, pero el historial de Git conserva los commits anteriores donde aparecían las claves; el riesgo solo se cierra de verdad rotando/revocando las credenciales expuestas y aplicando controles de detección en el repositorio.
12. Exigir un check estricto de `pip-audit` desde la Parte G bloquearía el trabajo desde el principio por la deuda heredada; el enfoque de *ratchet* consiste en subir el listón progresivamente, impidiendo que entren nuevos fallos en cada Pull Request y endureciendo puertas a medida que se corrige lo existente.
13. Una alerta de Dependabot notifica vulnerabilidades conocidas en dependencias dentro de GitHub, mientras que el check obligatorio `SCA - pip-audit` en CI actúa como una puerta automática en cada Pull Request que puede bloquear la fusión si detecta paquetes vulnerables.
14. `gh attestation verify` demuestra criptográficamente la procedencia del artefacto (que fue generado por el workflow y repositorio oficiales de GitHub), mientras que `SHA256SUMS` solo verifica la integridad de los bytes frente a un fichero de hashes que también podría alterarse si no está firmado; sin embargo, ninguna de las dos garantiza ausencia de errores lógicos en el código.
15. Un Issue público expone los detalles de una vulnerabilidad antes de que exista parche, facilitando su explotación, mientras que el canal privado permite reportarla y corregirla de forma coordinada; `SECURITY.md` indica qué versiones reciben soporte y cómo comunicar fallos de seguridad de manera responsable.
16. Un `0` en `Maintained` refleja poca actividad reciente de commits/mantenimiento en el repositorio (algo habitual en un proyecto de laboratorio), no necesariamente una vulnerabilidad explotable; enseña a interpretar cada métrica de Scorecard según su definición y contexto en lugar de leerla como una puntuación absoluta.
17. Al comparar el expediente de evidencias con lo planteado inicialmente, ya existen evidencias reales y verificables en el repositorio (el SBOM en CycloneDX, el documento VEX, la bitácora con la matriz de detección, el PR de corrección en rama y los resultados de escaneo), mientras que siguen pendientes aquellas evidencias que aún no se han ejecutado en el flujo completo (como el cierre tras la actualización de dependencias o la atestación de publicación).