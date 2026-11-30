# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** ESCRIBE_AQUÍ_TU_NOMBRE_Y_APELLIDOS
- **Repositorio:** https://github.com/TU-USUARIO/reportaudit-lab
- **Sistema operativo y versión de Python usados:**

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente | 42 | Inyeccion SQL por concatenar nombre_cliente directamente en la consulta | Parametro cliente de la URL en servicio.py (nombre_cliente) | cursor.execute(query) |
| 2 | notificar_cliente | 21-22-62 | Credenciales escritas en el código fuente (y exposición parcial de la clave en un print) | Constantes literales en el código fuente | NOTIFICATION_API_KEY / SMTP_PASSWORD |
| 3 | cargar_configuracion | 33 | Deserialización YAML insegura al usar yaml.load(..., Loader=yaml.Loader) | Archivo YAML leído en cargar_configuracion(ruta_config) | yaml.load(f, Loader=yaml.Loader) |
| 4 | convertir_a_pdf | 50-51 | Inyección de comandos en la shell mediante os.system y concatenación de nombre_archivo | Parametro archivo de la URL en servicio.py (nombre_archivo) | os.system(comando) |
| 5 | hash_password_legacy | 57 | criptográfico débil y sin sal) para contraseñas/datos | Parámetro password en hash_password_legacy(password) | hashlib.md5(password.encode()).hexdigest() |

Inyección SQL (buscar_reportes_cliente): Un atacante podría manipular la consulta SQL para leer, modificar o extraer reportes de auditoría de otros clientes almacenados en la base de datos.

Inyección de comandos (convertir_a_pdf): Un nombre de archivo manipulado con caracteres de shell podría ejecutar órdenes arbitrarias del sistema operativo en el servidor donde corre ReportAudit.

YAML inseguro (cargar_configuracion): Si el archivo de configuración pudiera ser manipulado, yaml.Loader permitiría instanciar objetos arbitrarios y comprometer el proceso del servicio.

Hash MD5 (hash_password_legacy): Al ser MD5 un algoritmo débil y rápido de crackear (y sin sal), las contraseñas o hashes generados podrían recuperarse mediante fuerza bruta o tablas precalculadas.

Credenciales en código / log (NOTIFICATION_API_KEY, SMTP_PASSWORD): Cualquiera con acceso al repositorio o a los registros del servicio podría obtener las credenciales y suplantar el envío de notificaciones o correos de clientes.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ |  |  |  | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ |  |  |  | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ |  |  |  | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ | ✗ |  |  |  | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ |  |  |  |  |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ | ✗ |  |  |  |  | 

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) |  |
| Componentes Python en el SBOM |  |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen |  |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) |  |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
|  |  |  |  |  |  |  |  |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

**Documento VEX:** copia `plantillas/reportaudit.openvex.json` a
`docs/evidencias/`, rellénalo, enlázalo aquí y resume en una frase la
justificación.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` |  |  |
| Alertas abiertas de CodeQL (Security → Code scanning) |  |  |
| Vulnerabilidades en SonarQube Cloud (rama main) |  |  |
| Security Hotspots por revisar en SonarQube Cloud |  |  |
| Vulnerabilidades de Grype sobre el SBOM |  |  |
| Alertas abiertas de Dependabot |  |  |

---

## Preguntas de comprobación (Sección 7 de la guía)

1.
2.
3.
4.
5.
6.
7.
8.
9.
10.
11.
12.
