# Seguridad

Proyecto personal. Si encuentras un problema de seguridad, usa
**Security → Report a vulnerability** (aviso privado) en lugar de abrir un issue público.

## Medidas aplicadas

**Cadena de suministro**
- Acciones de GitHub fijadas por hash de commit, no por etiqueta.
- Dependencias de Python fijadas por versión **y hash** (`pip install --require-hashes`).
- Dependabot propone actualizaciones semanales de acciones y librerías.

**GitHub Actions**
- Token sin permisos por defecto (`permissions: {}`). Solo el job que publica tiene `contents: write`, y solo se ejecuta si pasan los tests.
- No se usan disparadores peligrosos (`pull_request_target`) ni se interpola contenido externo en comandos de shell.
- El bot solo commitea `docs/data/news.json`.
- El único secreto (`NVD_API_KEY`, opcional) se pasa por variable de entorno y nunca se imprime.

**Recolector (`scripts/fetch.py`)**
- Solo HTTPS, incluidas las redirecciones. Timeout y tope de 15 MB por respuesta.
- YAML con `safe_load`. Los enlaces que no son `http(s)` (`javascript:`, `data:`…) se descartan.
- Si una fuente falla o es maliciosa, las demás siguen funcionando.

**App (`docs/`)**
- CSP estricta: `default-src 'self'`, sin scripts inline ni de terceros.
- El contenido de los feeds se inserta siempre como texto (`textContent`), nunca como HTML.
- Los enlaces se validan (`http/https`) y se abren con `rel="noopener noreferrer"`; la app no envía referrer.
- No hay analítica, cookies ni llamadas a terceros. Tus keywords y lo que has leído se quedan en el `localStorage` del móvil.
