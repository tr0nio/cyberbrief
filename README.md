# CyberBrief

Boletín personal de noticias de ciberseguridad (España + global + vulnerabilidades),
instalable en Android como app (PWA). Sin servidores ni suscripciones: GitHub hace todo gratis.

## Cómo funciona

```
 cada 30 min                                     cuando abres la app
┌─────────────────┐   news.json   ┌─────────────┐   lee news.json   ┌──────────┐
│ GitHub Actions  │ ────commit──▶ │ GitHub Pages│ ◀──────────────── │ Tu móvil │
│ scripts/fetch.py│               │   docs/     │                   │  (PWA)   │
└─────────────────┘               └─────────────┘                   └──────────┘
```

- **`sources.yaml`**: lista de fuentes. Aquí añades, quitas o desactivas fuentes, y editas las palabras de "urgente".
- **`scripts/fetch.py`**: descarga las fuentes, las unifica, quita duplicados, marca urgencia y escribe `docs/data/news.json`.
- **`docs/`**: la app (HTML + JS + CSS). Tus keywords, leídas y filtros se guardan **solo en tu móvil**, no en el repo.
- **`tests/`**: pruebas sin red. Se ejecutan antes de cada actualización, así que si se rompe el script, no se publica basura.

### ¿Por qué esta arquitectura?
- **Sin backend propio**: no hay servidor que mantener, parchear ni pagar.
- **El JSON se commitea en el repo** (en lugar de desplegarlo aparte) por dos razones: el script necesita el histórico anterior para conservar noticias 14 días, y GitHub **desactiva los cron de repos públicos sin actividad en 60 días**. Los commits del bot mantienen el repo "vivo".
- **Repo público**: GitHub Pages y Actions son gratis e ilimitados en repos públicos. Solo contiene noticias públicas; nada personal.
- **El contenido de los feeds nunca se inserta como HTML**, y hay una CSP estricta (`default-src 'self'`): un feed comprometido no puede ejecutar JS en tu móvil.

## Puesta en marcha (una vez)

1. Sube este proyecto a un repo **público** de GitHub (p. ej. `cyberbrief`).
2. **Actions** → *Actualizar noticias* → **Run workflow**. Espera ~1 min a que salga en verde.
   (No hace falta dar permisos de escritura globales: el workflow los pide solo para el job que publica.)
3. **Settings → Pages** → Source: *Deploy from a branch* → Branch: `main`, carpeta `/docs` → Save.
4. Al minuto tendrás la app en `https://TU_USUARIO.github.io/cyberbrief/`.
5. En el móvil: ábrela en Chrome → menú ⋮ → **Añadir a pantalla de inicio / Instalar app**.

### Ajustes de seguridad del repo (una vez, 5 min)
- **Settings → Actions → General**
  - *Workflow permissions*: **Read repository contents** (el valor por defecto; déjalo así).
  - Desmarca *Allow GitHub Actions to create and approve pull requests*.
  - *Fork pull request workflows*: **Require approval for all external contributors**.
- **Settings → Advanced Security** (o *Code security*): activa **Private vulnerability reporting**, **Dependabot alerts**, **Dependabot security updates**, **Secret scanning + Push protection** y **CodeQL → Default setup**.
- **Settings → Rules → Rulesets → New branch ruleset** sobre `main`: activa *Restrict deletions* y *Block force pushes*. No actives "Require pull request": bloquearía al bot que publica las noticias.
- Activa **2FA** en tu cuenta de GitHub si no lo tienes.

### Opcional: API key de NVD
Sin key, NVD funciona pero con poca cuota (puede fallar a veces). Pide una gratis en
https://nvd.nist.gov/developers/request-an-api-key y guárdala en
**Settings → Secrets and variables → Actions → New repository secret** con el nombre `NVD_API_KEY`.

## Uso diario
- **Pestañas**: Todo / Urgente / España / Global / Vulns / Avisos.
- **⚙ Ajustes**: tus keywords (fortinet, f5, ddos…) y qué fuentes ver.
- **Mis keywords**: muestra solo lo que coincide con tus keywords.
- **Punto azul**: nuevo desde tu última visita. Al abrir un enlace, la noticia se marca como leída.
- Pie de página: estado de cada fuente; si una falla aparece en rojo.

## Mantenimiento
- Si una fuente aparece en rojo varios días, probablemente cambió su URL: corrígela o pon `enabled: false` en `sources.yaml`.
- Probar en local: `pip install -r requirements.txt && python -m pytest tests/ && python scripts/fetch.py`
- Si cambias `app.js`, `app.css` o `index.html`, sube `VERSION` en `docs/sw.js` para que el móvil descargue la versión nueva.
