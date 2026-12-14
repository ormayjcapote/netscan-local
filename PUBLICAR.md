# Guía rápida para publicar NetScan Local v2.0

Todo el proyecto ya está preparado con `LICENSE` (MIT), `.gitignore`, `pyproject.toml`, pruebas unitarias, generación automática de `SHA256SUMS.txt`, workflows de GitHub Actions y la web en `docs/index.html`.

---

## 1. Publicar en GitHub + Release automático (Recomendado)

1. Crea un repositorio público nuevo en [github.com/new](https://github.com/new) llamado **`netscan-local`** (sin inicializar con README ni LICENSE, porque ya los tienes).
2. Abre una terminal en la carpeta del proyecto y ejecuta (reemplaza `TU_USUARIO` por tu usuario de GitHub):

```bash
git init -b main
git add .
git commit -m "Release NetScan Local v2.0.0"
git remote add origin https://github.com/TU_USUARIO/netscan-local.git
git push -u origin main
```

3. Publica la versión **`v2.0.0`** creando una etiqueta (tag). GitHub Actions ejecutará los tests, compilará `NetScan_Local_Universal.zip` + `SHA256SUMS.txt` y creará el **GitHub Release** automáticamente:

```bash
git tag v2.0.0
git push origin v2.0.0
```

> Si tu usuario de GitHub no es `ormayjimenez`, actualiza las URLs en `pyproject.toml` y `DEFAULT_OWNER` en `docs/index.html` antes de hacer commit.

---

## 2. Activar tu página web gratis (GitHub Pages)

1. En tu repositorio de GitHub, ve a **Settings → Pages**.
2. En **Build and deployment → Source**, elige **Deploy from a branch**.
3. Selecciona la rama **`main`** y la carpeta **`/docs`**, y pulsa **Save**.
4. En 1–2 minutos tu web quedará activa en `https://TU_USUARIO.github.io/netscan-local/` con botón de descarga directa al último Release y botón de donación PayPal.

---

## 3. Publicar también en PyPI (opcional, para `pip` / `pipx`)

Permite que cualquier usuario instale la app con `pip install netscan-local` o `pipx run netscan-local`:

```bash
python3 -m pip install --upgrade build twine
python3 -m build
python3 -m twine upload dist/netscan_local-2.0.0*
```

*(Requiere una cuenta gratuita en [pypi.org](https://pypi.org/) y un API token.)*

---

## 4. Publicar en itch.io (opcional, ideal para usuarios no técnicos)

1. Crea una cuenta gratuita en [itch.io](https://itch.io/) → **Dashboard → Create new project**.
2. Sube el archivo `dist/NetScan_Local_Universal.zip` (generado con `python3 build_release.py`).
3. En **Pricing**, selecciona **$0 or donate** y conecta tu cuenta de PayPal (`ormayjcapote@gmail.com`).
4. Marca las plataformas **Windows**, **macOS** y **Linux**, añade un par de capturas de la app y publica.

---

## Cómo sacar futuras versiones (ej. v2.1.0)

1. Actualiza `__version__` en `netscan_local.py`, `version` en `pyproject.toml` y `CFBundleShortVersionString` en `macOS/NetScan Local.app/Contents/Info.plist`.
2. Ejecuta localmente `python3 build_release.py` para verificar tests y sincronizar la app de macOS.
3. Haz `git commit`, `git push`, `git tag v2.1.0` y `git push origin v2.1.0`.
