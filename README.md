# STAFF LGL — Panel Equipo Legalteam

Panel de staff (REAL RP · Legales) desplegado en Vercel.

## Archivos

- `index.html` — login + shell de la app (sin botón Registrarme)
- `app.js` — frontend (Directiva en el organigrama)
- `style.css` — estilos
- `api/index.js` — API serverless (Neon + auth)
- `package.json` / `vercel.json` — config de deploy

## Variables de entorno (Vercel)

- `DATABASE_URL` — Neon Postgres
- `SECRET` — firma de tokens
- `VIEW_PASS` — contraseña usuario fijo `LegalTeam` (rol ver)
- `ADMIN_PASS` — contraseña usuario fijo `AdminReal` (rol admin). Recomendado: `RealTop1`

## Deploy

Conectado a Vercel: cada push a `main` despliega producción.
