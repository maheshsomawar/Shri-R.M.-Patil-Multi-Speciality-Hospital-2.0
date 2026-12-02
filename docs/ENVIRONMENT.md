# ENVIRONMENT.md — Configuration & Environment Variables

**Canonical Environment Templates (do not duplicate env files):**
- Local HTTP development: [.env.example](../.env.example)
- VPS / Docker HTTPS production: [.env.production.example](../.env.production.example)

Never commit `.env` to Git (`.gitignore` excludes `.env` and `.env.*` except the two `.example` templates).

## Verified Variables Parsed by `AppConfig` (`server.py`)

| Variable | Local Default | Production Guidance | Purpose |
| :--- | :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | `0.0.0.0` (Docker) or `127.0.0.1` (host) | Bind interface (`docker-compose.yml` sets `HOST=0.0.0.0`) |
| `PORT` | `8080` | `8080` | HTTP listening port |
| `DEBUG` | `false` | **`false`** (required) | Keep disabled in production; `preflight.py` fails if `true` |
| `STRICT_STARTUP` | `false` | **`true`** | Aborts `AppConfig()`/`create_server()` on unsafe production config |
| `SECURE_COOKIES` | `false` | **`true`** | Sets `Secure` attribute on `rmp_session` cookie |
| `TRUST_PROXY` | `false` | **`true`** behind Caddy | Enables `X-Real-IP` parsing for trusted proxy peers |
| `TRUSTED_PROXY_CIDRS` | `127.0.0.1/32,::1/128` | Exact proxy IP/CIDR list | Explicit peer allowlist allowed to supply `X-Real-IP` |
| `SESSION_SECRET` | Ephemeral if unset/placeholder | 64-char random hex secret | Signs `rmp_session` HMAC-SHA256 cookies |
| `PUBLIC_BASE_URL` | `""` (`http://127.0.0.1:8080` in dev template) | `https://shrirmppatilhospital.in` | Canonical origin for `/sitemap.xml` |
| `ALLOWED_ORIGINS` | `http://127.0.0.1:8080,http://localhost:8080` | Strict HTTPS domain(s) only | CORS allowlist (no wildcard `*`) |
| `DB_PATH` | `data/hospital.db` | `/app/data/hospital.db` (Docker) | SQLite WAL file path |
| `MAX_WORKERS` | `64` | `64` | `ThreadPoolExecutor` worker ceiling (`>= 4`) |
| `MAX_CONCURRENT_REQUESTS` | `256` (or `4 * MAX_WORKERS`) | `256`+ | `BoundedSemaphore` overload guard (`503` when full) |
| `RATE_LIMIT_PUBLIC` | `120` | `120` | Public GET/PATCH requests per 60s window per IP |
| `RATE_LIMIT_BOOKING` | `15` | `15` | Appointment booking/check requests per 60s per IP |
| `RATE_LIMIT_LOGIN` | `10` | `10` | Login & OTP reset requests per 60s per IP |
| `RATE_LIMIT_NOTIFY` | `30` | `30` | Staff notification dispatches per 60s window |
| `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` | Test/ephemeral fallback | Live `rzp_live_*` + secrets | Razorpay checkout & HMAC webhook verification |
| `SMS_PROVIDER`, `SMS_GATEWAY_API_KEY`, `SMS_DLT_ENTITY_ID`, `SMS_DLT_TEMPLATE_ID`, `SMS_SENDER_ID` | Optional (`MSG91_*` legacy fallback supported) | Set with registered TRAI DLT IDs | Transactional booking SMS (`RMPHSP`) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` | `""` / `587` | TLS SMTP credentials | Staff password-recovery OTP emails |
| `WHATSAPP_PROVIDER`, `WHATSAPP_API_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_TEMPLATE_NAME`, `WHATSAPP_TEMPLATE_LANG` | `meta`, `""`, `appointment_confirmed_mr_en`, `en` | Live Meta / Interakt credentials | Patient appointment/receipt WhatsApp notifications |
| `ADMIN_PASSWORD`, `DR_ROHAN_PASSWORD`, `DR_RAHUL_PASSWORD`, `DR_MANJUSHA_PASSWORD`, `DR_SNEHAL_PASSWORD`, `RECEPTION_PASSWORD`, `NURSE_PASSWORD`, `BILLING_PASSWORD` | Random 20-byte URL-safe token per boot if empty | Unique 20+ char passwords | First-boot `scrypt` password seed in SQLite `users` |
