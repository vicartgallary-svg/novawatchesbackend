# NovaWatches Backend

Node.js/Express server for NovaWatches e-commerce with:
- **Paystack payments only** (hosted checkout: card, bank, USSD, mobile money) with signature-verified webhook
- SQLite persistent storage (orders, customers, cart logs, users, password resets)
- Session + bearer-token authentication for shoppers
- Admin dashboard at `/admin` with Orders, Customers, Users, Cart Activity
- Order progress tracking (Placed → Processing → Packed → Shipped → Out for Delivery → Delivered)
- **Welcome email** on signup (email/password + Google)
- **Forgot password / reset password** flow (6-digit OTP + email link)
- **Receipt email** with downloadable HTML receipt when payment is confirmed
- Progress-update email to customer whenever admin changes the order stage

## Local development

```bash
npm install
cp .env.example .env    # then fill in your keys
npm start
```

Server runs on `http://localhost:10000` and the admin panel at `http://localhost:10000/admin`.

## Environment variables

All secrets live in environment variables — **nothing is hardcoded in the code**,
so this repo can be pushed to GitHub without tripping secret-scanning.

Copy `.env.example` to `.env` for local dev, or set the same variables in the
Render Dashboard → Environment section for production.

### Required
| Variable | Description |
|---|---|
| `PAYSTACK_SECRET_KEY` | Paystack **secret** key (server-side, never expose) |
| `PAYSTACK_PUBLIC_KEY` | Paystack **public** key (exposed via `/api/config`) |
| `ADMIN_PASSWORD` | Password for the `/admin` panel |
| `SESSION_SECRET` | Long random string used to sign session cookies |
| `PUBLIC_BASE_URL` | Public URL of this backend — e.g. `https://novawatchesbackend.onrender.com` |

### Paystack optional tuning
| Variable | Description | Default |
|---|---|---|
| `PAYSTACK_CALLBACK_URL` | Where Paystack sends the shopper after checkout | `https://novawatches.xyz/` |
| `PAYSTACK_CURRENCY` | Charge currency (USD, NGN, KES, GHS, ZAR…) | `USD` |

**Webhook (required so orders confirm even if the shopper closes the browser):**
Paystack Dashboard → Settings → API Keys & Webhooks → Webhook URL:
```
https://novawatchesbackend.onrender.com/paystack/webhook
```

Paystack endpoints:
- `POST /api/paystack/initialize` – start a transaction, returns `authorization_url` (signed-in users)
- `GET  /api/paystack/verify/:reference` – verify payment after the browser callback
- `POST /paystack/webhook` – Paystack server-to-server events (HMAC-SHA512 verified)

### Google Sign-In (optional)
| Variable | Description |
|---|---|
| `GOOGLE_CLIENT_ID` | Google OAuth Client ID. If unset, the Google button hides itself automatically. |

### Email (optional, required for welcome/receipt/forgot-password emails)

The server runs fine without SMTP configured — it will just skip sending
emails (logged as `📭 email skipped`). To turn on emails, set:

| Variable | Description | Example |
|---|---|---|
| `SMTP_HOST` | SMTP server host | `smtp.gmail.com` |
| `SMTP_PORT` | SMTP port | `465` |
| `SMTP_SECURE` | `true` for 465, `false` for 587 | `true` |
| `SMTP_USER` | SMTP username | `novawatches@gmail.com` |
| `SMTP_PASS` | SMTP password / **App Password** for Gmail | `xxxx xxxx xxxx xxxx` |
| `MAIL_FROM` | "From" header | `NovaWatches <novawatches@gmail.com>` |
| `SHOP_EMAIL` | Contact email shown in emails | `novawatches@gmail.com` |

#### Getting a Gmail App Password
1. In your Google Account → **Security** → turn on **2-Step Verification**.
2. Then Security → **App passwords** → create one for "Mail" / "Other".
3. Copy the 16-character password (with or without spaces) into `SMTP_PASS`.

## Deploy to Render.com

1. Push the `backend/` folder to a GitHub repo (secrets are safe — they live in `.env`, which is git-ignored).
2. On Render → New → Web Service → connect the repo, pick the `backend` folder as root.
3. Set:
   - **Runtime**: Node
   - **Build command**: `npm install`
   - **Start command**: `npm start`
4. Add a **Disk** → mount path `/var/data`, size 1 GB (persistent SQLite storage).
5. Add env vars from the table above (at minimum the **Required** ones).
6. After first deploy, confirm the service is live at `https://novawatchesbackend.onrender.com`
   and the admin panel is at `https://novawatchesbackend.onrender.com/admin`.
7. Set the Paystack webhook (see above) and update the frontend `app.js` → `BACKEND_URL`.

## Shopper endpoints

**Auth**
- `POST /api/auth/signup` / `POST /api/auth/login` / `POST /api/auth/logout`
- `GET  /api/auth/me`
- `POST /api/auth/forgot-otp` – request a 6-digit code (body: `{email}`)
- `POST /api/auth/reset-otp` – set new password with code (body: `{email, code, password}`)
- `POST /api/auth/forgot` – request a reset **link** (body: `{email}`)
- `GET  /api/auth/reset/verify?token=...` – validate a reset token
- `POST /api/auth/reset` – set new password (body: `{token, password}`)
- `GET  /reset-password` – HTML page shown from the reset-email link
- `POST /api/auth/google` – Google Sign-In (body: `{credential}`)

**Shopper**
- `GET  /api/my-orders` – signed-in user's orders with progress
- `GET  /api/order/:orderId/status` – public order status lookup
- `GET  /api/receipt/:orderId` – printable HTML receipt (PAID orders only)
- `POST /api/cart-log` – log cart activity

**Admin** (all require `/admin` login)
- `GET  /api/admin/stats` / `GET /api/admin/orders` / `GET /api/admin/customers` / `GET /api/admin/users` / `GET /api/admin/carts`
- `POST /api/admin/orders/:id/progress` – update order stage (body: `{progress}`) — also emails the customer
- `POST /api/admin/orders/:id/resend-receipt` – resend the receipt email
- `DELETE /api/admin/orders/:id`
- `GET  /api/admin/email-health` / `POST /api/admin/email-test`

Allowed progress values: `Placed`, `Processing`, `Packed`, `Shipped`, `Out for Delivery`, `Delivered`, `Cancelled`.
