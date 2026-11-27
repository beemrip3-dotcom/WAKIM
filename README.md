# KEYVAULT

Two websites on one server and one database:
- Storefront (customers): SHOP_DOMAIN, port 3000
- Admin back office: ADMIN_DOMAIN, port 3001

## Deploy (VPS with Docker, two domains pointing at the server)
    cp .env.example .env            # fill MASTER_KEY, SHOP_DOMAIN, ADMIN_DOMAIN
    docker compose up -d --build
    docker compose run --rm app node server.js create-admin <username> <password>   # password at least 12 characters

HTTPS certificates are issued automatically by Caddy. Open the admin domain, log in, then:
1. Categories: add categories (optional Discord emoji code).
2. Products and prices: add a product with its first option, then add more options such as 1 hour 100, 6 hours 399, 1 day 699.
   Each option has its own price, sale price and key stock.
3. Add stock: "เพิ่มสต็อก" on an option, one key per line.
4. Customers: create accounts, top up credit, reset passwords.
5. Discord: paste the webhook URL and enable order alerts.

Without Docker: `npm install`, set MASTER_KEY, run `node server.js create-admin ...` then `node server.js`, and put your own HTTPS reverse proxy in front.

## Security built in
argon2id password hashes, per-IP and per-account rate limits, lockout after 5 failures, constant-time login for unknown users, random server-side sessions in HttpOnly SameSite=Strict cookies, CSRF header check, strict CSP, AES-256-GCM encryption for stock keys and the Discord webhook, passwords never shown to admins, atomic purchase transactions.
Credit and prices are whole baht. The database schema is new: do not reuse a shop.db from an earlier draft.
