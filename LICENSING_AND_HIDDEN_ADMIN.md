# Wardriver Lite Access and Licensing Integration

## Concealed administrator access

- The exact, case-sensitive activation phrase is `freewifi` (all lowercase).
- The phrase is handled locally by the desktop GUI.
- The administrator interface is protected by a separately configured administrator password.
- Password verifiers use PBKDF2-HMAC-SHA256 with a random salt; the local state directory and file are restricted to the current user.
- Five failed password attempts trigger a temporary lockout.
- The phrase is a convenience trigger, not a security boundary. The administrator password is the authentication control.
- Do not change the activation phrase or invent additional hidden-menu behavior without an explicit product decision.

## Existing licensing service

Wardriver Lite uses the existing **Universal Licensing Server** in the separate `74Thirsty/licensingServer` repository. This project must not ship or deploy a second licensing backend.

The desktop client uses the service's existing API:

- `POST /v1/activate`
- `POST /v1/validate`

Both requests include:

- `product_id`: the Wardriver Lite product record ID created in the Universal Licensing Server.
- `license_key`: the product key entered by the customer.
- `device_fingerprint`: a stable, random installation identifier generated locally.
- `app_version`: the client version.

Activation succeeds only when the service returns `valid: true` and `status: "active"`. The client stores the key in its owner-only local state file so it can validate the same device later. The key is not written to logs or reports.

## Client configuration

Set these environment variables before launching the app:

- `WARDRIVER_LICENSE_API`: HTTPS base URL of the deployed Universal Licensing Server (for example, `https://license.stratagemfinance.tech` once deployment and TLS are verified).
- `WARDRIVER_LICENSE_PRODUCT_ID`: the Wardriver Lite product ID created on that server.

The client fails closed when either value is missing or the API is not HTTPS. The server's admin bearer token and device salt must never be embedded in the desktop application.

## Current boundaries

- Product creation, key issuance, device limits, expiry, revocation, and entitlement policy remain server responsibilities.
- The client currently caches the last successful validation result. Feature-level enforcement must be added at each paid capability boundary; hiding a button is not authorization.
- Offline token verification is not yet implemented in this desktop client.
- The licensing server has not been confirmed deployed or production-secure in this work.
- Do not create a duplicate license server in this repository.
