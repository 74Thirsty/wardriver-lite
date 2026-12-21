# Wardriver Lite licensing and hidden administration

## Client implementation

The desktop client provides a concealed `*#HIDDEN MENU` keyboard sequence,
a local administrator-password gate, and product-key activation UI. The local
password is stored as a PBKDF2-HMAC-SHA256 verifier (600,000 iterations) with a
random salt. The state file is created with owner-only permissions. Five failed
attempts trigger a five-minute lockout.

Product keys are **not** generated or validated locally. The client requires
`WARDRIVER_LICENSE_API` to point to an HTTPS licensing service and posts to
`/v1/licenses/activate`. If the service is missing or unavailable, activation
fails closed. No shared signing secret or master product key is embedded in the
application.

## Licensing service contract (to implement/deploy separately)

Request:

```json
{
  "product_key": "USER-ENTERED-KEY",
  "installation_id": "random-installation-identifier",
  "app_version": "0.0.11"
}
```

Successful response:

```json
{
  "status": "active",
  "tier": "Professional",
  "features": ["network-diagnostics", "reports"],
  "expires_at": "2027-12-31T23:59:59Z",
  "license_token": "opaque-server-issued-token"
}
```

The service must hash product keys at rest, generate keys with cryptographically
secure randomness, store only a verifier (not plaintext keys), enforce activation
limits and expiry/revocation, rate-limit attempts, and authenticate administrative
key-generation/revocation endpoints. Never expose the admin API to the desktop
client. A future signed-entitlement design should use asymmetric signatures with
the private signing key held only by the server and a pinned public key in the
client.

## Integration

The existing Tkinter widget should call:

```python
from wardriver_lite_access import install_hidden_menu
install_hidden_menu(root)
```

Call this once after creating the Tk root. Do not bind the trigger to shell
commands or execute arbitrary code from the hidden menu.

## Current limits

- This repository does not contain a licensing server. Product-key generation,
  revocation, customer/device management, and server-side entitlement enforcement
  remain deployment work.
- Existing feature code must consult validated entitlements before exposing paid
  functionality; the UI alone is not an authorization boundary.
- Do not store product keys or administrator passwords in logs, reports, or config.
