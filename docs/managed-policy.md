# Enterprise Managed Configuration

Administrators on managed Chrome, Edge, and desktop Firefox browsers can push **Zentri.me Verify** (`kyverify`) policy through `storage.managed`. Server pages cannot modify or clear managed policy.

## Policy keys

All keys match `manifests/managed_schema.json` and spec §5:

| Key | Type | Meaning |
| --- | --- | --- |
| `origins` | Array of `{origin, app, channel?}` (or `{origin: app}`) | Enrols the Enterprise install's HTTPS origins (`kydrive-web`, `kypost-web`, `kymessages-web`, `kynotes-web`). |
| `require_verified` | Boolean | Refuses key operations for any tab that is not verified. |
| `require_unlock_passphrase` | Boolean | Requires an unlock passphrase for extension key storage. |
| `steward_fingerprint` | String | Managed Enterprise Key Steward fingerprint pin (`<alg>:<64-hex>`). |
| `report_endpoint` | String (HTTPS URL) | Enterprise admin endpoint that receives local mismatch records automatically. Non-HTTPS URLs are rejected. |
| `zentri_reports` | `"off"` | Removes the opt-in "Send to Zentri.me security" prompt and settings option. Managed policy can never force reports to Zentri.me on; any value other than `"off"` is ignored. |

## Example policy JSON

```json
{
  "origins": [
    {"origin": "https://drive.corp.example", "app": "kydrive-web", "channel": "stable"},
    {"origin": "https://mail.corp.example", "app": "kypost-web", "channel": "stable"}
  ],
  "require_verified": true,
  "require_unlock_passphrase": true,
  "steward_fingerprint": "mldsa65+ed25519:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "report_endpoint": "https://secops.corp.example/api/kyverify-reports",
  "zentri_reports": "off"
}
```

## Platform notes

- **Chrome / Edge:** Deploy with `ExtensionSettings` (`installation_mode: "force_installed"`, `toolbar_pin: "force_pinned"`) and the `3rdparty/extensions/<extension-id>/policy` dictionary validated against `managed_schema.json`.
- **Desktop Firefox:** Deploy with `ExtensionSettings` (`installation_mode: "force_installed"`) and a `3rdparty` policy block for extension ID `kyverify@busnes.app`. Firefox for Android is never supported.

## Host permissions for managed origins

Browser enterprise policies cannot silently grant `optional_host_permissions` for custom self-hosted domains:

- On **Chrome and Edge**, `ExtensionSettings.runtime_allowed_hosts` only overrides `runtime_blocked_hosts` and does not grant optional host permissions.
- On **desktop Firefox**, `ExtensionSettings` (`installation_mode: "force_installed"`) automatically grants static `host_permissions` declared in the package, not `optional_host_permissions`.

Without host permission for a managed origin, Zentri.me Verify fails closed and shows the amber `PERM` badge and **"Can't verify: host permission not granted"** (never `"verified"`). Administrators have two supported options:

1. **Standard store-distributed package (one-click user grant):** Push the managed `origins` policy, then instruct users to open their Ky web app (or Zentri.me Verify's Settings page) and click **Grant host permission** once per managed origin, then reload the tab. Zentri.me Verify requests permission strictly for that exact HTTPS origin and activates enforcement immediately after the grant.
2. **Zero-prompt private Enterprise package:** If users must not see a host-permission prompt, rebuild Zentri.me Verify from source with the organization's exact static HTTPS origins added to `host_permissions` in `manifests/base.json`, sign/distribute it through the organization's private store or internal update URL, and deploy it with `installation_mode: "force_installed"`.
