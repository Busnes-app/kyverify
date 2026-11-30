# Enterprise Managed Configuration

Administrators on managed Chrome, Edge, and desktop Firefox browsers can push **Zentri Verify** (`kyverify`) policy through `storage.managed`. Server pages cannot modify or clear managed policy.

## Policy keys

All keys match `manifests/managed_schema.json` and spec §5:

| Key | Type | Meaning |
| --- | --- | --- |
| `origins` | Array of `{origin, app, channel?}` (or `{origin: app}`) | Enrols the Enterprise install's HTTPS origins (`kydrive-web`, `kypost-web`, `kymessages-web`, `kynotes-web`). |
| `require_verified` | Boolean | Refuses key operations for any tab that is not verified. |
| `require_unlock_passphrase` | Boolean | Requires an unlock passphrase for extension key storage. |
| `steward_fingerprint` | String | Managed Enterprise Key Steward fingerprint pin (`<alg>:<64-hex>`). |
| `report_endpoint` | String (HTTPS URL) | Enterprise admin endpoint that receives local mismatch records automatically. Non-HTTPS URLs are rejected. |
| `zentri_reports` | `"off"` | Removes the opt-in "Send to Zentri security" prompt and settings option. Managed policy can never force reports to Zentri on; any value other than `"off"` is ignored. |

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
