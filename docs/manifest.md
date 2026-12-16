# Release manifest

Servers fetch `manifest.json` daily and only download the ruleset when `sha256` differs from the local copy.

```json
{
  "version": "2026.12.05-1",
  "released": "2026-12-05T04:10:00Z",
  "file": "wordpress.conf",
  "url": "https://virtual-patching.openpanel.com/wordpress.conf",
  "sha256": "9f2c...",
  "size": 412345,
  "sig": null,
  "rules": 312,
  "changes": [
    {"cve": "CVE-2026-12345", "type": "plugin", "slug": "contact-form-x", "class": "sqli", "mode": "deny"},
    {"cve": "CVE-2026-12399", "type": "plugin", "slug": "gallery-y", "class": "upload", "mode": "detect"}
  ],
  "revoked": ["2026.12.03-1"]
}
```

| Field | Meaning |
|---|---|
| `version` | `YYYY.MM.DD-N`, increases with every release |
| `sha256`, `size` | of the ruleset file |
| `sig` | reserved for a signature of the ruleset file, not used yet |
| `changes` | rules added or changed in this release; `mode` is `deny` (blocking) or `detect` (log only) |
| `revoked` | reserved for releases that must not stay installed, not used yet |

## Client steps

1. fetch the manifest, stop if `sha256` matches the installed file
2. download the file, check `sha256`, and that it has only `SecRule` lines with IDs `41000000-41099999`
3. install the new file and validate the web server config
4. if the config is not valid put the previous file back, otherwise reload
