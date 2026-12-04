# Release manifest

Servers fetch `manifest.json` daily (with `If-None-Match`) and only download the ruleset when `sha256` differs from the local copy.

```json
{
  "version": "2026.12.05-1",
  "released": "2026-12-05T04:10:00Z",
  "file": "wordpress.conf",
  "url": "https://virtual-patching.openpanel.com/wordpress.conf",
  "sha256": "9f2c...",
  "size": 412345,
  "sig": "<base64 ed25519 signature of the file>",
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
| `sig` | ed25519 signature of the ruleset file; the public key ships with the client, a file with a missing or wrong signature is never installed |
| `changes` | rules added or changed in this release; `mode` is `deny` (blocking) or `detect` (log only) |
| `revoked` | releases that must not stay installed; a server running one of them rolls back to its previous copy |

## Client steps

1. fetch the manifest, stop if `sha256` matches the installed file
2. download the file, check `sha256` and `sig`
3. keep the current file as the previous copy, install the new one
4. validate the web server config, reload, check the server still answers as before
5. on any failure restore the previous copy and reload
