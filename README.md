# AI Virtual Patching for WordPress

AI-generated WAF rules that block exploitation of known vulnerabilities in WordPress core, plugins and themes, until the site is updated.

Live site and vulnerability database: **https://virtual-patching.openpanel.com**

The ruleset is built by an automated pipeline, **hourly**, from public data only. For each CVE, AI writes the rule and a separate AI step verifies it before and after — confirming the rule actually stops the exploit and does not break normal use:

1. new CVEs from the [CVE List](https://github.com/CVEProject/cvelistV5) for WordPress core, plugins and themes — the **daily feed is the priority**, followed by a backlog of the plugins and themes actually in use on OpenPanel sites,
2. the code change that fixed the vulnerability (wordpress.org SVN / Trac changesets),
3. a check that the generic [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) does **not** already block the attack — if it does, no rule is written, so the ruleset only covers what CRS misses,
4. AI writes a rule for that specific change,
5. the rule is tested against the **vulnerable** and the **fixed** version of the plugin in a disposable WordPress install (with the real OWASP CRS loaded), and AI verifies the result:
   - the attack must reach the vulnerable code **before** the rule (proven, e.g. a time-based payload that measurably runs, or a marker in the response),
   - the attack must be blocked **after** the rule is loaded,
   - normal use of the plugin must still pass.

Logic or state flaws where the malicious request is indistinguishable from a legitimate one cannot be virtually patched at the HTTP layer; these are marked *not applicable* rather than given a rule.

Only free plugins and themes from wordpress.org are covered, because the fix has to be verifiable.

Every CVE the pipeline looks at is tracked on the site in one of four lists — **published** (a rule shipped), **in testing** (queued), **awaiting a fix** (no upstream fix yet), or **already blocked by OWASP CRS** — each with its own detail page.

## Files

| Path | What |
|---|---|
| `rules/wordpress.conf` | the ruleset |
| `data/status.json` | machine-readable state of every tracked CVE (what feeds the site) |
| `evidence/<CVE>.json` | per-CVE record of what was done and how it was verified (env versions, request shape, history) — updated when a false-positive report leads to a change |
| `docs/manifest.md` | format of the release manifest that servers use to check for updates |

## Usage

### OpenPanel

From OpenPanel 2.0.36 the rules are built in as the **OpenPanel Rule Set** and are on by default for domains with the WordPress app profile in the Web Firewall. Manage them in OpenAdmin > Security > Web firewall or with `opencli waf ruleset`. Servers check for a new release once a day, verify its SHA-256 checksum, validate the web server config and keep the previous rules if anything fails.

### Caddy + Coraza

Include the ruleset after `crs-setup.conf` and **before** the CRS rules, so a matching request is blocked by the specific rule (with the CVE in the log) instead of the generic anomaly score:

```
coraza_waf {
    directives `
        Include /path/to/coreruleset/crs-setup.conf
        Include /path/to/virtual-patching/rules/wordpress.conf
        Include /path/to/coreruleset/rules/*.conf
        SecRuleEngine On
    `
}
```

### ModSecurity

The rules use ModSecurity v2 syntax and RE2-compatible regular expressions, so they generally work with ModSecurity v2 and v3 too. They are only tested on Coraza.

## Rules

- IDs `41000000-41099999`
- every rule is tagged `virtual-patching` and with its CVE, e.g. `CVE-2026-12345`, so a single patch can be turned off with `SecRuleRemoveByTag CVE-2026-12345`
- blocking rules use an explicit `deny,status:403` and do not depend on the CRS anomaly score
- a rule whose effect could not be proven on the vulnerable version is shipped in detection mode (`pass,log`) until it is

## False positives

Open an issue with the rule ID, the request (method, path, parameter names) and the plugin version. Please do not include cookies or personal data.

## License

[Apache License 2.0](LICENSE)
