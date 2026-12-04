# AI Virtual Patching for WordPress

AI-generated WAF rules that block exploitation of known vulnerabilities in WordPress core, plugins and themes, until the site is updated.

The ruleset is built by an automated pipeline from public data only. For each new CVE, AI writes the rule and a separate AI step verifies it before and after — confirming the rule actually stops the exploit and does not break normal use:

1. new CVEs from the [CVE List](https://github.com/CVEProject/cvelistV5) for WordPress core, plugins and themes,
2. the code change that fixed the vulnerability (wordpress.org SVN / Trac changesets),
3. a check that the generic [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) does **not** already block the attack — if it does, no rule is written, so the ruleset only covers what CRS misses,
4. AI writes a rule for that specific change,
5. the rule is tested against the **vulnerable** and the **fixed** version of the plugin in a disposable WordPress install, and AI verifies the result:
   - the attack must reach the vulnerable code **before** the rule (proven, e.g. a time-based payload that measurably runs),
   - the attack must be blocked **after** the rule is loaded,
   - normal use of the plugin must still pass.

Only free plugins and themes from wordpress.org are covered, because the fix has to be verifiable.

## Files

| Path | What |
|---|---|
| `rules/wordpress.conf` | the ruleset |
| `docs/manifest.md` | format of the release manifest that servers use to check for updates |

## Usage

### OpenPanel

Enable **Virtual patching** in OpenAdmin > Security > WAF. Servers check for a new release daily, verify its signature, validate the web server config and roll back automatically if anything fails.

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

- IDs `4100000-4199999`
- every rule is tagged `virtual-patching` and with its CVE, e.g. `CVE-2026-12345`, so a single patch can be turned off with `SecRuleRemoveByTag CVE-2026-12345`
- blocking rules use an explicit `deny,status:403` and do not depend on the CRS anomaly score
- a rule whose effect could not be proven on the vulnerable version is shipped in detection mode (`pass,log`) until it is

## False positives

Open an issue with the rule ID, the request (method, path, parameter names) and the plugin version. Please do not include cookies or personal data.

## License

[Apache License 2.0](LICENSE)
