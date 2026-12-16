# OpenPanel Rule Set: WAF rules for WordPress vulnerabilities

Free, open source WAF rules that block attacks on known vulnerabilities in WordPress plugins, themes and core until the site is updated. Each rule is a **virtual patch** for one CVE, written by AI and published only after it stopped the real exploit in a test. The rules work with [Coraza](https://coraza.io/) and use ModSecurity syntax, next to the [OWASP Core Rule Set](https://coreruleset.org/).

**[All rules and tested CVEs](https://openpanel.com/security/ruleset/)** · [CVE lookup](https://openpanel.com/security/ruleset/cve/) · [Documentation](https://openpanel.com/docs/admin/security/waf/#openpanel-rule-set) · [Download wordpress.conf](https://virtual-patching.openpanel.com/wordpress.conf)

| | |
|---|---|
| **Protects** | WordPress core, and plugins and themes that are free on wordpress.org |
| **Works with** | Coraza (tested), ModSecurity v2 and v3 (same syntax, not tested) |
| **Used together with** | OWASP Core Rule Set (CRS), it covers only what CRS misses |
| **Built into** | [OpenPanel](https://openpanel.com/) 2.0.36 and newer |
| **Rule IDs** | `41000000-41099999` ([reservation requested](https://github.com/owasp-modsecurity/ModSecurity/issues/3847)) |
| **License** | Apache 2.0 |

## What is a virtual patch?

A virtual patch is a firewall rule that blocks the request used to exploit a known vulnerability. The plugin's code doesn't change, so the site is protected while the update isn't installed yet. It doesn't replace the update.

## Why not only the OWASP Core Rule Set?

Use both. CRS recognizes attacks by how they look, like SQL in a parameter. Many WordPress vulnerabilities have nothing to recognize: a missing permission check is exploited with a request that looks ordinary. These rules know which request of which plugin that is.

When CRS already blocks an attack on its own, we don't write a rule and only [list the CVE as covered](https://openpanel.com/security/ruleset/#cves-crs).

## How to use the rules

### OpenPanel

There is nothing to install. From version 2.0.36, every domain with the WordPress profile in the [Web Firewall](https://openpanel.com/docs/panel/security/waf/#app-profiles) uses the rules, and the server checks for new ones once a day. A download has to match its SHA-256 checksum and pass the web server's config check, otherwise the previous rules stay.

Administrators manage them in OpenAdmin > Security > [Web firewall](https://openpanel.com/docs/admin/security/waf/#openpanel-rule-set) or from the terminal with [`opencli waf ruleset`](https://openpanel.com/docs/opencli/waf/#openpanel-rule-set):

```bash
opencli waf ruleset          # version, number of rules, domains that use them
opencli waf ruleset update   # check for new rules now
opencli waf ruleset disable  # stop using them on the server
```

### Caddy with Coraza

Download the rules:

```bash
curl -fsSLO https://virtual-patching.openpanel.com/wordpress.conf
```

Load them after `crs-setup.conf` and **before** the CRS rules, so the log shows the CVE instead of a generic anomaly score:

```
coraza_waf {
    directives `
        Include /path/to/coreruleset/crs-setup.conf
        Include /path/to/openpanel-ruleset/wordpress.conf
        Include /path/to/coreruleset/rules/*.conf
        SecRuleEngine On
    `
}
```

### ModSecurity (Apache, Nginx)

Include `wordpress.conf` in the same place, after `crs-setup.conf` and before the CRS rules. The rules use ModSecurity v2 syntax and RE2-compatible regular expressions, so they should load in ModSecurity v2 and v3, but we only test them on Coraza.

### Rule IDs

All rules use IDs from `41000000` to `41099999`, so they don't clash with OWASP CRS (`900000-999999`) or your own rules. The range is listed as unused in the ModSecurity Reference Manual, and we asked the ModSecurity project to reserve it for OpenPanel: [owasp-modsecurity/ModSecurity#3847](https://github.com/owasp-modsecurity/ModSecurity/issues/3847).

### Turn off one rule

Every rule is tagged with its CVE:

```
SecRuleRemoveByTag CVE-2026-12345
```

`SecRuleRemoveById` with the rule ID works too. In OpenPanel, click **Disable rule** next to the blocked request.

## How a rule is made

The pipeline runs around the clock and uses only public data:

1. **A CVE is published.** New CVEs come from the [CVE List](https://github.com/CVEProject/cvelistV5) and go first, followed by older ones in plugins and themes used on OpenPanel servers.
2. **The fix is compared.** AI reads the code change that fixed the vulnerability, from wordpress.org SVN or Trac.
3. **The attack is reproduced** on the vulnerable version, in a disposable WordPress install.
4. **OWASP CRS goes first.** If it already blocks the attack, no rule is written.
5. **AI writes a narrow rule** for that plugin's own endpoint and parameters.
6. **The rule is tested** on the vulnerable and the fixed version. The attack has to work without the rule and fail with it, and normal use of the plugin has to keep working.

A rule whose effect could not be proven on the vulnerable version only logs (`pass,log`) and doesn't block.

Every CVE we look at is public, including the ones without a rule and why: [published](https://openpanel.com/security/ruleset/#cves-published), [blocked by OWASP CRS](https://openpanel.com/security/ruleset/#cves-crs), [in testing](https://openpanel.com/security/ruleset/#cves-testing), [awaiting a fix](https://openpanel.com/security/ruleset/#cves-awaiting) and [no rule](https://openpanel.com/security/ruleset/#cves-reviewed).

## FAQ

### Is it free?

Yes. The rules, the test results and the pipeline are open source under the Apache 2.0 license, and you can use them on any server, with or without OpenPanel.

### Do I still have to update the plugin?

Yes. A rule blocks the known way to exploit the vulnerability, the update removes the vulnerability.

### Can a rule block normal visitors?

Each rule matches one plugin's own endpoint and parameters, and normal use of the plugin is tested before it's published. If one still blocks something it shouldn't, turn it off and [open an issue](https://github.com/stefanpejcic/virtual-patching/issues).

### Why do some CVEs get no rule?

Sometimes the attack is the same request a normal visitor or editor sends, and a firewall can't tell them apart. The only fix is the update.

### Are paid plugins covered?

No. A rule is tested on the vulnerable and the fixed version, so both have to be available on wordpress.org.

### How do I check if a CVE is covered?

Enter it in the [CVE lookup](https://openpanel.com/security/ruleset/cve/), or search [`data/status.json`](data/status.json).

## Files and data

| Path | What it is |
|---|---|
| [`rules/wordpress.conf`](rules/wordpress.conf) | the rules |
| [`data/status.json`](data/status.json) | every tracked CVE and its state, as JSON |
| [`evidence/`](evidence) | a test record for each verified CVE: versions, the request and the result |
| [`docs/manifest.md`](docs/manifest.md) | the release manifest servers read to check for updates |
| [`engine/`](engine) | the pipeline that writes and tests the rules |

## Report a false positive

[Open an issue](https://github.com/stefanpejcic/virtual-patching/issues) with the rule ID, the request (method, path, parameter names) and the plugin version. Please don't include cookies or personal data.

## License

[Apache License 2.0](LICENSE). Made by [OpenPanel](https://openpanel.com/), the hosting panel that gives every user their own containers. See [its other security features](https://openpanel.com/features/security/).
