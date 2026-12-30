# Security

A reusable, read-only website security checklist for Codex. It prioritizes what
to fix and what still needs evidence. It does not install protection, perform a
penetration test, monitor traffic continuously or change your deployment.

## Start here

Open a trusted checkout as the Codex project and start a task. The root
[AGENTS.md](AGENTS.md) asks Codex to run the checker and summarize the findings.
Viewing GitHub or opening an unrelated project does not trigger it. Clients must
honor these instructions and have command access. With Node.js 20+ you can also
run it directly from the repository root. No package installation is needed.

    node check.mjs
    node check.mjs --offline
    node --test check.test.mjs

Read **reports/latest.md** after a successful run. Each run replaces this local
report. With no settings, you get a prioritized checklist of unknowns.

## Configure one site per checkout

Copy config.example.json to config.local.json and edit only the local copy.
Both fields are optional. Use the final canonical HTTPS homepage you own and an
absolute local path to your site's source checkout. Example using Windows paths

    {
      "homepage": "https://www.example.org",
      "source": "C:/projects/example"
    }

Setting homepage enables one normal unauthenticated GET per online run.
It uses public IPv4 DNS resolution with conservative address exclusions, validates
TLS, skips redirects and discards the body. The site sees your IP. Only a direct
200 HTML response is evaluated for HSTS, enforced CSP presence, framing, MIME
and referrer signals. A challenge page can differ from your application.
Review policies separately. Offline mode skips all homepage requests.

Source checks look for four path signals at the project root. They cannot verify
the contents of a workflow, a dependency version, or a provider setting. No
application code is run. Missing signals may have valid alternatives.

## Record private controls

Use [controls.json](controls.json) for the 18 control IDs, their priorities and
verification steps. Review your provider settings, CI results and recovery
records. Record short non-sensitive references in evidence.local.json, for example

    {
      "homepage": "https://www.example.org",
      "source": "C:/projects/example",
      "controls": {
        "admin": {"state":"yes","date":"2026-01-01","basis":"MFA enrollment audit"},
        "recovery": {"state":"no","date":"2026-01-01","basis":"Restore exercise failed"}
      }
    }

Use the actual UTC review date in YYYY-MM-DD format and yes, no or na. Explain
non-applicability in basis. The homepage must be set and both scope fields must
match the local config exactly. Omit source in both files if unused. Evidence
expires after 30 days. These entries are self-reported, never independently
verified. Keep credentials, raw logs and personal data out of all files.
Local configuration, evidence and reports are ignored by Git.

## Triage

1. Address reported P1 gaps first. Confirm unknown P1 controls with their owners.
2. Check missing baseline signals against your actual hosting setup.
3. Apply approved changes in staging, review test results and deploy through
   your usual process. Update evidence and rerun. A low finding count does
   not imply coverage. Check unknowns before drawing conclusions.

References include [Codex project instructions](https://developers.openai.com/codex/guides/agents-md/),
[OWASP HTTP headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
and [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).
