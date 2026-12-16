# AI Review Feedback Triage

Review repeated AI findings locally. Import findings as JSON, record why a finding was dismissed, and flag possible repeats in later reports. Every finding remains visible for human review.

Requires Node.js 26. No installation or network access is needed.

~~~powershell
node cli.mjs report example-findings.json --state triage.json
node cli.mjs dismiss example-findings.json 1 --reason "Covered by the input contract" --expires 2027-01-15 --state triage.json
node cli.mjs report example-findings.json --state triage.json
node cli.mjs decisions --state triage.json
node cli.mjs revoke <decision-id> --reason "Contract changed" --state triage.json
~~~

Input is an object with a findings array, or an array directly. Each item needs ruleId, a repository-relative path, and message. An optional positive line is displayed and excluded from matching so line shifts can still match.

Dismissal scope defaults to finding, which matches the rule, path and normalized message. File matches the rule and path. Rule matches the rule across paths. The most specific active decision wins. Expiry is inclusive in UTC and defaults to 30 days. Revocation appends an audit event. Keep the state file with your repository only if its contents are suitable for sharing.

Reports emit JSON and exit successfully when possible repeats exist. Invalid inputs and write failures exit with an error. State updates use a lock and atomic replacement. A stale .lock file after a crash requires manual inspection before removal.
