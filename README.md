<!-- MENTEE | 2026 -->
<!-- README.md -->

# Azure Posture Scanner

A Python scanner that audits an Azure subscription against a set of posture checks (CSPM-style), scores each finding for severity, and emits structured tickets that map back to CIS Microsoft Azure Benchmark controls. I built this because the most common cloud security incidents are not novel attacks - they are old, well-understood misconfigurations that nobody scanned for. Sentinel catches what is happening; this catches what is waiting to happen.

The scanner works in two modes: **dry-run** against canned sample data (no credentials, no Azure cost) and **live** mode against a real Azure subscription via the official `azure-mgmt-*` SDKs. The same code path handles both, which means you can demo the whole thing on a laptop and then flip one config flag to point it at production.

## What It Does

1. Loads every posture check from `checks/*.yaml`. Each check has metadata (CIS benchmark reference, base severity, real-world reference, resource fields, recommended actions) plus the name of an evaluator function in `checks.py` that decides whether a row is non-compliant.
2. For every check, fetches the relevant resources. In dry-run mode it reads a matching sample file from `samples/`; in live mode it calls the Azure management SDK for that service (`StorageManagementClient`, `NetworkManagementClient`, `KeyVaultManagementClient`, `AuthorizationManagementClient`).
3. Runs the evaluator against every row. Only non-compliant rows survive - a compliant storage account or a closed NSG rule is silently dropped.
4. Scores every finding for severity. Severity starts at the check's `base_severity` and can be bumped one level for high-exposure values (e.g. an open RDP port ranks above an open SMTP port) and another level if the resource looks production or sensitive (matches substrings like `prod`, `payments`, `customer`, `pii`, `secret`). Bumps stack and cap at Critical.
5. Builds a structured finding ticket for every match. The shape matches what a real CSPM tool emits: check id, severity (base and bumped), CIS reference, extracted resource fields, the raw evidence row, and recommended remediation actions.
6. Writes each finding to `findings/<run_timestamp>/<finding_id>.json` and prints a posture-report style summary grouped by severity, the same way a cloud security team's weekly review reads.

## How to Run

```bash
pip install -r requirements.txt
python3 scanner.py
```

Dry-run is the default. You should see six checks run against the sample data and get output like:

```
========================================================================
  AZURE POSTURE SCANNER
========================================================================
  Mode:          DRY-RUN (sample data)
  Checks loaded: 6
  Findings:      14
  Output dir:    findings/20260517T091716Z
========================================================================

  FINDINGS
------------------------------------------------------------------------
  [CRIT] APS-001  Public Blob Container
         storage_account: contosoprodweb
         resource_group: rg-prod-web
         public_access: Container
         severity: High -> Critical (bumped)

  [CRIT] APS-002  NSG Allows Sensitive Port From Internet
         nsg_name: nsg-prod-web
         port: 3389
         source: 0.0.0.0/0
         severity: High -> Critical (bumped)

  [CRIT] APS-002  NSG Allows Sensitive Port From Internet
         nsg_name: nsg-data-tier
         port: 1433
         source: Internet
         severity: High -> Critical (bumped)

  [CRIT] APS-004  Key Vault Missing Soft Delete
         vault_name: kv-prod-secrets
         resource_group: rg-prod-web
         severity: High -> Critical (bumped)

  [CRIT] APS-005  Key Vault Missing Purge Protection
         vault_name: kv-payments-prod
         resource_group: rg-payments
         severity: High -> Critical (bumped)

  [CRIT] APS-006  Excessive Subscription Owner Assignments
         principal_name: terraform-deploy-sp
         principal_type: ServicePrincipal
         role: Owner
         severity: High -> Critical (bumped)

  [HIGH] APS-001  Public Blob Container
         storage_account: contosomarketing
         public_access: Blob

  [HIGH] APS-003  Storage Account Allows HTTP Traffic
         storage_account: contosolegacy
         resource_group: rg-prod-web
         severity: Medium -> High (bumped)

  [HIGH] APS-006  Excessive Subscription Owner Assignments
         principal_name: former.intern@contoso.onmicrosoft.com
         principal_type: User
         role: Owner

  [MED ] APS-003  Storage Account Allows HTTP Traffic
         storage_account: contosoanalytics

  SUMMARY BY SEVERITY
------------------------------------------------------------------------
    Critical: 6
    High: 7
    Medium: 1
```

Every line in the report maps back to a JSON file under `findings/<timestamp>/` that contains the full evidence, CIS reference, and recommended actions.

### Running Against Real Azure

When you're ready to point it at your actual subscription:

1. Open `config.yaml`, flip `dry_run: false`, paste in your `subscription_id` and `tenant_id`.
2. Sign in with the Azure CLI: `az login`. The `DefaultAzureCredential` in the scanner picks that session up automatically - no client secrets in the code, no secrets in the repo.
3. Make sure the account you logged in as has the `Reader` role on the subscription, plus `Key Vault Reader` for the Key Vault checks. The scanner never writes - it only reads.
4. Run `python3 scanner.py` again.

The same scanner code runs both paths. The only difference is where the rows come from.

## Posture Checks

Each check is a single YAML file in `checks/` paired with an evaluator function in `checks.py` and a live-mode fetcher in `checks_live.py`. Dropping another `.yaml`, registering a new evaluator, and writing a new fetcher is enough to wire in a new check.

| Check ID | Name | Service | Base Severity | CIS Reference |
|----------|------|---------|---------------|---------------|
| APS-001 | Public Blob Container | storage | High | 3.7 - Disable public network access for storage accounts |
| APS-002 | NSG Allows Sensitive Port From Internet | network | High | 6.1 - Restrict RDP and SSH from the Internet |
| APS-003 | Storage Account Allows HTTP Traffic | storage | Medium | 3.1 - Ensure 'Secure transfer required' is enabled |
| APS-004 | Key Vault Missing Soft Delete | keyvault | High | 8.4 - Ensure the key vault is recoverable |
| APS-005 | Key Vault Missing Purge Protection | keyvault | High | 8.5 - Ensure the key vault has purge protection enabled |
| APS-006 | Excessive Subscription Owner Assignments | authorization | High | 1.21 - Built-in Owner used sparingly |

## Severity Scoring

Base severity is fixed per check. Two modifiers can bump it up, each by one level, capped at Critical:

- **Exposure bump** - If the check declares an `exposure_field` and the row's value matches one of `exposure_bump_values`, the severity moves up one level. An NSG rule opening port 8080 to the world is High; the same rule opening 3389 is Critical. A Service Principal with Owner ranks above a User with Owner, because automation credentials are harder to rotate and easier to steal than human ones.
- **Sensitive resource bump** - If anything in the row contains a sensitive-resource indicator (`prod`, `payments`, `customer`, `pii`, `secret`, `billing`, `core`, `finance`), severity moves up one level. A misconfigured storage account in a dev sandbox stays Medium; the same misconfig in `rg-payments` goes High. The finding ticket records the original and the bumped severity so the analyst knows why.

Both modifiers stack. A `terraform-deploy-sp` Service Principal with Owner on a subscription named `prod` starts at High and lands at Critical, which is exactly what you want for an automation identity that can rewrite the entire environment.

## Project Structure

```
azure-posture-scanner/
├── README.md            <- you are here
├── scanner.py           <- main entry: orchestrates everything
├── checks.py            <- check loading, severity scoring, evaluator functions
├── checks_live.py       <- live-mode Azure SDK fetch functions
├── config.yaml          <- dry_run flag + subscription ids
├── requirements.txt
├── checks/              <- YAML check definitions (auto-discovered)
│   ├── storage_public_blob_container.yaml
│   ├── nsg_open_to_internet.yaml
│   ├── storage_https_only.yaml
│   ├── keyvault_soft_delete.yaml
│   ├── keyvault_purge_protection.yaml
│   └── rbac_subscription_owners.yaml
├── samples/             <- canned SDK results for dry-run mode
│   ├── storage_public_blob_container.json
│   ├── nsg_open_to_internet.json
│   ├── storage_https_only.json
│   ├── keyvault_soft_delete.json
│   ├── keyvault_purge_protection.json
│   └── rbac_subscription_owners.json
└── findings/            <- generated output, one subdir per run (gitignored)
```

## Anatomy of a Check

Here's `nsg_open_to_internet.yaml` end-to-end - representative of every check:

```yaml
id: APS-002
name: NSG Allows Sensitive Port From Internet
service: network
description: >
  Detects Network Security Group rules that allow inbound
  traffic from 0.0.0.0/0 to a sensitive management port...
base_severity: High
cis_reference: CIS Microsoft Azure Benchmark 6.1 - Restrict RDP and SSH from the Internet
real_world_reference: >
  Microsoft's Digital Defense Report repeatedly identifies open
  RDP and SSH as the top entry vector for ransomware against
  cloud workloads...
resource_fields:
  resource_id: id
  nsg_name: nsg_name
  port: destination_port_range
  source: source_address_prefix
exposure_field: destination_port_range
exposure_bump_values: ["3389", "22", "1433", "3306", "5432"]
recommended_actions:
  - Restrict source_address_prefix to a corporate IP range or VPN CIDR
  - Move administrative access to Azure Bastion
  - Add a Just-in-Time VM access policy via Defender for Cloud
```

The YAML is the spec. The matching Python function in `checks.py` (`check_nsg_open_to_internet`) is the evaluator that decides which rows are non-compliant. Splitting metadata from logic means a reviewer can audit the policy intent in YAML without reading Python, and the same evaluator can be re-pointed at a different YAML for a different port set.

## Why I Built It This Way

A few choices worth explaining in an interview:

- **YAML metadata + Python evaluators, not pure declarative.** Pure declarative scanners (the Open Policy Agent / Rego model) are elegant for simple checks and miserable for anything that requires real conditional logic across multiple SDK fields. Splitting the responsibility - YAML for the policy intent, Python for the evaluation - is what every production CSPM tool (Wiz, Prisma Cloud, Defender for Cloud) actually does internally.
- **Dry-run mode as a first-class citizen.** A scanner that needs a live Azure subscription to demo is a scanner you cannot run in a tech screen. Dry-run means every check can be exercised on day one with zero setup, and the production code path pays no tax for it because the live and sample code paths converge at `evaluate()`.
- **`DefaultAzureCredential`, never hardcoded secrets.** Hardcoded secrets are how cloud security professionals end up writing the postmortem on themselves. The default credential chain works in dev (az CLI), CI (workload identity or env vars), and production (managed identity), with zero code changes between environments.
- **Severity bumping is data-driven, not per-check code.** Same scorer runs against every check. If the bump logic ever needs to change - add a new modifier, change the ladder, whatever - it changes in exactly one place.
- **Every check maps to CIS Microsoft Azure Benchmark.** The CIS Benchmark is what every compliance auditor compares against, and it is what Defender for Cloud's secure score is largely built on. A check that does not map to a published standard is a check you cannot defend in an audit conversation.
- **Every check references a real breach or breach pattern.** The findings aren't abstract. BlueBleed is why public blobs matter. Storm-0558 is why standing Owner matters. A posture check you cannot tie to a concrete bad outcome is a check that gets dropped during the next backlog grooming.

## Extending It

Every design choice points toward making new checks cheap to add. To write your own:

1. Copy one of the existing check files in `checks/` as a template.
2. Change the `id`, `name`, `service`, `description`, `base_severity`, `cis_reference`, and `resource_fields`.
3. Add a sample JSON in `samples/` with the shape your evaluator will see.
4. Add an evaluator function in `checks.py` and register it in `CHECK_EVALUATORS`.
5. Add a live SDK fetcher in `checks_live.py` and register it in `CHECK_FETCHERS`.
6. Run `python3 scanner.py`.

No registration step beyond the two dicts. The loader picks up the YAML on the next run.

## What I Learned

<!-- Write 4-6 sentences in your own words for the interview
prep folder. Good things to cover:
- The difference between detection (Sentinel) and posture (this) in cloud security
- What CIS Microsoft Azure Benchmark is and why every cloud team is measured against it
- One real breach from the check references that stuck with you (BlueBleed, Storm-0558, etc.)
- Why DefaultAzureCredential is the right pattern instead of stored client secrets
- How you'd extend this scanner for a company you're targeting -->
