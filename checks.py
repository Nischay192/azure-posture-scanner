"""
MENTEE | 2026
checks.py

Check loading, severity scoring, and per-check evaluator functions
for the Azure Posture Scanner. Each posture check is a YAML file in
checks/ that declares metadata (CIS reference, base severity, real
world reference, recommended actions) plus the name of a Python
evaluator function in this module that decides whether a given
resource row is non-compliant.

Two evaluator functions are fully implemented as worked examples
(check_storage_public_blob_container, check_nsg_open_to_internet).
The remaining four are stubs that the mentee fills in. The same is
true of the live SDK fetch functions in checks_live.py - two are
done, four are stubs.
"""

from pathlib import Path

import yaml


SEVERITY_LADDER = ["Informational", "Low", "Medium", "High", "Critical"]

SENSITIVE_RESOURCE_INDICATORS = [
    "prod",
    "payments",
    "customer",
    "pii",
    "secret",
    "billing",
    "core",
    "finance",
]

INTERNET_SOURCES = {"0.0.0.0/0", "*", "internet", "any"}

SENSITIVE_PORTS = {"3389", "22", "5985", "5986", "1433", "3306", "5432"}


class Check:
    """
    A posture check loaded from a YAML file. Exposes parsed fields
    as attributes so the rest of the scanner can reference them by
    name. The check's filename stem is also kept so the scanner can
    locate the matching sample JSON in dry-run mode and the matching
    evaluator function in this module.
    """

    def __init__(self, filename, data):
        """
        Build a Check from its filename stem and the parsed YAML.
        """
        self.filename = filename
        self.id = data["id"]
        self.name = data["name"]
        self.service = data["service"]
        self.description = data.get("description", "").strip()
        self.base_severity = data.get("base_severity", "Medium")
        self.cis_reference = data.get("cis_reference", "").strip()
        self.real_world_reference = data.get("real_world_reference", "").strip()
        self.resource_fields = data.get("resource_fields", {})
        self.exposure_field = data.get("exposure_field")
        self.exposure_bump_values = data.get("exposure_bump_values", [])
        self.recommended_actions = data.get("recommended_actions", [])

    def __repr__(self):
        """Short debug representation used in scanner log output."""
        return f"<Check {self.id} {self.name}>"


def load_checks(checks_dir):
    """
    Read every .yaml file in checks_dir and return a list of Check
    objects sorted by check id. Sorting keeps output deterministic
    across runs so diffs are easy to read.
    """
    checks = []
    path = Path(checks_dir)
    if not path.exists():
        return checks

    for yaml_path in sorted(path.glob("*.yaml")):
        with open(yaml_path, "r") as f:
            data = yaml.safe_load(f)
        check = Check(yaml_path.stem, data)
        checks.append(check)

    checks.sort(key=lambda c: c.id)
    return checks


def _bump_severity(current, levels=1):
    """
    Move a severity value up the ladder by the given number of
    levels. Caps at the top so repeated bumps cannot overflow past
    Critical.
    """
    if current not in SEVERITY_LADDER:
        return current
    idx = SEVERITY_LADDER.index(current)
    new_idx = min(idx + levels, len(SEVERITY_LADDER) - 1)
    return SEVERITY_LADDER[new_idx]


def _is_sensitive_resource(row):
    """
    Decide whether the resource looks production-grade or sensitive
    based on a substring match against resource group name, resource
    name, and any tag-like fields. The check is intentionally
    liberal - a false positive here only bumps severity, it never
    creates a finding on its own.
    """
    haystacks = []
    for value in row.values():
        if isinstance(value, str):
            haystacks.append(value.lower())
    blob = " ".join(haystacks)
    return any(indicator in blob for indicator in SENSITIVE_RESOURCE_INDICATORS)


def score_severity(check, row):
    """
    Start at the check's base severity and apply modifiers based on
    the resource row, capped at Critical. Modifiers:

        1. Exposure bump. If the check declares an exposure_field
           and the row value matches one of exposure_bump_values,
           bump one level. This is how an NSG rule opening port
           3389 ranks higher than the same rule opening port 8080,
           and how a Container-level public blob ranks higher than
           a Blob-level one.

        2. Sensitive resource bump. If the resource looks like it
           belongs to a production or sensitive workload (matches
           any of SENSITIVE_RESOURCE_INDICATORS in its name or
           resource group), bump one level. Both bumps can stack.
    """
    severity = check.base_severity
    bumps = 0

    if check.exposure_field and check.exposure_bump_values:
        value = row.get(check.exposure_field)
        if value is not None and str(value) in {str(v) for v in check.exposure_bump_values}:
            bumps += 1

    if _is_sensitive_resource(row):
        bumps += 1

    if bumps:
        severity = _bump_severity(severity, bumps)
    return severity


def evaluate(check, rows):
    """
    Run the evaluator function for this check against the rows.
    Looks up the function by the check's filename in
    CHECK_EVALUATORS, which is the registry of per-check Python
    functions defined at the bottom of this file.

    Each evaluator returns a list of rows that are non-compliant.
    The scanner then turns each one into a finding ticket.
    """
    evaluator = CHECK_EVALUATORS.get(check.filename)
    if evaluator is None:
        print(f"  Warning: no evaluator registered for {check.id} ({check.filename})")
        return []
    return evaluator(rows, check)


def check_storage_public_blob_container(rows, check):
    """
    Flag every blob container whose public_access setting is
    anything other than None. Container-level access lets anyone
    list and read every blob inside; Blob-level lets anyone read
    individual blobs whose URL they know. Both are non-compliant.

    The Azure SDK returns containers with a `public_access` value
    of one of: None / Blob / Container. Anything other than None
    means the container is reachable without authentication.
    """
    findings = []
    for row in rows:
        public_access = row.get("public_access")
        if public_access and str(public_access).lower() != "none":
            findings.append(row)
    return findings


def check_nsg_open_to_internet(rows, check):
    """
    Flag every NSG rule that is inbound, allows traffic, sources
    from the internet, and targets one of the sensitive management
    or database ports defined in SENSITIVE_PORTS. The rule must
    match all four conditions to be considered non-compliant -
    an outbound rule, a deny rule, an internal source, or a
    non-sensitive port should not fire this check.

    Azure expresses the internet as the literal string '0.0.0.0/0',
    the wildcard '*', or the service tag 'Internet'. Port ranges
    are returned as the literal port number for single ports or
    as ranges like '0-65535' for wide-open rules. This check
    matches the literal sensitive-port values; widening to detect
    open ranges is a worthwhile extension exercise.
    """
    findings = []
    for row in rows:
        direction = str(row.get("direction", "")).lower()
        access = str(row.get("access", "")).lower()
        source = str(row.get("source_address_prefix", "")).lower()
        port = str(row.get("destination_port_range", ""))

        if direction != "inbound":
            continue
        if access != "allow":
            continue
        if source not in INTERNET_SOURCES:
            continue
        if port not in SENSITIVE_PORTS:
            continue
        findings.append(row)
    return findings


def check_storage_https_only(rows, check):
    """
    TODO (mentee): implement this evaluator.

    Each row represents one Azure Storage account. The relevant
    field is `enable_https_traffic_only`, which is a boolean. A
    value of False means clients can connect over plain HTTP and
    the storage account is non-compliant.

    Return a list containing every row where the flag is False.
    Use check_storage_public_blob_container above as a reference
    for the pattern.

    Hint: be deliberate about how you handle a missing field. A
    storage account that does not report the value at all should
    not silently pass - explain in your own head whether that
    counts as compliant or non-compliant for your detection logic
    and then write the code to match.
    """
    return []


def check_keyvault_soft_delete(rows, check):
    """
    TODO (mentee): implement this evaluator.

    Each row represents one Key Vault. The relevant field is
    `enable_soft_delete`. A value of False (or missing) means a
    delete on a secret, key, or certificate in the vault is
    permanent with no recovery window.

    Return a list of rows where soft delete is not enabled.
    """
    return []


def check_keyvault_purge_protection(rows, check):
    """
    TODO (mentee): implement this evaluator.

    Each row represents one Key Vault. The relevant field is
    `enable_purge_protection`. A value of False (or missing) means
    a Contributor on the vault can bypass soft delete by issuing
    a purge call.

    Return a list of rows where purge protection is not enabled.

    Tip: think about whether this check should also consider the
    state of `enable_soft_delete`. A vault that lacks soft delete
    is already flagged by check_keyvault_soft_delete - decide
    whether you want to double-flag or whether you want this
    check to only fire when soft delete is on but purge protection
    is off. Either is defensible; pick one and be ready to explain
    your choice in an interview.
    """
    return []


def check_rbac_subscription_owners(rows, check):
    """
    TODO (mentee): implement this evaluator.

    Each row represents one role assignment at subscription scope.
    The relevant fields are `role_definition_name` (the role
    granted - look for 'Owner') and `principal_type` (User, Group,
    or ServicePrincipal).

    Every Owner assignment at subscription scope is a finding.
    Service Principals with Owner are scored higher than Users
    (the severity bump is already wired in the YAML via
    exposure_bump_values - your evaluator only needs to return the
    raw matches).

    Return a list of every row whose role is Owner. Filtering
    further (e.g. ignoring an allow-list of approved break-glass
    accounts) is a great optional extension once the baseline
    check works.
    """
    return []


CHECK_EVALUATORS = {
    "storage_public_blob_container": check_storage_public_blob_container,
    "nsg_open_to_internet": check_nsg_open_to_internet,
    "storage_https_only": check_storage_https_only,
    "keyvault_soft_delete": check_keyvault_soft_delete,
    "keyvault_purge_protection": check_keyvault_purge_protection,
    "rbac_subscription_owners": check_rbac_subscription_owners,
}
