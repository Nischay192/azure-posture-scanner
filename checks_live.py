"""
MENTEE | 2026
checks_live.py

Live-mode Azure SDK fetch functions for the Azure Posture Scanner.
One fetch function per check, keyed by check filename. Each function
returns a list of dicts in the same shape as the corresponding file
in samples/, which is what lets the scoring + evaluator code path
treat dry-run and live identically.

Two fetch functions are fully implemented as worked examples
(storage_public_blob_container, nsg_open_to_internet). The other
four are stubs the mentee fills in once they understand the SDK
pattern.

Credentials come from DefaultAzureCredential, which honors az CLI
login in dev, environment variables or workload identity in CI, and
managed identity in production. No client secrets live in code.
"""


def _credential_and_sub(config):
    """
    Build a DefaultAzureCredential and return it together with the
    subscription id from config. Centralized so every fetch
    function uses the exact same credential chain and so the
    azure-identity import only happens when live mode actually runs.
    """
    from azure.identity import DefaultAzureCredential
    credential = DefaultAzureCredential()
    return credential, config["subscription_id"]


def fetch_storage_public_blob_container(config):
    """
    Enumerate every blob container in every storage account in the
    subscription and return a list of dicts matching the shape in
    samples/storage_public_blob_container.json.

    Uses the StorageManagementClient. List storage accounts at
    subscription scope, then for each account list its blob
    containers, then yield one dict per container including the
    container's public_access setting.
    """
    from azure.mgmt.storage import StorageManagementClient

    credential, subscription_id = _credential_and_sub(config)
    client = StorageManagementClient(credential, subscription_id)

    rows = []
    for account in client.storage_accounts.list():
        resource_group = account.id.split("/resourceGroups/")[1].split("/")[0]
        for container in client.blob_containers.list(resource_group, account.name):
            rows.append({
                "id": container.id,
                "name": container.name,
                "resource_group": resource_group,
                "storage_account_name": account.name,
                "public_access": str(container.public_access) if container.public_access else "None",
            })
    return rows


def fetch_nsg_open_to_internet(config):
    """
    Enumerate every security rule on every Network Security Group
    in the subscription and return a list of dicts matching the
    shape in samples/nsg_open_to_internet.json.

    Uses the NetworkManagementClient. The evaluator decides which
    rules are non-compliant; this function only returns the raw
    rules. That separation matters: it means the same fetch could
    feed multiple evaluators in the future (e.g. one for
    management ports, one for database ports) without re-querying.
    """
    from azure.mgmt.network import NetworkManagementClient

    credential, subscription_id = _credential_and_sub(config)
    client = NetworkManagementClient(credential, subscription_id)

    rows = []
    for nsg in client.network_security_groups.list_all():
        resource_group = nsg.id.split("/resourceGroups/")[1].split("/")[0]
        for rule in (nsg.security_rules or []):
            rows.append({
                "id": rule.id,
                "name": rule.name,
                "resource_group": resource_group,
                "nsg_name": nsg.name,
                "destination_port_range": rule.destination_port_range,
                "source_address_prefix": rule.source_address_prefix,
                "direction": rule.direction,
                "access": rule.access,
                "protocol": rule.protocol,
            })
    return rows


def fetch_storage_https_only(config):
    """
    TODO (mentee): implement this fetch.

    Enumerate every storage account in the subscription with
    StorageManagementClient.storage_accounts.list() and return a
    list of dicts matching samples/storage_https_only.json:

        id, name, resource_group, storage_account_name, enable_https_traffic_only

    The boolean lives on the storage account model as
    `enable_https_traffic_only` (the SDK attribute is sometimes
    spelled `enable_https_traffic_only` vs `https_only` depending
    on SDK version - check the SDK reference, do not guess).
    """
    return []


def fetch_keyvault_soft_delete(config):
    """
    TODO (mentee): implement this fetch.

    Enumerate every Key Vault in the subscription with
    KeyVaultManagementClient.vaults.list() and return a list of
    dicts matching samples/keyvault_soft_delete.json:

        id, name, resource_group, vault_name,
        enable_soft_delete, enable_purge_protection

    Use KeyVaultManagementClient from azure.mgmt.keyvault. The
    flags live on vault.properties.
    """
    return []


def fetch_keyvault_purge_protection(config):
    """
    TODO (mentee): implement this fetch.

    Same shape and same SDK as fetch_keyvault_soft_delete. In a
    real production scanner you would call once and feed both
    evaluators; for this learning project keep them separate so
    the per-check structure stays clean and obvious to a reader.
    """
    return []


def fetch_rbac_subscription_owners(config):
    """
    TODO (mentee): implement this fetch.

    Use AuthorizationManagementClient.role_assignments.list_for_scope
    against the subscription scope, then resolve each assignment's
    role_definition_id into a human-readable role name with
    role_definitions.get_by_id. Return dicts matching
    samples/rbac_subscription_owners.json:

        id, principal_id, principal_name, principal_type,
        role_definition_name, scope

    Resolving principal_name from a principal_id requires a
    Microsoft Graph call (msgraph-sdk or a direct REST call).
    For the first pass you can leave principal_name as the
    principal_id - the check still works on principal_type and
    role_definition_name. Wiring up Graph lookup is a great
    optional extension.
    """
    return []


CHECK_FETCHERS = {
    "storage_public_blob_container": fetch_storage_public_blob_container,
    "nsg_open_to_internet": fetch_nsg_open_to_internet,
    "storage_https_only": fetch_storage_https_only,
    "keyvault_soft_delete": fetch_keyvault_soft_delete,
    "keyvault_purge_protection": fetch_keyvault_purge_protection,
    "rbac_subscription_owners": fetch_rbac_subscription_owners,
}


def fetch_rows(check, config):
    """
    Dispatch to the right fetch function for this check. Wrapped
    in a try/except for ImportError so a mentee who has not yet
    installed the optional SDK extras can still run dry-run mode.
    """
    fetcher = CHECK_FETCHERS.get(check.filename)
    if fetcher is None:
        print(f"  Warning: no live fetcher registered for {check.id} ({check.filename})")
        return []
    try:
        return fetcher(config)
    except ImportError as e:
        print(f"  Error: missing Azure SDK package for {check.id} - {e}")
        print("         pip install -r requirements.txt")
        return []
