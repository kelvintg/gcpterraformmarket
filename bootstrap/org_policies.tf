# ---------------------------------------------------------------------------
# Guardrails on SecurityOperationCenterFirst > Tenants. Every customer project inherits them,
# so a mistake in one tenant's configuration cannot weaken these controls.
# ---------------------------------------------------------------------------
locals {
  tenant_boolean_policies = [
    "iam.disableServiceAccountKeyCreation",            # workloads use attached identities / WIF only
    "iam.disableServiceAccountKeyUpload",              # no externally generated keys either
    "iam.automaticIamGrantsForDefaultServiceAccounts", # default SAs get no Editor role
    "storage.uniformBucketLevelAccess",                # IAM only, no object ACLs
    "storage.publicAccessPrevention",                  # customer logs are never public
    "compute.skipDefaultNetworkCreation",              # no default VPC with permissive firewall rules
    "compute.requireOsLogin",                          # in case a VM is ever added
    "sql.restrictPublicIp",                            # defence in depth (no Cloud SQL today)
  ]
}

resource "google_org_policy_policy" "tenant_boolean" {
  for_each = toset(local.tenant_boolean_policies)

  name   = "${google_folder.tenants.name}/policies/${each.value}"
  parent = google_folder.tenants.name

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# Workloads in tenant projects have no external IPs; there are no VMs at all.
resource "google_org_policy_policy" "tenant_no_vm_external_ip" {
  name   = "${google_folder.tenants.name}/policies/compute.vmExternalIpAccess"
  parent = google_folder.tenants.name

  spec {
    rules {
      deny_all = "TRUE"
    }
  }
}

# Cloud Run / Cloud Functions may only accept internal traffic or traffic from the
# load balancer (which carries Cloud Armor). Direct public *.run.app access is impossible.
resource "google_org_policy_policy" "tenant_run_ingress" {
  name   = "${google_folder.tenants.name}/policies/run.allowedIngress"
  parent = google_folder.tenants.name

  spec {
    rules {
      values {
        allowed_values = ["is:internal", "is:internal-and-cloud-load-balancing"]
      }
    }
  }
}
