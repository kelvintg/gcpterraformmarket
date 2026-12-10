# Customer onboarding: connecting data sources

Each flow is independent; connect them in any order. All three land on the tenant topic
`projects/<tenant-project>/topics/raw-logs` and become searchable within about a minute.

## Flow 1 – Customer Google Cloud logs (Log Router sink)

Run in the **customer's** organization by someone with `roles/logging.configWriter` on the organization:

```hcl
module "socfirst_sink" {
  source            = "github.com/kelvintg/gcpterraformmarket//modules/customer-log-sink"
  organization_id   = "<customer org id>"
  destination_topic = "projects/customer-<tenant>-prod/topics/raw-logs"
}
output "writer_identity" { value = module.socfirst_sink.writer_identity }
```

Send the `writer_identity` to SecurityOperationCenterFirst. Add it to the tenant:

```hcl
log_sink_writer_identities = ["serviceAccount:service-org-123456789@gcp-sa-logging.iam.gserviceaccount.com"]
```

then `scripts/tenant-apply.sh <tenant> apply`. Logs flow as soon as the IAM binding exists.

**Volume and cost.** The default filter exports Cloud Audit (all types), VPC Flow, firewall, Cloud NAT, load
balancer and Cloud SQL warning logs, minus three noisy exclusions. Data Access audit logs usually dominate
volume (at Amanotes they were 82% of 144 GB/day in Google SecOps). Agree the exclusions with the customer:
every exclusion is a blind spot, but read-only polling by service accounts rarely matters. Size the pipeline
with `sizing.normalizer_instances` (≈1,500 events/s per 2-vCPU instance).

## Flow 2 – On-premises collector (Palo Alto, Cisco, Active Directory / Windows)

1. Choose the authentication method (no service account keys; keys are blocked by org policy):
   * **X.509 (recommended)** – the customer's internal CA issues a client certificate to each collector VM.
     Put the CA certificate in the tenant: `collector_federation = { x509_trust_anchors_pem = [file("ca.pem")] }`.
   * **OIDC** – an IdP (AD FS, Entra ID) issues tokens to the VM: set `oidc_issuer_uri` and `oidc_allowed_audiences`.
2. Apply the tenant, then create the credential configuration on the VM, e.g. for X.509:

   ```bash
   gcloud iam workload-identity-pools create-cred-config \
     projects/<number>/locations/global/workloadIdentityPools/collectors/providers/x509-ca \
     --service-account=collector-ingest@customer-<tenant>-prod.iam.gserviceaccount.com \
     --credential-cert-path=/etc/socfirst/client.pem --credential-cert-private-key-path=/etc/socfirst/client.key \
     --output-file=/etc/socfirst/wif.json
   ```
3. Run the collector (image `asia-docker.pkg.dev/<shared>/socfirst/collector:<release>`):

   ```bash
   docker run -d --name socfirst-collector --restart=always \
     -p 514:5514/udp -p 514:5514/tcp -p 6514:6514 -p 8088:8088 \
     -v /etc/socfirst:/etc/socfirst:ro -v socfirst-spool:/var/spool/socfirst \
     -e GOOGLE_APPLICATION_CREDENTIALS=/etc/socfirst/wif.json \
     -e SOCFIRST_TOPIC=projects/customer-<tenant>-prod/topics/raw-logs \
     -e SOCFIRST_HTTP_TOKEN=<random 32+ chars> \
     -e SOCFIRST_TLS_CERT=/etc/socfirst/syslog.pem -e SOCFIRST_TLS_KEY=/etc/socfirst/syslog.key \
     <image>
   ```
4. Point devices at the collector:
   * Palo Alto Networks: Device → Server Profiles → Syslog, BSD/IETF format, default (CSV) payload, TCP/SSL preferred.
   * Cisco ASA/FTD: `logging host inside <collector-ip> tcp/514`, `logging trap informational`.
   * Windows / AD: Winlogbeat or NXLog shipping JSON to `http://<collector>:8088/ingest` with the bearer token
     (Security, System, Directory Service channels; enable advanced audit policy on domain controllers).
5. Backfills: `docker exec socfirst-collector python collector.py upload /data/export.jsonl.gz --bucket customer-<tenant>-prod-collector-landing`.

## Flow 3 – Microsoft Defender XDR (Graph Security API)

In the customer's Entra ID tenant (Global Administrator or Privileged Role Administrator):

1. App registrations → New registration "SecurityOperationCenterFirst SOC" (single tenant).
2. API permissions → Microsoft Graph → Application → `SecurityAlert.Read.All` → Grant admin consent.
3. Certificates & secrets → **Federated credentials** → Add → "Other issuer":
   * Issuer `https://accounts.google.com`
   * Subject identifier: the tenant output `defender.federated_subject` (numeric ID of `fn-defender`)
   * Audience `api://AzureADTokenExchange`
4. Set in the tenant and apply:

   ```hcl
   defender = { enabled = true, entra_tenant_id = "<directory id>", client_id = "<application id>" }
   ```

If federation is not allowed, use `auth = "secret"` and add the secret value with
`gcloud secrets versions add defender-client-secret --project <project> --data-file=-`.

## Portal access

* First administrator: `scripts/create-portal-admin.sh <tenant> <email>` prints a one-time setup link.
* Everyone else: Admin page → Invite (viewer / analyst / admin). Users set a password and must enrol an
  authenticator app (TOTP) before they can see data.
* Optional: restrict the portal to office / VPN egress ranges with `allowed_source_ranges`, or countries with
  `allowed_countries`. Customer SSO (SAML / OIDC) can be added in Identity Platform.
* Without a DNS domain the portal is `https://<tenant>.<lb-ip-with-dashes>.sslip.io`. To move to a real domain,
  set `base_domain` (and `dns_zone` if the zone is in Cloud DNS) and apply; the certificate is replaced
  before the old one is removed.
