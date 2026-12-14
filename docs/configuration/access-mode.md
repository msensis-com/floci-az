# Access Mode: a Shared Instance Behind Entra ID

By default floci-az is an open local emulator: anyone who can reach port 4577 can do anything, and the
Entra ID it emulates signs in whoever asks. That is right on a laptop and wrong on a network.

Access mode (`floci-az.access.enabled=true`) turns one floci-az into a shared instance that people reach over a
network, the internet included:

- **People sign in with their real Entra ID accounts.** floci-az's emulated Entra ID becomes a broker for your
  organization's tenant. Clients still use floci-az as their authority, exactly as they do locally, but the step
  where a person proves who they are happens at your tenant.
- **Everyone sees only their own resources.** Each person owns a personal subscription, each team owns a
  subscription, and Azure RBAC is enforced on the management plane and on the data planes, as Azure enforces it.
- **Every request needs a credential floci-az verifies.** A token floci-az issued, a shared key or SAS signed
  with a resource's own keys, or a service's own key. The one exception is what Azure also serves to anyone: an
  HTTP function whose code declares it anonymous.

Access mode is off by default, and with it off floci-az behaves exactly as it always has.

## How it works

```
 az / azd / SDK / Terraform          floci-az                       your Entra ID tenant
 ─────────────────────────           ────────                       ────────────────────
 GET  /{tenant}/oauth2/v2.0/authorize ──▶ parks the request ──302──▶ the person signs in
                                         /_floci/auth/callback ◀─── code
                                         verifies the ID token, records the user and their groups
 ◀──302── floci-az's own code
 POST /{tenant}/oauth2/v2.0/token ──────▶ floci-az access token (oid = the person's real object id)
 ARM, Storage, Key Vault, Graph ────────▶ token checked, then RBAC
```

floci-az still issues the tokens, so every SDK, scope and audience works as it does locally. It issues one only
after your tenant has signed the person in, and the token carries their real object id and their groups.

## 1. Register floci-az in your tenant

In the Azure portal, under **Microsoft Entra ID > App registrations > New registration**:

1. **Name:** `floci-az` (any name works).
2. **Supported account types:** accounts in this organizational directory only.
3. **Redirect URI:** platform **Web**, `https://<your-host>/_floci/auth/callback`.

Then, in the new registration:

- **Certificates & secrets > New client secret.** Keep the value: it is `FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_SECRET`.
- **Token configuration > Add groups claim.** Choose **Security groups** (or **Groups assigned to the
  application**, which keeps the claim small in tenants where people belong to many groups), and emit **Group ID**
  in the **ID** token. floci-az reads the groups from the ID token to decide who is an admin and which team
  subscriptions a person owns.
- Note the **Application (client) ID** and **Directory (tenant) ID**.

To decide who may sign in at all, open the app's **Enterprise application**, set **Properties > Assignment
required** to **Yes**, and assign the users or groups who may use floci-az. Anyone else is refused by your tenant
before floci-az sees them.

## 2. Configure floci-az

| Variable | Value |
|---|---|
| `FLOCI_AZ_ACCESS_ENABLED` | `true` |
| `FLOCI_AZ_ACCESS_UPSTREAM_TENANT_ID` | your tenant id |
| `FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_ID` | the app registration's client id |
| `FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_SECRET` | its client secret |
| `FLOCI_AZ_ACCESS_ADMIN_GROUP` | object id of the group whose members administer floci-az |
| `FLOCI_AZ_BASE_URL` | `https://<your-host>`, the URL people reach floci-az at |
| `FLOCI_AZ_SERVICES_SIGNALR_ACCESS_KEY` | a random base64 key (or disable SignalR) |
| `FLOCI_AZ_SERVICES_MANAGED_IDENTITY_APP_SERVICE_HEADER_SECRET` | a random value |
| `FLOCI_AZ_STORAGE_MODE` | `persistent`, so resources survive a restart |

floci-az refuses to start in access mode while a secret is still the one every copy of floci-az ships with, or
while the upstream tenant is not configured. The startup log lists the data planes access mode serves, and those
it keeps off.

Other settings, under `floci-az.access`:

| Setting | Default | Meaning |
|---|---|---|
| `personal-subscriptions` | `true` | Each person owns a subscription, created on first use, named `Personal (<upn>)`. Its id is derived from their object id. |
| `teams[n].subscription-id`, `teams[n].group-id` | none | The members of the group own the subscription. List the subscription under `floci-az.subscriptions` too. |
| `teams[n].prefix` | none | What the team's globally named resources start with, under `naming-policy`: lowercase letters and digits. |
| `naming-policy` | `false` | Globally named resources must start with their subscription's prefix. See [Naming policy](#naming-policy). |
| `session-lifetime` | `P1D` | A sign-in lasts this long. Refreshing does not extend it, so someone who leaves the organization loses access within it. |
| `public-clients` | Azure CLI, Azure PowerShell, VS Code, Visual Studio | Public clients that may sign people in through a loopback redirect without an app registration in floci-az. |
| `internal-networks` | private ranges | Networks whose callers may use the managed identity endpoints. |

A team, in `application.yml`:

```yaml
floci-az:
  subscriptions:
    - id: 2f1d0c3e-0000-4000-8000-000000000001
      display-name: Payments team
  access:
    teams:
      - subscription-id: 2f1d0c3e-0000-4000-8000-000000000001
        group-id: <object id of the Payments group>
        prefix: payments
```

## 3. Deploy

Only HTTPS reaches floci-az from outside. The sidecar ports (AMQP 5672, Kafka 9093, SQL, PostgreSQL, MySQL,
Redis, the registries on 5000-5099, the console on 4500) stay on the host's private side.

```yaml
# docker-compose.yml
services:
  caddy:
    image: caddy:2
    ports: ["80:80", "443:443"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
      - caddy-data:/data
  floci-az:
    image: ghcr.io/msensis-com/floci-az:latest
    environment:
      FLOCI_AZ_ACCESS_ENABLED: "true"
      FLOCI_AZ_ACCESS_UPSTREAM_TENANT_ID: ${TENANT_ID}
      FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_ID: ${CLIENT_ID}
      FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_SECRET: ${CLIENT_SECRET}
      FLOCI_AZ_ACCESS_ADMIN_GROUP: ${ADMIN_GROUP}
      FLOCI_AZ_BASE_URL: https://floci.example.com
      FLOCI_AZ_STORAGE_MODE: persistent
      FLOCI_AZ_SERVICES_SIGNALR_ACCESS_KEY: ${SIGNALR_KEY}
      FLOCI_AZ_SERVICES_MANAGED_IDENTITY_APP_SERVICE_HEADER_SECRET: ${MSI_SECRET}
      # Workloads that run containers on the host: AKS runs privileged k3s, which is root on the host.
      FLOCI_AZ_SERVICES_AKS_MOCKED: "true"
      FLOCI_AZ_SERVICES_ACI_MOCKED: "true"
    volumes:
      - floci-data:/app/data
      - /var/run/docker.sock:/var/run/docker.sock
volumes:
  caddy-data:
  floci-data:
```

```
# Caddyfile
floci.example.com {
    reverse_proxy floci-az:4577
}
```

On the host, allow only 80 and 443 in. With Docker publishing sidecar ports, add the drop to the `DOCKER-USER`
chain, since Docker's own rules bypass the host firewall's input chain:

```bash
iptables -I DOCKER-USER -i eth0 -p tcp -m multiport --dports 4500,4577,5000:5099,5672,9093 -j DROP
```

Storage, Key Vault and the other services are reached by path on that one host
(`https://floci.example.com/<account>`, `/<account>-queue`, `/<vault>-keyvault`), so no wildcard DNS is needed.

## 4. Connect

**az CLI**, as a person, in a browser or with a device code:

```bash
export ARM_CLOUD_METADATA_URL="https://floci.example.com/metadata/endpoints?api-version=2019-05-01"
az config set core.instance_discovery=false
az login                       # opens the browser at your tenant
az login --use-device-code     # on a machine without a browser
az account list                # your personal subscription and your teams'
```

**CI**, as a service principal. A person registers an app through Graph and adds a secret; they own the app, and
nobody else may change it:

```bash
az ad app create --display-name ci-payments
az ad app credential reset --id <appId>
az role assignment create --assignee <appId> --role Contributor --scope /subscriptions/<team subscription>
# in the pipeline
az login --service-principal -u <appId> -p <secret> --tenant <floci-az tenant>
```

**Terraform** (`azurerm`): `metadata_host = "floci.example.com"`, with `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET` and
`ARM_TENANT_ID` from the service principal above.

**SDKs**: point the credential's authority host at `https://floci.example.com`
(`InteractiveBrowserCredential`, `DeviceCodeCredential`, `ClientSecretCredential`), or use a resource's
connection string or keys from `listKeys`.

## What people may do

- **Subscriptions.** A person owns their personal subscription; a team's group members own the team's. The
  default subscription is for admins. `GET /subscriptions` lists the subscriptions the caller holds a role in.
- **ARM.** Azure RBAC, as Azure evaluates it: the role assignments at the scope or above, for the caller, their
  groups or the service principal, must grant the action. Owners can assign roles; Contributors cannot.
- **Data planes with a Bearer token.** As in Azure, Owner and Contributor manage a resource but do not read its
  data. Assign a data role (Storage Blob Data Contributor, Key Vault Secrets Officer, ...), or an access policy on
  a Key Vault that does not use RBAC.
- **Data planes with keys.** Shared keys, SAS and connection strings work for anyone who has them, as in Azure;
  `listKeys` needs a role that grants it.
- **Resource groups.** Deleting a group deletes every resource in it first, as in Azure: a site with its
  Functions app and containers, a storage account with its data. `parity-overrides.resource-group-delete=false`
  turns this off.
- **Graph.** Anyone signed in may register an app and becomes its owner. Only its owners and admins change it.
  Only admins change group members.
- **Admins** (members of `access.admin-group`) may do anything, use `/_floci/*` and `/_admin/*`, reset state and
  open the console.

## Naming policy

Some resource names are unique across the whole instance, as in Azure, because they become hostnames: sites and
function apps, storage accounts, key vaults, registries, Cosmos DB accounts, Service Bus and Event Hubs
namespaces, Search services. On a shared instance, one person's `api` keeps everyone else from having one.

With `access.naming-policy` on, such a name must start with its subscription's prefix:

| Subscription | Prefix |
|---|---|
| A person's own | their mail alias in lowercase letters and digits: `j.doe@example.com` gives `jdoe`, so `jdoe-api` or `jdoestore` |
| A team's | its `teams[n].prefix`, or none |
| The admins' default, or any without a prefix | none: not covered |

A name that starts with another subscription's longer prefix is refused too, so the owner of `jo` cannot take the
names of `jordan`. Two subscriptions never share a prefix: a second `jdoe` gets `jdoe2`. A prefix is at most 12
characters, which leaves a storage account (24 at most) room for a name.

It is a plain Azure Policy deny, `floci-az-naming`, assigned at the tenant root management group, so only admins
can change or remove it, and the owner of a subscription cannot exempt it. It is enforced on every create and
update, as Azure Policy is: a resource created before the policy, with a name that does not fit, keeps running but
is refused any change until it is recreated under a fitting name. A refused request answers `403
RequestDisallowedByPolicy`, with a message saying what the name must start with. Resource groups and resources
whose names are unique within their resource group are not covered.

floci-az keeps the assignment's `prefixes` parameter current: at startup, and whenever a person's first request
creates their subscription.

## What access mode serves

Every ARM request is served, behind RBAC. On the data planes, access mode serves the services that verify their
callers, and keeps the others off until they do (the startup log says which):

| Served | Off for now |
|---|---|
| Blob, Queue, Table, Data Lake, Key Vault, Functions, Microsoft Graph, Entra ID | Cosmos DB, App Configuration, AI Search, Service Bus and Event Hubs (HTTP), Event Grid, SignalR, App Service, Container Apps, API Management, Container Registry, Monitor, Email, IoT Hub, Managed HSM |

## Limits

- An assignment with an ABAC condition grants nothing, because the condition is not evaluated. Deny assignments
  and custom roles are not served.
- A role only at a resource group does not let its holder list subscription-wide collections, which Azure answers
  with the readable subset.
- A queue or table **service** SAS is refused, since its signature is not checked yet. An account SAS works, but
  its permissions and resource types are not checked for queues and tables.
- A Key Vault access policy for a compound identity (`applicationId` set) grants nothing.
- Management groups and tenant-level reads are visible to everyone signed in.
- Workloads that run containers (AKS, ACI, Container Apps, App Service, VMs, Functions) run on floci-az's Docker
  host, which every team shares. Keep them mocked, or run floci-az on a host of its own.
