package io.floci.az.services.authorization;

import io.floci.az.core.AzureRequest;
import io.floci.az.core.arm.ArmResourceId;
import io.floci.az.core.arm.GlobalNameRegistry;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.authorization.AccessEvaluator.Caller;
import io.floci.az.services.keyvault.KeyVaultArmService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.HttpHeaders;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Who may use a Bearer token on a data plane in access mode, as Azure decides it: the resource the request reaches
 * is found through the ARM resource that owns its name, and the caller's roles there must grant the data action, or
 * for a Key Vault that uses access policies, one of its policies must grant the permission. Holding Owner or
 * Contributor is not enough, as in Azure: those roles manage the resource, and reading its data takes a data role
 * (Storage Blob Data Reader, Key Vault Secrets User, ...). A resource with no ARM owner, made on the data plane alone,
 * is reachable by admins only.
 *
 * <p>Shared keys and SAS need none of this: their keys come from {@code listKeys}, which RBAC already guards.
 */
@ApplicationScoped
public class DataPlaneAuthorizer {

    private static final String STORAGE = "Microsoft.Storage/storageAccounts/";
    private static final String VAULT = "Microsoft.KeyVault/vaults/";

    private final AccessEvaluator access;
    private final GlobalNameRegistry names;
    private final AzureDirectory directory;
    private final KeyVaultArmService vaults;

    @Inject
    public DataPlaneAuthorizer(AccessEvaluator access, GlobalNameRegistry names, AzureDirectory directory,
                               KeyVaultArmService vaults) {
        this.access = access;
        this.names = names;
        this.directory = directory;
        this.vaults = vaults;
    }

    // ── Storage ─────────────────────────────────────────────────────────────────

    /** Why the Bearer caller may not make this Blob, Queue or Table request; empty when they may. */
    public Optional<String> storageRefusal(AzureRequest request) {
        if (!access.enabled()) {
            return Optional.empty();
        }
        Caller caller = caller(request);
        if (caller.admin()) {
            return Optional.empty();
        }
        Optional<ArmResourceId> owner = names.owner(cloud(request), CloudSuffix.BLOB, request.accountName());
        if (owner.isEmpty()) {
            return Optional.of("No storage account named '" + request.accountName()
                + "' exists in Azure Resource Manager.");
        }
        Permission needed = storagePermission(request);
        boolean granted = needed.data()
            ? access.allowsData(caller, owner.get().id(), needed.action())
            : access.allows(caller, owner.get().id(), needed.action());
        return granted ? Optional.empty() : Optional.of("This request is not authorized to perform this operation "
            + "using this permission: the caller's roles on " + owner.get().id() + " do not grant " + needed.action()
            + ". A data role such as Storage Blob Data Contributor grants it; Owner and Contributor do not.");
    }

    /** An action to check: a data action against a role's data actions, or a control one against its actions. */
    record Permission(String action, boolean data) {
    }

    static Permission storagePermission(AzureRequest request) {
        String verb = verb(request.method());
        String path = trimSlashes(request.resourcePath());
        Map<String, String> query = request.queryParams();
        String comp = query.getOrDefault("comp", "");
        return switch (request.serviceType()) {
            case "queue" -> queuePermission(path, comp, verb, request.method());
            case "table" -> tablePermission(path, verb, request.method());
            default -> blobPermission(path, query, comp, verb);
        };
    }

    private static Permission blobPermission(String path, Map<String, String> query, String comp, String verb) {
        if (path.isEmpty()) {
            if ("userdelegationkey".equals(comp)) {
                return new Permission(STORAGE + "blobServices/generateUserDelegationKey/action", false);
            }
            if ("list".equals(comp)) {
                return new Permission(STORAGE + "blobServices/containers/read", false);
            }
            if ("blobs".equals(comp) || "batch".equals(comp)) {
                return new Permission(STORAGE + "blobServices/containers/blobs/" + verb, true);
            }
            return new Permission(STORAGE + "blobServices/" + verb, false);
        }
        boolean containerOnly = !path.contains("/");
        if (containerOnly && "container".equals(query.get("restype")) && !"list".equals(comp)
                && !"batch".equals(comp) && !"blobs".equals(comp)) {
            return new Permission(STORAGE + "blobServices/containers/" + verb, false);
        }
        return new Permission(STORAGE + "blobServices/containers/blobs/" + verb, true);
    }

    private static Permission queuePermission(String path, String comp, String verb, String method) {
        if (path.isEmpty()) {
            return "list".equals(comp) ? new Permission(STORAGE + "queueServices/queues/read", false)
                : new Permission(STORAGE + "queueServices/" + verb, false);
        }
        if (!path.contains("/")) {
            // The queue itself; its metadata and ACL are queue operations too.
            return new Permission(STORAGE + "queueServices/queues/" + verb, false);
        }
        String messages = STORAGE + "queueServices/queues/messages/";
        return switch (method.toUpperCase(Locale.ROOT)) {
            case "POST" -> new Permission(messages + "add/action", true);
            case "GET", "HEAD" -> new Permission(messages + "read", true);
            case "DELETE" -> new Permission(messages + "delete", true);
            default -> new Permission(messages + "write", true);
        };
    }

    private static Permission tablePermission(String path, String verb, String method) {
        if (path.isEmpty() || path.startsWith("Tables")) {
            return new Permission(STORAGE + "tableServices/tables/" + verb, false);
        }
        String entities = STORAGE + "tableServices/tables/entities/";
        if (path.equals("$batch")) {
            return new Permission(entities + "write", true);
        }
        return switch (method.toUpperCase(Locale.ROOT)) {
            case "POST" -> new Permission(entities + "add/action", true);
            case "GET", "HEAD" -> new Permission(entities + "read", true);
            case "DELETE" -> new Permission(entities + "delete", true);
            default -> new Permission(entities + "write", true);
        };
    }

    // ── Key Vault ───────────────────────────────────────────────────────────────

    /**
     * Why the Bearer caller may not make this Key Vault request; empty when they may. {@code routePath} is the
     * request path under the vault ({@code secrets/name}).
     */
    public Optional<String> keyVaultRefusal(AzureRequest request, String account, boolean hsm, String routePath) {
        if (!access.enabled()) {
            return Optional.empty();
        }
        Caller caller = caller(request);
        if (caller.admin()) {
            return Optional.empty();
        }
        if (hsm) {
            return Optional.of("Managed HSM local RBAC is not served in access mode; only admins may use an HSM.");
        }
        Optional<ArmResourceId> owner = names.owner(cloud(request), CloudSuffix.KEYVAULT, account);
        Optional<Map<String, Object>> properties = owner.flatMap(vaults::vaultProperties);
        if (owner.isEmpty() || properties.isEmpty()) {
            return Optional.of("No key vault named '" + account + "' exists in Azure Resource Manager.");
        }
        String path = trimSlashes(routePath);
        if (path.isEmpty()) {
            // The root probe names nothing in the vault.
            return Optional.empty();
        }
        String[] segments = path.split("/");
        String kind = objectKind(segments[0]);
        if (kind == null) {
            return Optional.of("Operation " + segments[0] + " is not permitted on this vault in access mode.");
        }
        String operation = operation(kind, segments, request.method());
        boolean rbac = Boolean.TRUE.equals(properties.get().get("enableRbacAuthorization"));
        boolean granted = rbac
            ? access.allowsData(caller, owner.get().id(), rbacAction(kind, operation))
            : accessPolicyGrants(caller, properties.get(), kind, operation);
        return granted ? Optional.empty() : Optional.of("The user, group or application '" + caller.objectId()
            + "' does not have " + kind + " " + operation + " permission on key vault '" + account + "'"
            + (rbac ? ": no role assignment grants " + rbacAction(kind, operation) + "."
                : ": no access policy grants it."));
    }

    /** {@code secrets}, {@code keys} or {@code certificates}, for the path's first segment; null for any other. */
    private static String objectKind(String segment) {
        String lower = segment.toLowerCase(Locale.ROOT);
        if (lower.endsWith("secrets")) {
            return "secrets";
        }
        if (lower.endsWith("keys")) {
            return "keys";
        }
        if (lower.endsWith("certificates")) {
            return "certificates";
        }
        return null;
    }

    /** The access-policy permission a request needs: get, list, set, delete, recover, purge, a key operation, ... */
    static String operation(String kind, String[] segments, String method) {
        boolean deleted = segments[0].toLowerCase(Locale.ROOT).startsWith("deleted");
        String last = segments[segments.length - 1].toLowerCase(Locale.ROOT);
        String upper = method.toUpperCase(Locale.ROOT);
        if (deleted) {
            return switch (upper) {
                case "DELETE" -> "purge";
                case "POST" -> "recover";
                default -> segments.length == 1 ? "list" : "get";
            };
        }
        if (upper.equals("GET") || upper.equals("HEAD")) {
            return segments.length == 1 || last.equals("versions") ? "list" : "get";
        }
        if (upper.equals("DELETE")) {
            return "delete";
        }
        if (kind.equals("secrets")) {
            return switch (last) {
                case "backup" -> "backup";
                case "restore" -> "restore";
                default -> "set";
            };
        }
        if (upper.equals("POST") && segments.length > 1) {
            // keys/{name}/{version}/encrypt, keys/{name}/create, certificates/{name}/import, ...
            return last;
        }
        return upper.equals("PATCH") ? "update" : (kind.equals("keys") ? "import" : "create");
    }

    private static String rbacAction(String kind, String operation) {
        return switch (kind) {
            case "secrets" -> switch (operation) {
                case "get" -> VAULT + "secrets/getSecret/action";
                case "list" -> VAULT + "secrets/readMetadata/action";
                case "set" -> VAULT + "secrets/setSecret/action";
                case "delete" -> VAULT + "secrets/delete";
                default -> VAULT + "secrets/" + operation + "/action";
            };
            case "keys" -> switch (operation) {
                case "get", "list" -> VAULT + "keys/read";
                case "update" -> VAULT + "keys/write";
                case "delete" -> VAULT + "keys/delete";
                default -> VAULT + "keys/" + operation + "/action";
            };
            default -> switch (operation) {
                case "get", "list" -> VAULT + "certificates/read";
                case "update" -> VAULT + "certificates/write";
                case "delete" -> VAULT + "certificates/delete";
                default -> VAULT + "certificates/" + operation + "/action";
            };
        };
    }

    private static boolean accessPolicyGrants(Caller caller, Map<String, Object> properties, String kind,
                                              String operation) {
        if (!(properties.get("accessPolicies") instanceof List<?> policies)) {
            return false;
        }
        for (Object entry : policies) {
            if (!(entry instanceof Map<?, ?> policy) || policy.get("applicationId") != null
                    || !caller.principals().contains(String.valueOf(policy.get("objectId")).toLowerCase(Locale.ROOT))) {
                // A compound identity (applicationId set) needs both the user and the app; it is not honoured here.
                continue;
            }
            if (policy.get("permissions") instanceof Map<?, ?> permissions
                    && permissions.get(kind) instanceof List<?> granted
                    && granted.stream().map(value -> String.valueOf(value).toLowerCase(Locale.ROOT))
                        .anyMatch(value -> value.equals("all") || value.equals(operation.toLowerCase(Locale.ROOT)))) {
                return true;
            }
        }
        return false;
    }

    // ── Functions ───────────────────────────────────────────────────────────────

    /**
     * Why the caller may not use function app {@code appName} for {@code action} ({@code Microsoft.Web/sites/read},
     * {@code .../write}, {@code .../delete}); empty when they may. The app is the ARM site of the same name, and the
     * caller's roles there decide, as they decide for its Kudu deployments in Azure. An app with no ARM site, made on
     * the Functions API alone, is for admins only. Needs a Bearer token: the access gate has already checked it is one
     * the emulator issued.
     */
    public Optional<String> functionAppRefusal(AzureRequest request, String appName, String action) {
        if (!access.enabled()) {
            return Optional.empty();
        }
        String authorization = request.headers() == null ? null
            : request.headers().getHeaderString(HttpHeaders.AUTHORIZATION);
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return Optional.of("This request needs a Bearer token: sign in with az login, or use the console.");
        }
        Caller caller = caller(request);
        if (caller.admin()) {
            return Optional.empty();
        }
        Optional<ArmResourceId> owner = names.owner(cloud(request), CloudSuffix.WEB, appName);
        if (owner.isEmpty()) {
            return Optional.of("No function app named '" + appName + "' exists in Azure Resource Manager: create it "
                + "there first (Microsoft.Web/sites, kind functionapp).");
        }
        return access.allows(caller, owner.get().id(), action) ? Optional.empty()
            : Optional.of("The caller's roles on " + owner.get().id() + " do not grant " + action + ".");
    }

    /** Whether access mode is on, so the data planes that ask this class check their callers. */
    public boolean enabled() {
        return access.enabled();
    }

    // ── Shared ──────────────────────────────────────────────────────────────────

    private Caller caller(AzureRequest request) {
        return access.caller(request.headers() == null ? null
            : request.headers().getHeaderString(HttpHeaders.AUTHORIZATION));
    }

    private CloudProfile cloud(AzureRequest request) {
        return request.scope() != null && request.scope().cloud() != null ? request.scope().cloud()
            : directory.defaultCloud();
    }

    private static String verb(String method) {
        return switch (method == null ? "GET" : method.toUpperCase(Locale.ROOT)) {
            case "GET", "HEAD" -> "read";
            case "DELETE" -> "delete";
            default -> "write";
        };
    }

    private static String trimSlashes(String path) {
        String trimmed = path == null ? "" : path;
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1);
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
