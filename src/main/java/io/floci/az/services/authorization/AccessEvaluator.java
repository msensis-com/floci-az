package io.floci.az.services.authorization;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.access.AccessGate;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.authorization.RoleDefinitionCatalog.Permission;
import io.floci.az.services.authorization.RoleDefinitionCatalog.RoleDefinition;
import io.floci.az.services.entra.DirectoryReader;
import io.floci.az.services.entra.TokenIssuer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Azure RBAC for access mode: whether a caller holds a role that grants an action at a scope.
 *
 * <p>A caller's roles are the role assignments at the scope or above it, made to the caller, to a group they belong
 * to, or (for a service principal) to the principal itself, plus two that access mode implies without storing:
 * {@code Owner} of each team subscription whose group the caller is in, and of the caller's personal subscription.
 * Members of the admin group may do anything. An assignment with an ABAC condition grants nothing here, since the
 * condition is not evaluated: refusing is the safe reading of a role that is only granted under conditions.
 */
@ApplicationScoped
public class AccessEvaluator {

    /** Who is calling, from a token the access gate already accepted. */
    public record Caller(String objectId, String displayName, boolean user, Set<String> principals, boolean admin) {
    }

    private final boolean enabled;
    private final boolean personalSubscriptions;
    private final Map<String, String> teamGroupBySubscription;
    private final RoleAssignmentStore assignments;
    private final DirectoryReader directory;
    private final AzureDirectory azureDirectory;
    private final NamingPolicy naming;
    private final AccessGate gate;
    private final Map<String, Pattern> patterns = new ConcurrentHashMap<>();

    @Inject
    public AccessEvaluator(EmulatorConfig config, RoleAssignmentStore assignments, DirectoryReader directory,
                           AzureDirectory azureDirectory, AccessGate gate, NamingPolicy naming) {
        this.enabled = config.access().enabled();
        this.personalSubscriptions = config.access().personalSubscriptions();
        Map<String, String> teams = new ConcurrentHashMap<>();
        for (EmulatorConfig.TeamConfig team : config.access().teams()) {
            teams.put(team.subscriptionId().toLowerCase(Locale.ROOT), team.groupId().toLowerCase(Locale.ROOT));
        }
        this.teamGroupBySubscription = Map.copyOf(teams);
        this.assignments = assignments;
        this.directory = directory;
        this.azureDirectory = azureDirectory;
        this.gate = gate;
        this.naming = naming;
    }

    public boolean enabled() {
        return enabled;
    }

    /** The caller a validated {@code Authorization} header names. */
    public Caller caller(String authorization) {
        BearerClaims claims = BearerClaims.parse(authorization);
        Set<String> principals = new HashSet<>();
        if (claims.oid() != null) {
            principals.add(claims.oid().toLowerCase(Locale.ROOT));
            for (String group : directory.memberGroupIds(azureDirectory.defaultTenantId(), claims.oid())) {
                principals.add(group.toLowerCase(Locale.ROOT));
            }
        }
        if (claims.values().get("groups") instanceof List<?> groups) {
            groups.forEach(group -> principals.add(String.valueOf(group).toLowerCase(Locale.ROOT)));
        }
        boolean user = claims.upn() != null && !"app".equals(claims.idtyp());
        String name = claims.upn() != null ? claims.upn() : claims.appId();
        return new Caller(claims.oid(), name, user, Set.copyOf(principals), gate.isAdmin(authorization));
    }

    /** The id of a person's own subscription: derived from their object id, so the same on every instance. */
    public static String personalSubscriptionId(String objectId) {
        return TokenIssuer.deterministicGuid("floci-az-personal-subscription:" + objectId.toLowerCase(Locale.ROOT));
    }

    /**
     * Makes sure a person's own subscription exists, when access mode gives people one; a reset or a new instance
     * creates it again on their next request.
     */
    public void ensurePersonalSubscription(Caller caller) {
        if (!enabled || !personalSubscriptions || !caller.user() || caller.objectId() == null) {
            return;
        }
        String id = personalSubscriptionId(caller.objectId());
        if (azureDirectory.subscription(id).isEmpty()) {
            azureDirectory.registerOnFirstUse(id, azureDirectory.defaultTenantId(),
                "Personal (" + (caller.displayName() == null ? caller.objectId() : caller.displayName()) + ")");
            naming.personalSubscriptionCreated();
        }
    }

    /** Whether the caller's roles at {@code scopeId} or above grant the control-plane {@code action}. */
    public boolean allows(Caller caller, String scopeId, String action) {
        if (caller.admin()) {
            return true;
        }
        if (impliedOwner(caller, subscriptionOf(scopeId))) {
            return true;
        }
        return grants(caller, scopeId, permission -> matchesAny(permission.actions(), action)
            && !matchesAny(permission.notActions(), action));
    }

    /** Whether the caller's roles at {@code scopeId} or above grant the data-plane {@code dataAction}. */
    public boolean allowsData(Caller caller, String scopeId, String dataAction) {
        if (caller.admin()) {
            return true;
        }
        return grants(caller, scopeId, permission -> matchesAny(permission.dataActions(), dataAction)
            && !matchesAny(permission.notDataActions(), dataAction));
    }

    /** Whether the caller holds any role in the subscription, at it or anywhere below it. */
    public boolean hasAccessWithin(Caller caller, String subscriptionId) {
        if (caller.admin() || impliedOwner(caller, subscriptionId)) {
            return true;
        }
        String prefix = "/subscriptions/" + subscriptionId.toLowerCase(Locale.ROOT);
        for (Map<String, Object> assignment : assignments.all()) {
            Map<?, ?> properties = properties(assignment);
            String scope = normalized(String.valueOf(properties.get("scope")));
            if (caller.principals().contains(lower(properties.get("principalId")))
                    && properties.get("condition") == null
                    && (scope.equals(prefix) || scope.startsWith(prefix + "/") || scope.equals("/"))) {
                return true;
            }
        }
        return false;
    }

    private boolean impliedOwner(Caller caller, String subscriptionId) {
        if (subscriptionId == null) {
            return false;
        }
        String key = subscriptionId.toLowerCase(Locale.ROOT);
        String team = teamGroupBySubscription.get(key);
        if (team != null && caller.principals().contains(team)) {
            return true;
        }
        return personalSubscriptions && caller.user() && caller.objectId() != null
            && key.equals(personalSubscriptionId(caller.objectId()));
    }

    private boolean grants(Caller caller, String scopeId, Predicate<Permission> granted) {
        String target = normalized(scopeId);
        for (Map<String, Object> assignment : assignments.all()) {
            Map<?, ?> properties = properties(assignment);
            if (!caller.principals().contains(lower(properties.get("principalId")))
                    || properties.get("condition") != null) {
                continue;
            }
            String scope = normalized(String.valueOf(properties.get("scope")));
            if (!(scope.equals("/") || target.equals(scope) || target.startsWith(scope + "/"))) {
                continue;
            }
            Optional<RoleDefinition> role = RoleDefinitionCatalog.byGuid(roleGuid(properties.get("roleDefinitionId")));
            if (role.isPresent() && role.get().permissions().stream().anyMatch(granted)) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesAny(List<String> patternsToMatch, String action) {
        for (String pattern : patternsToMatch) {
            if (patterns.computeIfAbsent(pattern.toLowerCase(Locale.ROOT), AccessEvaluator::compile)
                    .matcher(action.toLowerCase(Locale.ROOT)).matches()) {
                return true;
            }
        }
        return false;
    }

    private static Pattern compile(String pattern) {
        StringBuilder regex = new StringBuilder();
        for (String part : pattern.split("\\*", -1)) {
            if (!regex.isEmpty()) {
                regex.append(".*");
            }
            regex.append(Pattern.quote(part));
        }
        return Pattern.compile(regex.toString());
    }

    private static Map<?, ?> properties(Map<String, Object> assignment) {
        return assignment.get("properties") instanceof Map<?, ?> properties ? properties : Map.of();
    }

    private static String roleGuid(Object roleDefinitionId) {
        String id = String.valueOf(roleDefinitionId);
        return id.substring(id.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
    }

    /** The subscription an ARM id is in, or null for a tenant-level one. */
    static String subscriptionOf(String scopeId) {
        String[] segments = normalized(scopeId).split("/");
        return segments.length > 2 && segments[1].equals("subscriptions") ? segments[2] : null;
    }

    private static String normalized(String scopeId) {
        String lower = scopeId == null ? "" : scopeId.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("/")) {
            lower = "/" + lower;
        }
        while (lower.length() > 1 && lower.endsWith("/")) {
            lower = lower.substring(0, lower.length() - 1);
        }
        return lower;
    }

    private static String lower(Object value) {
        return value == null ? "" : String.valueOf(value).toLowerCase(Locale.ROOT);
    }
}
