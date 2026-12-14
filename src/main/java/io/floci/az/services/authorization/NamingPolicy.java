package io.floci.az.services.authorization;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.config.EmulatorConfig.TeamConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.JacksonConfig;
import io.floci.az.core.SyntheticHttpHeaders;
import io.floci.az.core.arm.ArmResourceType;
import io.floci.az.core.arm.ArmTypeRegistry;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.core.directory.Subscription;
import io.floci.az.services.policy.PolicyHandler;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The naming convention of a shared instance, as an Azure Policy deny: a globally named resource (a site, a storage
 * account, a key vault, ...) must start with its subscription's prefix, so people sharing one floci-az do not take
 * each other's names. A personal subscription's prefix is its owner's mail alias in lowercase letters and digits; a
 * team's is configured. A subscription without one, such as the admins' default subscription, is not covered.
 * <p>
 * It is plain Azure Policy: one custom definition and one assignment at the tenant root management group, which only
 * admins may change. The assignment's {@code prefixes} parameter maps each subscription id to its prefix, and floci-az
 * keeps it current: at startup from the teams and the personal subscriptions it holds, and whenever a person's first
 * request creates their subscription. Two subscriptions never share a prefix (a second {@code jdoe} gets
 * {@code jdoe2}), and a name that starts with another subscription's longer prefix is refused too, so the owner of
 * {@code jo} cannot take the names of {@code jordan}.
 */
@ApplicationScoped
public class NamingPolicy {

    private static final Logger LOG = Logger.getLogger(NamingPolicy.class);
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    static final String NAME = "floci-az-naming";
    /** Leaves a storage account, at most 24 characters, room for a name after the prefix. */
    static final int MAX_PREFIX_LENGTH = 12;
    private static final String PERSONAL = "Personal (";
    private static final String API_VERSION = "2023-04-01";

    private final EmulatorConfig config;
    private final AzureDirectory directory;
    private final PolicyHandler policies;
    private final ArmTypeRegistry types;

    @Inject
    public NamingPolicy(EmulatorConfig config, AzureDirectory directory, PolicyHandler policies,
                        ArmTypeRegistry types) {
        this.config = config;
        this.directory = directory;
        this.policies = policies;
        this.types = types;
    }

    void onStart(@Observes StartupEvent event) {
        if (enabled()) {
            ensure();
        }
    }

    public boolean enabled() {
        return config.access().enabled() && config.access().namingPolicy();
    }

    /** Gives a person's new subscription its prefix, and puts the policy back if a reset removed it. */
    public void personalSubscriptionCreated() {
        if (enabled()) {
            ensure();
        }
    }

    /** Writes the definition, and the assignment with every subscription's prefix. */
    synchronized void ensure() {
        Map<String, String> prefixes = currentPrefixes();
        for (TeamConfig team : config.access().teams()) {
            team.prefix().map(NamingPolicy::letterAndDigits).filter(prefix -> !prefix.isEmpty())
                .ifPresent(prefix -> prefixes.put(team.subscriptionId().toLowerCase(Locale.ROOT), prefix));
        }
        for (Subscription subscription : directory.subscriptions()) {
            String id = subscription.id().toLowerCase(Locale.ROOT);
            String alias = personalAlias(subscription.displayName());
            if (!prefixes.containsKey(id) && alias != null) {
                prefixes.put(id, distinct(alias, prefixes));
            }
        }
        put(definitionPath(), definition());
        put(assignmentPath(), assignment(prefixes));
        LOG.debugv("Naming policy: {0} subscription prefix(es)", prefixes.size());
    }

    /** The mail alias of a personal subscription's owner, from the name floci-az gave it; null for any other. */
    static String personalAlias(String displayName) {
        if (displayName == null || !displayName.startsWith(PERSONAL) || !displayName.endsWith(")")) {
            return null;
        }
        String owner = displayName.substring(PERSONAL.length(), displayName.length() - 1);
        int at = owner.indexOf('@');
        if (at <= 0) {
            // An object id, or an app's id: no alias to make a readable prefix of.
            return null;
        }
        String alias = letterAndDigits(owner.substring(0, at));
        return alias.isEmpty() ? null : alias;
    }

    /** {@code candidate}, at most {@link #MAX_PREFIX_LENGTH} long and held by no other subscription. */
    static String distinct(String candidate, Map<String, String> inUse) {
        String base = candidate.length() > MAX_PREFIX_LENGTH ? candidate.substring(0, MAX_PREFIX_LENGTH) : candidate;
        String prefix = base;
        for (int n = 2; inUse.containsValue(prefix); n++) {
            String suffix = Integer.toString(n);
            prefix = base.substring(0, Math.min(base.length(), MAX_PREFIX_LENGTH - suffix.length())) + suffix;
        }
        return prefix;
    }

    private static String letterAndDigits(String value) {
        return value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    /** The prefixes the stored assignment already gives, so a person keeps theirs across restarts. */
    private Map<String, String> currentPrefixes() {
        Map<String, String> prefixes = new LinkedHashMap<>();
        Response response = policies.handle(request("GET", assignmentPath(), null));
        if (response.getStatus() == 200 && response.getEntity() instanceof Map<?, ?> assignment
                && assignment.get("properties") instanceof Map<?, ?> properties
                && properties.get("parameters") instanceof Map<?, ?> parameters
                && parameters.get("prefixes") instanceof Map<?, ?> parameter
                && parameter.get("value") instanceof Map<?, ?> stored) {
            stored.forEach((id, prefix) -> prefixes.put(String.valueOf(id), String.valueOf(prefix)));
        }
        return prefixes;
    }

    private void put(String path, Map<String, Object> body) {
        Response response = policies.handle(request("PUT", path, MAPPER.writeValueAsBytes(body)));
        if (response.getStatus() / 100 != 2) {
            LOG.errorv("Naming policy: PUT {0} answered {1}: {2}", path, response.getStatus(), response.getEntity());
        }
    }

    /**
     * A request floci-az makes as itself, straight to the policy handler: it is the system's own policy, which no
     * caller's rights would let it write at the management group.
     */
    private static AzureRequest request(String method, String path, byte[] body) {
        InputStream stream = body == null ? InputStream.nullInputStream() : new ByteArrayInputStream(body);
        return new AzureRequest(method, "arm", "policy", path,
            new SyntheticHttpHeaders(Map.of("Content-Type", "application/json")), stream,
            Map.of("api-version", API_VERSION), Map.of(), null, false, null, null, path, "api-version=" + API_VERSION,
            null);
    }

    private String scope() {
        return "providers/Microsoft.Management/managementGroups/" + directory.defaultTenantId();
    }

    private String definitionPath() {
        return scope() + "/providers/Microsoft.Authorization/policyDefinitions/" + NAME;
    }

    private String assignmentPath() {
        return scope() + "/providers/Microsoft.Authorization/policyAssignments/" + NAME;
    }

    /** Every top-level resource type whose name is unique across the instance. */
    List<String> globallyNamedTypes() {
        List<String> names = new ArrayList<>();
        for (ArmResourceType type : types.types()) {
            if (type.globalName().declared() && !type.typePath().contains("/")) {
                names.add(type.namespace() + "/" + type.typePath());
            }
        }
        names.sort(String.CASE_INSENSITIVE_ORDER);
        return names;
    }

    private Map<String, Object> definition() {
        String prefix = "coalesce(tryGet(parameters('prefixes'), subscription().subscriptionId), '')";
        // Refused: a name without the subscription's prefix, or one that starts with another subscription's longer
        // prefix, which belongs to that subscription.
        Map<String, Object> othersPrefix = Map.of(
            "count", Map.of("value", "[parameters('prefixList')]", "name", "prefix",
                "where", Map.of("allOf", List.of(
                    Map.of("value", "[current('prefix')]", "notEquals", "[" + prefix + "]"),
                    Map.of("field", "name", "like", "[concat(current('prefix'), '*')]")))),
            "greater", 0);
        Map<String, Object> rule = Map.of(
            "if", Map.of("allOf", List.of(
                Map.of("field", "type", "in", "[parameters('types')]"),
                Map.of("value", "[length(" + prefix + ")]", "greater", 0),
                Map.of("anyOf", List.of(
                    Map.of("field", "name", "notLike", "[concat(" + prefix + ", '*')]"),
                    othersPrefix)))),
            "then", Map.of("effect", "deny"));
        return Map.of("properties", Map.of(
            "displayName", "Globally named resources start with their subscription's prefix",
            "description", "Kept by floci-az: a personal subscription's prefix is its owner's mail alias in letters "
                + "and digits, a team's is configured.",
            "policyType", "Custom",
            "mode", "Indexed",
            "metadata", Map.of("category", "General"),
            "parameters", Map.of(
                "prefixes", Map.of("type", "Object", "metadata", Map.of("displayName", "Prefix by subscription id")),
                "prefixList", Map.of("type", "Array", "metadata", Map.of("displayName", "Every prefix in use")),
                "types", Map.of("type", "Array", "metadata", Map.of("displayName", "Globally named resource types"))),
            "policyRule", rule));
    }

    private Map<String, Object> assignment(Map<String, String> prefixes) {
        return Map.of("properties", Map.of(
            "displayName", "Globally named resources start with their subscription's prefix",
            "policyDefinitionId", "/" + definitionPath(),
            "parameters", Map.of(
                "prefixes", Map.of("value", prefixes),
                "prefixList", Map.of("value", List.copyOf(new LinkedHashSet<>(prefixes.values()))),
                "types", Map.of("value", globallyNamedTypes())),
            "nonComplianceMessages", List.of(Map.of("message",
                "On this shared floci-az, a globally named resource must start with its subscription's prefix: "
                    + "in a personal subscription its owner's mail alias in letters and digits "
                    + "(j.doe@example.com gives jdoe, as in jdoe-api), in a team's subscription the "
                    + "team's prefix."))));
    }
}
