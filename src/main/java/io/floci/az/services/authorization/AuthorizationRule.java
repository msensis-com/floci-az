package io.floci.az.services.authorization;

import io.floci.az.core.AzureRequest;
import io.floci.az.core.SyntheticHttpHeaders;
import io.floci.az.core.arm.ArmCall;
import io.floci.az.core.arm.ArmErrors;
import io.floci.az.core.arm.ArmRequestRule;
import io.floci.az.core.arm.ArmResourceId;
import io.floci.az.core.arm.ArmVerdict;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.authorization.AccessEvaluator.Caller;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.HttpHeaders;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Azure RBAC on every ARM request in access mode: the caller's roles at the request's scope or above must grant the
 * action, or the request is refused with {@code 403 AuthorizationFailed} before anything else happens to it.
 *
 * <p>The action is read off the request the way ARM names it: {@code {type}/read} for a GET,
 * {@code {type}/write} for a PUT or PATCH, {@code {type}/delete} for a DELETE, and {@code {type}/{action}/action}
 * for a POST ({@code Microsoft.Storage/storageAccounts/listKeys/action}). Reading a subscription needs a role
 * anywhere in it, as Azure lists a subscription to anyone who has one. Tenant-level reads are open to everyone
 * signed in; tenant-level writes (management groups, tenant-scope policy) are for admins.
 *
 * <p>Runs first, before the token rule: it judges only a token the emulator issued, and leaves any other to the token
 * rule's {@code 401}, and a subscription the directory does not hold to the subscription rule's {@code 404}.
 * Requests the emulator makes to itself without a caller's token (background scans) are not judged; those that carry
 * one (a deployment creating its resources) are judged as that caller, as ARM judges a deployment's resources.
 */
@ApplicationScoped
public class AuthorizationRule implements ArmRequestRule {

    private static final Logger LOG = Logger.getLogger(AuthorizationRule.class);
    public static final int ORDER = -2;
    private static final Set<String> READS = Set.of("GET", "HEAD");
    private static final String RESOURCE_GRAPH = "microsoft.resourcegraph";

    private static final String EXEMPT = "Microsoft.Authorization/policyAssignments/exempt/action";
    private static final String ASSIGNMENTS = "/providers/microsoft.authorization/policyassignments/";

    private final AccessEvaluator evaluator;
    private final TokenValidator validator;
    private final AzureDirectory directory;

    @Inject
    public AuthorizationRule(AccessEvaluator evaluator, TokenValidator validator, AzureDirectory directory) {
        this.evaluator = evaluator;
        this.validator = validator;
        this.directory = directory;
    }

    @Override
    public boolean readsBody() {
        return true;
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public ArmVerdict enter(ArmCall call) {
        AzureRequest request = call.request();
        if (!evaluator.enabled() || request == null || request.headers() == null || call.id() == null) {
            return ArmVerdict.proceed();
        }
        String authorization = request.headers().getHeaderString(HttpHeaders.AUTHORIZATION);
        boolean synthetic = request.headers() instanceof SyntheticHttpHeaders;
        if ((synthetic && (authorization == null || authorization.isBlank()))
                || validator.validate(authorization, audience -> true).isPresent()) {
            // A background call the emulator makes for itself, or a token the token rule refuses next.
            return ArmVerdict.proceed();
        }
        Caller caller = evaluator.caller(authorization);
        evaluator.ensurePersonalSubscription(caller);
        ArmResourceId id = call.id();
        String method = call.method() == null ? "GET" : call.method();
        if (id.subscriptionId() == null) {
            return tenantLevel(caller, id, method);
        }
        if (directory.subscription(id.subscriptionId()).isEmpty()) {
            return ArmVerdict.proceed();
        }
        if (isSubscriptionItself(id) && READS.contains(method)) {
            return evaluator.hasAccessWithin(caller, id.subscriptionId()) ? ArmVerdict.proceed()
                : refuse(caller, "Microsoft.Resources/subscriptions/read", id.id());
        }
        String action = action(id, method);
        if (!evaluator.allows(caller, id.id(), action)) {
            return refuse(caller, action, id.id());
        }
        String exempted = exemptedAssignmentScope(call);
        if (exempted != null && !evaluator.allows(caller, exempted, EXEMPT)) {
            // As in Azure: an exemption needs the exempt action where the assignment is, so the owner of a
            // subscription cannot exempt it from a policy assigned above it.
            return refuse(caller, EXEMPT, exempted);
        }
        return ArmVerdict.proceed();
    }

    /** The scope of the assignment a policy exemption PUT names, or null for any other request. */
    private static String exemptedAssignmentScope(ArmCall call) {
        ArmResourceId id = call.id();
        if (!"PUT".equals(call.method()) || id.providerNamespace() == null || call.body() == null
                || !"microsoft.authorization".equals(id.providerNamespace().toLowerCase(Locale.ROOT))
                || id.types().isEmpty() || !"policyexemptions".equals(id.types().getLast().toLowerCase(Locale.ROOT))
                || !(call.body().json().get("properties") instanceof Map<?, ?> properties)
                || !(properties.get("policyAssignmentId") instanceof String assignmentId)) {
            return null;
        }
        int at = assignmentId.toLowerCase(Locale.ROOT).lastIndexOf(ASSIGNMENTS);
        return at < 0 ? null : assignmentId.substring(0, at);
    }

    private ArmVerdict tenantLevel(Caller caller, ArmResourceId id, String method) {
        boolean query = "POST".equals(method) && id.providerNamespace() != null
            && id.providerNamespace().toLowerCase(Locale.ROOT).equals(RESOURCE_GRAPH);
        if (READS.contains(method) || query || caller.admin()) {
            // Listings at the tenant answer per caller (subscriptions, Resource Graph); the rest is not per person.
            return ArmVerdict.proceed();
        }
        return refuse(caller, action(id, method), id.id());
    }

    private static boolean isSubscriptionItself(ArmResourceId id) {
        return id.resourceGroup() == null && id.providerNamespace() == null && id.types().isEmpty();
    }

    /** The action ARM checks for {@code method} on {@code id}. */
    static String action(ArmResourceId id, String method) {
        List<String> parts = new ArrayList<>();
        if (id.providerNamespace() != null) {
            parts.add(id.providerNamespace());
            parts.addAll(id.types());
        } else {
            parts.add("Microsoft.Resources");
            if (id.subscriptionId() != null) {
                parts.add("subscriptions");
            }
            if (id.resourceGroup() != null) {
                parts.add("resourceGroups");
            }
            parts.addAll(id.types());
        }
        String type = String.join("/", parts);
        return switch (method) {
            case "GET", "HEAD" -> type + "/read";
            case "PUT", "PATCH" -> type + "/write";
            case "DELETE" -> type + "/delete";
            default -> type + "/action";
        };
    }

    private static ArmVerdict refuse(Caller caller, String action, String scope) {
        String who = caller.displayName() == null ? caller.objectId() : caller.displayName();
        LOG.infov("Refused {0} on {1} to {2}: no role grants it", action, scope, who);
        return ArmVerdict.respond(ArmErrors.error(403, "AuthorizationFailed", "The client '" + who
            + "' with object id '" + caller.objectId() + "' does not have authorization to perform action '" + action
            + "' over scope '" + scope + "' or the scope is invalid. If access was recently granted, please refresh "
            + "your credentials."));
    }
}
