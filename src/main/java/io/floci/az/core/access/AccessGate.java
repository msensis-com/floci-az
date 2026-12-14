package io.floci.az.core.access;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.MediaTypes;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The checks access mode ({@code floci-az.access.enabled}) puts in front of every request, before any handler runs.
 * With access mode off every check passes, and floci-az answers exactly as it always has.
 *
 * <ul>
 *   <li>Emulator endpoints ({@code /_floci/*}, {@code /_admin/*}) need a token of a member of the admin group, except
 *       the health and certificate endpoints a load balancer or a client's trust setup reads.</li>
 *   <li>Managed identity endpoints answer only callers on an internal network, never a request a reverse proxy
 *       forwarded.</li>
 *   <li>A data-plane request reaches only a handler that verifies its callers ({@link AccessPolicy#VERIFIED}), or one
 *       that is public in Azure too ({@link AccessPolicy#PUBLIC}), and any Bearer token it carries must be one this
 *       emulator issued. A handler that verifies nobody ({@link AccessPolicy#UNHARDENED}) serves admins only.</li>
 * </ul>
 */
@ApplicationScoped
public class AccessGate {

    private static final Logger LOG = Logger.getLogger(AccessGate.class);

    /**
     * Emulator endpoints anyone may use: liveness, readiness, the public certificate a client trusts, and the
     * pages where a person signs in: the callback the organization's tenant returns them to, and the device code
     * pages.
     */
    static final Set<String> PUBLIC_EMULATOR_PATHS = Set.of(
        "health", "ready", "_floci/health", "_floci/tls-cert", "_floci/ca.pem", "_floci/auth/callback",
        "_floci/auth/device", "_floci/auth/device/confirm");

    /** Headers a reverse proxy adds, which a caller on the internal network has no reason to send. */
    private static final List<String> FORWARDING_HEADERS = List.of("X-Forwarded-For", "Forwarded", "X-Real-IP");

    private final boolean enabled;
    private final Optional<String> adminGroup;
    private final List<NetworkBlock> internalNetworks;
    private final TokenValidator validator;

    @Inject
    public AccessGate(EmulatorConfig config, TokenValidator validator) {
        this(config.access().enabled(), config.access().adminGroup(),
            config.access().internalNetworks().stream().map(NetworkBlock::parse).toList(), validator);
    }

    AccessGate(boolean enabled, Optional<String> adminGroup, List<NetworkBlock> internalNetworks,
               TokenValidator validator) {
        this.enabled = enabled;
        this.adminGroup = adminGroup.filter(group -> !group.isBlank());
        this.internalNetworks = List.copyOf(internalNetworks);
        this.validator = validator;
    }

    public boolean enabled() {
        return enabled;
    }

    /**
     * The refusal for an emulator endpoint ({@code health}, {@code ready}, {@code _floci/*}, {@code _admin*}), or
     * empty when the caller may use it.
     */
    public Optional<Response> checkEmulatorPath(String path, String authorization) {
        if (!enabled || PUBLIC_EMULATOR_PATHS.contains(path)) {
            return Optional.empty();
        }
        return requireAdmin(authorization);
    }

    /** The refusal unless {@code authorization} carries a valid token of a member of the admin group. */
    public Optional<Response> requireAdmin(String authorization) {
        if (!enabled) {
            return Optional.empty();
        }
        Optional<TokenValidator.Rejection> rejection = validator.validate(authorization, audience -> true);
        if (rejection.isPresent()) {
            return Optional.of(unauthenticated(rejection.get().message()));
        }
        if (adminGroup.isEmpty() || !groups(authorization).contains(adminGroup.get())) {
            return Optional.of(error(Response.Status.FORBIDDEN, "AuthorizationFailed",
                "The caller is not a member of the emulator's admin group."));
        }
        return Optional.empty();
    }

    /**
     * The refusal for a managed identity endpoint, which must answer only workloads floci-az runs: the caller is on
     * one of {@code access.internal-networks} and the request did not come through a reverse proxy.
     */
    public Optional<Response> checkInternalOnly(String remoteAddress, HttpHeaders headers) {
        if (!enabled) {
            return Optional.empty();
        }
        boolean forwarded = FORWARDING_HEADERS.stream().anyMatch(name -> headers.getHeaderString(name) != null);
        boolean internal = remoteAddress != null
            && internalNetworks.stream().anyMatch(block -> block.contains(remoteAddress));
        if (forwarded || !internal) {
            LOG.warnv("Refused a managed identity request from {0} (forwarded: {1})", remoteAddress, forwarded);
            return Optional.of(error(Response.Status.FORBIDDEN, "AuthorizationFailed",
                "Managed identity endpoints answer only workloads on the emulator's internal network."));
        }
        return Optional.empty();
    }

    /**
     * The refusal for a request a handler is about to serve, or empty to serve it.
     *
     * @param policy        what the handler declares for {@code serviceType}
     * @param armGated      whether the request runs the ARM request gate, which checks its token itself
     * @param serviceType   the service being called, for the refusal's message
     * @param authorization the request's {@code Authorization} header, or null
     * @param audiences     the audiences a Bearer token may be issued for; empty accepts any
     */
    public Optional<Response> checkServiceRequest(AccessPolicy policy, boolean armGated, String serviceType,
                                                  String authorization, Set<String> audiences) {
        if (!enabled || armGated) {
            return Optional.empty();
        }
        return switch (policy) {
            case PUBLIC -> Optional.empty();
            // An admin may do anything anyway, so a data plane that checks nobody is safe to serve to one.
            case UNHARDENED -> isBearer(authorization) && validator.validate(authorization, audience -> true).isEmpty()
                    && isAdmin(authorization)
                ? Optional.empty()
                : Optional.of(error(Response.Status.SERVICE_UNAVAILABLE, "ServiceDisabled", "The " + serviceType
                    + " data plane is served to admins only in access mode: it does not verify its callers yet."));
            case VERIFIED -> isBearer(authorization) ? bearerRejection(authorization, audiences) : Optional.empty();
            case BEARER -> authorization == null || authorization.isBlank() ? Optional.empty()
                : isBearer(authorization) ? bearerRejection(authorization, audiences)
                : Optional.of(unauthenticated("The " + serviceType + " data plane accepts only Bearer tokens."));
        };
    }

    private static boolean isBearer(String authorization) {
        return authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7);
    }

    /** A Bearer token must be one this emulator issued, for one of the service's audiences. */
    private Optional<Response> bearerRejection(String authorization, Set<String> audiences) {
        Set<String> accepted = audiences.stream().map(AccessGate::withoutTrailingSlash).collect(Collectors.toSet());
        return validator.validate(authorization,
                audience -> accepted.isEmpty() || accepted.contains(withoutTrailingSlash(audience)))
            .map(rejection -> unauthenticated(rejection.message()));
    }

    private static String withoutTrailingSlash(String audience) {
        String lower = audience.toLowerCase(Locale.ROOT);
        return lower.endsWith("/") ? lower.substring(0, lower.length() - 1) : lower;
    }

    /**
     * Whether a token the gate already accepted belongs to a member of the admin group. Only meaningful in access
     * mode; with it off nobody is an admin, since nothing asks.
     */
    public boolean isAdmin(String authorization) {
        return enabled && adminGroup.isPresent() && groups(authorization).contains(adminGroup.get());
    }

    private static List<String> groups(String authorization) {
        Object groups = BearerClaims.parse(authorization).values().get("groups");
        if (groups instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    private static Response unauthenticated(String message) {
        return Response.fromResponse(error(Response.Status.UNAUTHORIZED, "AuthenticationFailed", message))
            .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
            .build();
    }

    private static Response error(Response.Status status, String code, String message) {
        return Response.status(status)
            .type(MediaTypes.APPLICATION_JSON_UTF8)
            .header("x-ms-error-code", code)
            .entity(Map.of("error", Map.of("code", code, "message", message)))
            .build();
    }
}
