package io.floci.az.services.entra;

import io.floci.az.config.EmulatorConfig;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * The claims of an access token issued for a signed-in user: {@link TokenIssuer#userClaims} and, in access mode, the
 * {@code groups} the user directly belongs to, as Entra writes them for an app configured to emit group claims. Access
 * mode reads them to decide who is an admin.
 */
@ApplicationScoped
public class UserTokenClaims {

    private final boolean accessMode;
    private final Duration sessionLifetime;
    private final DirectoryReader directory;

    @Inject
    public UserTokenClaims(EmulatorConfig config, DirectoryReader directory) {
        this(config.access().enabled(), config.access().sessionLifetime(), directory);
    }

    UserTokenClaims(boolean accessMode, Duration sessionLifetime, DirectoryReader directory) {
        this.accessMode = accessMode;
        this.sessionLifetime = sessionLifetime;
        this.directory = directory;
    }

    /**
     * When a refresh token from a new sign-in expires: after {@code access.session-lifetime} in access mode, and
     * Entra's own lifetimes otherwise.
     */
    public Instant refreshTokenExpiry(boolean spa) {
        return accessMode ? Instant.now().plus(sessionLifetime) : RefreshTokenGrant.expiry(spa);
    }

    /** Whether tokens are issued for access mode, where every audience is checked. */
    public boolean accessMode() {
        return accessMode;
    }

    public Map<String, Object> of(String version, String directoryTenantId, String userObjectId,
                                  String userPrincipalName) {
        Map<String, Object> claims = new LinkedHashMap<>(TokenIssuer.userClaims(version, userPrincipalName));
        if (accessMode) {
            claims.put("groups", List.copyOf(new TreeSet<>(directory.memberGroupIds(directoryTenantId, userObjectId))));
        }
        return claims;
    }
}
