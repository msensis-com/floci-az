package io.floci.az.services.entra;

import io.floci.az.config.EmulatorConfig;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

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
    private final DirectoryReader directory;

    @Inject
    public UserTokenClaims(EmulatorConfig config, DirectoryReader directory) {
        this(config.access().enabled(), directory);
    }

    UserTokenClaims(boolean accessMode, DirectoryReader directory) {
        this.accessMode = accessMode;
        this.directory = directory;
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
