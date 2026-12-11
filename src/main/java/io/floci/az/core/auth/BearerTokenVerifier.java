package io.floci.az.core.auth;

import io.floci.az.core.AuthContext;
import io.floci.az.core.AuthType;
import io.floci.az.core.AzureRequest;
import io.floci.az.services.authorization.DataPlaneAuthorizer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.Optional;

@ApplicationScoped
public class BearerTokenVerifier implements AuthVerifier {

    private final DataPlaneAuthorizer authorizer;

    @Inject
    public BearerTokenVerifier(DataPlaneAuthorizer authorizer) {
        this.authorizer = authorizer;
    }

    @Override
    public Optional<AuthContext> verify(AzureRequest request) {
        String authHeader = request.headers().getHeaderString("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            if (SharedKeyAuthVerifier.STORAGE_SERVICES.contains(request.serviceType())) {
                // Access mode: the token passed the access gate; whether its caller may do this is the roles' say.
                Optional<String> refusal = authorizer.storageRefusal(request);
                if (refusal.isPresent()) {
                    return Optional.of(new AuthContext(request.accountName(), AuthType.BEARER, false,
                        Optional.empty(), Optional.empty(), refusal));
                }
            }
            // Outside access mode any Bearer token is accepted, as a local emulator always has.
            return Optional.of(new AuthContext(request.accountName(), AuthType.BEARER, true));
        }
        return Optional.empty();
    }
}
