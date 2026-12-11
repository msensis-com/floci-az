package io.floci.az.core.auth;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AuthContext;
import io.floci.az.core.AuthType;
import io.floci.az.core.AzureRequest;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;

import java.util.Optional;

@ApplicationScoped
public class AuthPipeline {
    /** Why access mode refuses a storage request that carries no credential. */
    static final String NO_CREDENTIAL = "The request carries no credential. Sign it with an account key or a SAS, or "
        + "send a Bearer token.";

    private final Instance<AuthVerifier> verifiers;
    private final boolean accessMode;

    @Inject
    public AuthPipeline(Instance<AuthVerifier> verifiers, EmulatorConfig config) {
        this.verifiers = verifiers;
        this.accessMode = config.access().enabled();
    }

    public AuthContext resolve(AzureRequest request) {
        for (AuthVerifier verifier : verifiers) {
            Optional<AuthContext> context = verifier.verify(request);
            if (context.isPresent()) {
                return context.get();
            }
        }
        if (accessMode && SharedKeyAuthVerifier.STORAGE_SERVICES.contains(request.serviceType())) {
            // Access mode: a storage request with no credential is refused, as Azure refuses one to a private
            // container. Public-access containers are not served there.
            return new AuthContext(request.accountName(), AuthType.ANONYMOUS, false, Optional.empty(),
                Optional.empty(), Optional.of(NO_CREDENTIAL));
        }
        // Fallback to anonymous
        return new AuthContext(request.accountName(), AuthType.ANONYMOUS, true);
    }
}
