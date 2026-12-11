package io.floci.az.core.auth;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AuthContext;
import io.floci.az.core.AuthType;
import io.floci.az.core.AzureRequest;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * Reads a SAS from the query and checks its time window. An account SAS to a storage service is also checked against
 * the account's keys: the key that signed it is recorded, and with {@code parity-overrides.strict-storage-keys} one
 * no current key signed is refused. The Blob service checks every SAS it serves, signature included, in
 * {@link StorageSasAuthorization}.
 */
@ApplicationScoped
public class SasTokenVerifier implements AuthVerifier {

    private static final Set<String> QUEUE_AND_TABLE = Set.of("queue", "table");
    static final String SERVICE_SAS_UNVERIFIED = "A service SAS for the queue or table service is not accepted in "
        + "access mode, which cannot check its signature yet; use an account SAS, a shared key or a Bearer token.";

    private final StorageAccountKeys keys;
    private final EmulatorConfig config;

    @Inject
    public SasTokenVerifier(StorageAccountKeys keys, EmulatorConfig config) {
        this.keys = keys;
        this.config = config;
    }

    @Override
    public Optional<AuthContext> verify(AzureRequest request) {
        return StorageSasToken.from(request.queryParams())
            .map(sas -> {
                boolean valid = sas.isValidAt(Instant.now());
                if (config.access().enabled() && !sas.isAccountSas()
                        && QUEUE_AND_TABLE.contains(request.serviceType())) {
                    // Their service SAS signatures are not checked yet, so access mode cannot honour one.
                    return new AuthContext(request.accountName(), AuthType.SAS, false, Optional.of(sas),
                        Optional.empty(), Optional.of(SERVICE_SAS_UNVERIFIED));
                }
                if (!sas.isAccountSas() || !SharedKeyAuthVerifier.STORAGE_SERVICES.contains(request.serviceType())
                        || request.accountName() == null) {
                    return new AuthContext(request.accountName(), AuthType.SAS, valid, Optional.of(sas));
                }
                String stringToSign = sas.accountStringToSign(request.accountName());
                Optional<String> signer = keys.signer(request.accountName(), stringToSign, sas.signature());
                Optional<String> failure = signer.isEmpty() && config.strictStorageKeys()
                        ? Optional.of(StorageSasAuthorization.signatureMismatch(stringToSign))
                        : Optional.empty();
                return new AuthContext(request.accountName(), AuthType.SAS, valid && failure.isEmpty(),
                        Optional.of(sas), signer, failure);
            });
    }
}
