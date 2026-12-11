package io.floci.az.services.entra;

import io.floci.az.services.entra.DirectoryReader.DirectoryUser;
import io.floci.az.services.entra.EntraModels.DeviceAuthorization;
import io.floci.az.services.entra.EntraModels.RefreshToken;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.util.Optional;

/**
 * {@code grant_type=urn:ietf:params:oauth:grant-type:device_code}: the device's poll for a device code sign-in
 * ({@link DeviceCodeEndpoint}). Pending until the person has signed in at the organization's tenant and confirmed;
 * then the tokens, once. Served in access mode only.
 */
@ApplicationScoped
public class DeviceCodeGrant implements GrantHandler {

    static final String GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

    private final UpstreamSignIn signIn;
    private final EntraStore store;
    private final DirectoryReader directory;
    private final TokenIssuer tokenIssuer;
    private final UserTokenClaims userClaims;
    private final EntraResponses responses;

    @Inject
    public DeviceCodeGrant(UpstreamSignIn signIn, EntraStore store, DirectoryReader directory,
                           TokenIssuer tokenIssuer, UserTokenClaims userClaims, EntraResponses responses) {
        this.signIn = signIn;
        this.store = store;
        this.directory = directory;
        this.tokenIssuer = tokenIssuer;
        this.userClaims = userClaims;
        this.responses = responses;
    }

    @Override
    public String grantType() {
        return GRANT_TYPE;
    }

    @Override
    public boolean available() {
        return signIn.enabled();
    }

    @Override
    public Response handle(TokenRequest request) {
        String deviceCode = request.form().getOrDefault("device_code", request.form().get("code"));
        if (deviceCode == null || deviceCode.isBlank()) {
            return responses.error(AadstsError.MISSING_REQUIRED_PARAMETER, "device_code");
        }
        Optional<DeviceAuthorization> found = store.deviceAuthorization(deviceCode);
        if (found.isEmpty() || !found.get().clientId().equals(request.clientId())
                || !found.get().tenantId().equals(request.tenantId())) {
            return responses.error(AadstsError.DEVICE_CODE_INVALID);
        }
        DeviceAuthorization device = found.get();
        if (device.expiresAt().isBefore(Instant.now())) {
            store.consumeDeviceAuthorization(deviceCode);
            return responses.error(AadstsError.DEVICE_CODE_EXPIRED);
        }
        if (device.declined()) {
            store.consumeDeviceAuthorization(deviceCode);
            return responses.error(AadstsError.DEVICE_AUTHORIZATION_DECLINED);
        }
        if (!device.approved()) {
            return responses.error(AadstsError.DEVICE_AUTHORIZATION_PENDING);
        }
        if (store.consumeDeviceAuthorization(deviceCode).isEmpty()) {
            return responses.error(AadstsError.DEVICE_CODE_INVALID);
        }
        DirectoryUser user = directory.user(device.directoryTenantId(), device.signedInUser()).orElse(null);
        if (user == null) {
            return responses.error(AadstsError.CODE_UNKNOWN_USER);
        }
        String scope = device.scope();
        String appId = request.appId();
        String audience = request.v2() ? Scopes.delegatedAudience(scope).orElse(appId)
            : Scopes.firstScope(scope, request.baseUrl());
        String accessToken = tokenIssuer.issue(new TokenIssuer.TokenSpec(request.tenantId(), request.issuer(),
                audience, user.id(), user.id(), appId, Scopes.delegatedScopes(scope), request.tokenVersion(), null,
                request.lifetimeSeconds()),
            userClaims.of(request.tokenVersion(), device.directoryTenantId(), user.id(), user.userPrincipalName()));
        String idToken = Scopes.values(scope).contains("openid") ? tokenIssuer.issueIdToken(new TokenIssuer.TokenSpec(
                request.tenantId(), request.issuer(), appId, user.id(), user.id(), appId, Scopes.normalize(scope),
                request.tokenVersion(), null, request.lifetimeSeconds()), null, user.displayName(),
            user.userPrincipalName(), user.mail()) : null;
        String refreshToken = null;
        if (request.v2() && Scopes.values(scope).contains("offline_access")) {
            refreshToken = store.issueRefreshToken(new RefreshToken(request.tenantId(), device.directoryTenantId(),
                device.clientId(), user.id(), scope, false, false, userClaims.refreshTokenExpiry(false)));
        }
        String clientInfo = "1".equals(request.form().get("client_info"))
            ? responses.clientInfo(user.id(), device.directoryTenantId()) : null;
        return responses.token(accessToken, idToken, request.lifetimeSeconds(), Scopes.normalize(scope), clientInfo,
            refreshToken);
    }
}
