package io.floci.az.services.entra;

import io.floci.az.core.FormBody;
import io.floci.az.services.entra.EntraModels.DeviceAuthorization;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code POST /{tenant}/oauth2/v2.0/devicecode} (and the v1.0 {@code oauth2/devicecode}): starts a device code
 * sign-in, as {@code az login --use-device-code} does. Served in access mode only, where the person signs in at the
 * organization's tenant on the page this answer names.
 */
@ApplicationScoped
public class DeviceCodeEndpoint implements EntraEndpoint {

    private static final String V2_PATH = "oauth2/v2.0/devicecode";
    private static final String V1_PATH = "oauth2/devicecode";
    /** The page a person enters the user code on, under floci-az's base URL. */
    static final String VERIFICATION_PATH = "_floci/auth/device";
    static final Duration LIFETIME = Duration.ofMinutes(15);
    static final int INTERVAL_SECONDS = 5;
    /** Letters and digits nobody misreads for one another, as Entra's user codes use. */
    private static final char[] USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();

    private final UpstreamSignIn signIn;
    private final EntraStore store;
    private final EntraResponses responses;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public DeviceCodeEndpoint(UpstreamSignIn signIn, EntraStore store, EntraResponses responses) {
        this.signIn = signIn;
        this.store = store;
        this.responses = responses;
    }

    @Override
    public boolean matches(String path) {
        return signIn.enabled() && (path.endsWith(V2_PATH) || path.endsWith(V1_PATH));
    }

    @Override
    public void advertise(EntraRequest request, Map<String, Object> document) {
        if (signIn.enabled()) {
            document.put("device_authorization_endpoint", request.tenantBase() + "/" + V2_PATH);
        }
    }

    @Override
    public Response handle(EntraRequest request) {
        Map<String, String> form = FormBody.parse(request.request().bodyStream());
        String clientId = form.get("client_id");
        if (clientId == null || clientId.isBlank()) {
            return responses.error(AadstsError.MISSING_CLIENT_ID);
        }
        if (!signIn.isPublicClient(clientId) && !signIn.clientRegistered(request.directoryTenantId(), clientId)) {
            return responses.error(AadstsError.APPLICATION_NOT_FOUND, clientId, request.tenantId());
        }
        String scope = form.getOrDefault("scope", form.get("resource"));
        DeviceAuthorization device = new DeviceAuthorization(randomDeviceCode(), randomUserCode(), request.tenantId(),
            request.directoryTenantId(), clientId, scope, null, null, false, false, Instant.now().plus(LIFETIME));
        store.putDeviceAuthorization(device);
        String verificationUri = trimTrailingSlash(request.baseUrl()) + "/" + VERIFICATION_PATH;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("user_code", device.userCode());
        body.put("device_code", device.deviceCode());
        body.put("verification_uri", verificationUri);
        body.put("expires_in", LIFETIME.toSeconds());
        body.put("interval", INTERVAL_SECONDS);
        body.put("message", "To sign in, use a web browser to open the page " + verificationUri
            + " and enter the code " + device.userCode() + " to authenticate.");
        return responses.json(body);
    }

    private String randomDeviceCode() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String randomUserCode() {
        StringBuilder code = new StringBuilder(9);
        for (int i = 0; i < 9; i++) {
            code.append(USER_CODE_ALPHABET[random.nextInt(USER_CODE_ALPHABET.length)]);
        }
        return code.toString();
    }

    private static String trimTrailingSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }
}
