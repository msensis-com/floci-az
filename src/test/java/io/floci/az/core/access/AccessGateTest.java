package io.floci.az.core.access;

import io.floci.az.services.entra.TokenValidator;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AccessGateTest {

    private static final String ADMINS = "admins-group-id";
    private static final String ADMIN_TOKEN = bearer("{\"oid\":\"a\",\"groups\":[\"other\",\"" + ADMINS + "\"]}");
    private static final String USER_TOKEN = bearer("{\"oid\":\"u\",\"groups\":[\"other\"]}");
    private static final String FORGED_TOKEN = bearer("{\"oid\":\"x\",\"groups\":[\"" + ADMINS + "\"]}");

    private final TokenValidator validator = mock(TokenValidator.class);

    private AccessGate gate(boolean enabled) {
        when(validator.validate(eq(ADMIN_TOKEN), any())).thenReturn(Optional.empty());
        when(validator.validate(eq(USER_TOKEN), any())).thenReturn(Optional.empty());
        when(validator.validate(eq(FORGED_TOKEN), any())).thenReturn(Optional.of(
            new TokenValidator.Rejection(TokenValidator.Reason.INVALID, "The access token signature could not be verified.")));
        when(validator.validate(eq(null), any())).thenReturn(Optional.of(
            new TokenValidator.Rejection(TokenValidator.Reason.MISSING, "missing")));
        return new AccessGate(enabled, Optional.of(ADMINS),
            List.of(NetworkBlock.parse("127.0.0.0/8"), NetworkBlock.parse("172.16.0.0/12")), validator);
    }

    private static String bearer(String claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return "Bearer " + encoder.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
            + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".c2ln";
    }

    private static int status(Optional<Response> refusal) {
        return refusal.map(Response::getStatus).orElse(200);
    }

    @Test
    void withAccessModeOffNothingIsRefused() {
        AccessGate gate = gate(false);
        assertEquals(200, status(gate.checkEmulatorPath("_floci/state/reset", null)));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, false, "blob", null, Set.of())));
        assertEquals(200, status(gate.checkInternalOnly("8.8.8.8", headers(null))));
        verify(validator, never()).validate(anyString(), any());
    }

    @Test
    void healthAndTheCertificateStayPublic() {
        AccessGate gate = gate(true);
        for (String path : List.of("health", "ready", "_floci/health", "_floci/tls-cert", "_floci/ca.pem")) {
            assertEquals(200, status(gate.checkEmulatorPath(path, null)), path);
        }
    }

    @Test
    void anEmulatorEndpointNeedsAValidTokenOfTheAdminGroup() {
        AccessGate gate = gate(true);
        Optional<Response> anonymous = gate.checkEmulatorPath("_floci/state/reset", null);
        assertEquals(401, status(anonymous));
        assertEquals("Bearer", anonymous.orElseThrow().getHeaderString(HttpHeaders.WWW_AUTHENTICATE));
        assertEquals(401, status(gate.checkEmulatorPath("_admin/reset", FORGED_TOKEN)));
        assertEquals(403, status(gate.checkEmulatorPath("_floci/info", USER_TOKEN)));
        assertEquals(200, status(gate.checkEmulatorPath("_floci/info", ADMIN_TOKEN)));
    }

    @Test
    void withNoAdminGroupConfiguredNobodyIsAnAdmin() {
        when(validator.validate(eq(ADMIN_TOKEN), any())).thenReturn(Optional.empty());
        AccessGate gate = new AccessGate(true, Optional.of(" "), List.of(), validator);
        assertEquals(403, status(gate.requireAdmin(ADMIN_TOKEN)));
    }

    @Test
    void anUnhardenedDataPlaneServesAdminsOnlyButItsArmRequestsStillPassToTheArmGate() {
        AccessGate gate = gate(true);
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, false, "cosmos", ADMIN_TOKEN, Set.of())));
        assertEquals(503, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, false, "cosmos", USER_TOKEN, Set.of())));
        assertEquals(503, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, false, "cosmos", FORGED_TOKEN, Set.of())));
        assertEquals(503, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, false, "cosmos", null, Set.of())));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.UNHARDENED, true, "cosmos", null, Set.of())));
    }

    @Test
    void aVerifiedDataPlaneGetsOnlyTokensThisEmulatorIssuedAndChecksOtherCredentialsItself() {
        AccessGate gate = gate(true);
        assertEquals(401, status(gate.checkServiceRequest(AccessPolicy.VERIFIED, false, "blob", FORGED_TOKEN, Set.of())));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.VERIFIED, false, "blob", USER_TOKEN, Set.of())));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.VERIFIED, false, "blob", "SharedKey a:b", Set.of())));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.VERIFIED, false, "blob", null, Set.of())));
    }

    @Test
    void aBearerOnlyDataPlaneRefusesOtherSchemesButLeavesTheChallengeToItsHandler() {
        AccessGate gate = gate(true);
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.BEARER, false, "keyvault", null, Set.of())));
        assertEquals(401, status(gate.checkServiceRequest(AccessPolicy.BEARER, false, "keyvault", "Basic eDp5",
            Set.of())));
        assertEquals(401, status(gate.checkServiceRequest(AccessPolicy.BEARER, false, "keyvault", FORGED_TOKEN,
            Set.of())));
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.BEARER, false, "keyvault", USER_TOKEN,
            Set.of())));
    }

    @Test
    void aPublicEndpointIsServedWhateverItCarries() {
        AccessGate gate = gate(true);
        assertEquals(200, status(gate.checkServiceRequest(AccessPolicy.PUBLIC, false, "web", FORGED_TOKEN, Set.of())));
    }

    @Test
    void managedIdentityAnswersOnlyTheInternalNetworkAndNeverAForwardedRequest() {
        AccessGate gate = gate(true);
        assertEquals(200, status(gate.checkInternalOnly("172.18.0.5", headers(null))));
        assertEquals(200, status(gate.checkInternalOnly("127.0.0.1", headers(null))));
        assertEquals(403, status(gate.checkInternalOnly("203.0.113.9", headers(null))));
        assertEquals(403, status(gate.checkInternalOnly(null, headers(null))));
        assertEquals(403, status(gate.checkInternalOnly("127.0.0.1", headers("203.0.113.9"))));
    }

    @Test
    void aRefusalIsAnAzureErrorEnvelope() {
        Response refusal = gate(true).checkEmulatorPath("_floci/info", USER_TOKEN).orElseThrow();
        assertEquals("AuthorizationFailed", refusal.getHeaderString("x-ms-error-code"));
        assertTrue(refusal.getEntity().toString().contains("AuthorizationFailed"));
    }

    private static HttpHeaders headers(String forwardedFor) {
        HttpHeaders headers = mock(HttpHeaders.class);
        when(headers.getHeaderString("X-Forwarded-For")).thenReturn(forwardedFor);
        return headers;
    }
}
