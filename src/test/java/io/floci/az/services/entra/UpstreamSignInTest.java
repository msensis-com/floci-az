package io.floci.az.services.entra;

import io.floci.az.core.auth.BearerClaims;
import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.floci.az.testing.FakeEntraTenant;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: people sign in at the organization's Entra ID tenant")
class UpstreamSignInTest {

    private static final String OBJECT_ID = "9b8a7c6d-0000-4000-8000-0000000000a1";
    private static final String TOKEN_PATH = "/" + AccessSignIn.TENANT + "/oauth2/v2.0/token";
    private static final String AUTHORIZE_PATH = "/" + AccessSignIn.TENANT + "/oauth2/v2.0/authorize";

    @Test
    void authorizeSendsThePersonToTheOrganizationsTenant() {
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").queryParam("scope", AccessSignIn.ARM_SCOPE)
            .when().get(AUTHORIZE_PATH);
        assertEquals(302, authorize.statusCode());
        String location = authorize.header("Location");
        assertTrue(location.startsWith(FakeEntraTenant.running().authority() + "/" + FakeEntraTenant.TENANT_ID
            + "/oauth2/v2.0/authorize?"), location);
        Map<String, String> query = AccessSignIn.query(location);
        assertEquals(FakeEntraTenant.CLIENT_ID, query.get("client_id"));
        assertEquals("S256", query.get("code_challenge_method"));
        assertTrue(query.get("redirect_uri").endsWith("/_floci/auth/callback"));
        assertEquals("select_account", query.get("prompt"));
    }

    @Test
    void microsoftShowsItsAccountPickerUnlessTheClientAsksForAnotherPrompt() {
        for (String[] asked : new String[][] {{"login", "login"}, {"consent", "consent"}, {"none", "select_account"},
                {"select_account", "select_account"}}) {
            Response authorize = given().redirects().follow(false)
                .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
                .queryParam("response_type", "code").queryParam("prompt", asked[0]).when().get(AUTHORIZE_PATH);
            assertEquals(asked[1], AccessSignIn.query(authorize.header("Location")).get("prompt"), asked[0]);
        }
    }

    @Test
    void theTokenNamesThePersonTheTenantSignedInWithTheirGroups() {
        String token = AccessSignIn.armToken(OBJECT_ID, "robin@example.com", List.of("g-one", "g-two"));
        BearerClaims claims = BearerClaims.parse("Bearer " + token);
        assertEquals(OBJECT_ID, claims.oid());
        assertEquals("robin@example.com", claims.upn());
        assertEquals(List.of("g-one", "g-two"), claims.values().get("groups"));
        assertEquals("https://management.core.windows.net/", claims.values().get("aud"));
    }

    @Test
    void aGroupThePersonLeftIsGoneFromTheirNextToken() {
        AccessSignIn.armToken(OBJECT_ID, "robin@example.com", List.of("g-left", "g-stays"));
        String later = AccessSignIn.armToken(OBJECT_ID, "robin@example.com", List.of("g-stays"));
        assertEquals(List.of("g-stays"), BearerClaims.parse("Bearer " + later).values().get("groups"));
    }

    @Test
    void theRefreshTokenKeepsWorkingForTheSamePerson() {
        Response first = AccessSignIn.redeem(AccessSignIn.signIn(OBJECT_ID, "robin@example.com", List.of(),
            AccessSignIn.ARM_SCOPE));
        String refreshed = given().formParam("grant_type", "refresh_token")
            .formParam("client_id", AccessSignIn.AZURE_CLI).formParam("refresh_token", (String) first.path("refresh_token"))
            .formParam("scope", AccessSignIn.ARM_SCOPE)
            .when().post(TOKEN_PATH).then().statusCode(200).extract().path("access_token");
        BearerClaims claims = BearerClaims.parse("Bearer " + refreshed);
        assertEquals(OBJECT_ID, claims.oid());
        assertEquals("https://management.core.windows.net/", claims.values().get("aud"));
    }

    @Test
    void aClientAskingForFormPostGetsItsCodePostedAsTheAzureCliRequires() {
        String verifier = "verifier-for-form-post-0123456789-abcdefghijklmnopqrstuvwxyz";
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").queryParam("response_mode", "form_post")
            .queryParam("scope", AccessSignIn.ARM_SCOPE).queryParam("state", "cli-state")
            .queryParam("code_challenge", FakeEntraTenant.challenge(verifier))
            .queryParam("code_challenge_method", "S256").when().get(AUTHORIZE_PATH);
        Map<String, String> upstream = AccessSignIn.query(authorize.header("Location"));
        String upstreamCode = FakeEntraTenant.running().signIn(OBJECT_ID, "robin@example.com", List.of(),
            upstream.get("code_challenge"), upstream.get("nonce"));
        Response callback = given().redirects().follow(false).queryParam("state", upstream.get("state"))
            .queryParam("code", upstreamCode).when().get("/_floci/auth/callback");
        assertEquals(200, callback.statusCode(), callback.asString());
        String page = callback.asString();
        assertTrue(page.contains("<form method=\"POST\" action=\"" + AccessSignIn.REDIRECT_URI + "\">"), page);
        assertTrue(page.contains("name=\"state\" value=\"cli-state\""), page);
        String code = page.replaceAll("(?s).*name=\"code\" value=\"([^\"]+)\".*", "$1");
        Response token = AccessSignIn.redeem(new AccessSignIn.Code(code, verifier, AccessSignIn.ARM_SCOPE));
        assertEquals(OBJECT_ID, BearerClaims.parse("Bearer " + token.path("access_token")).oid());
    }

    @Test
    void aCallbackCompletesItsSignInOnlyOnce() {
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").queryParam("scope", AccessSignIn.ARM_SCOPE)
            .when().get(AUTHORIZE_PATH);
        Map<String, String> upstream = AccessSignIn.query(authorize.header("Location"));
        String code = FakeEntraTenant.running().signIn(OBJECT_ID, "robin@example.com", List.of(),
            upstream.get("code_challenge"), upstream.get("nonce"));
        given().redirects().follow(false).queryParam("state", upstream.get("state")).queryParam("code", code)
            .when().get("/_floci/auth/callback").then().statusCode(302);
        given().redirects().follow(false).queryParam("state", upstream.get("state")).queryParam("code", code)
            .when().get("/_floci/auth/callback").then().statusCode(400);
    }

    @Test
    void aSignInTheTenantRefusedReachesTheClientAsAccessDenied() {
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").queryParam("state", "s1").when().get(AUTHORIZE_PATH);
        String state = AccessSignIn.query(authorize.header("Location")).get("state");
        Response callback = given().redirects().follow(false).queryParam("state", state)
            .queryParam("error", "access_denied").queryParam("error_description", "AADSTS50105: not assigned")
            .when().get("/_floci/auth/callback");
        assertEquals(302, callback.statusCode());
        Map<String, String> back = AccessSignIn.query(callback.header("Location"));
        assertEquals("access_denied", back.get("error"));
        assertEquals("s1", back.get("state"));
        assertFalse(back.containsKey("code"));
    }

    @Test
    void aCodeTheTenantDidNotIssueSignsNobodyIn() {
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").when().get(AUTHORIZE_PATH);
        String state = AccessSignIn.query(authorize.header("Location")).get("state");
        Response callback = given().redirects().follow(false).queryParam("state", state)
            .queryParam("code", "made-up").when().get("/_floci/auth/callback");
        assertEquals("access_denied", AccessSignIn.query(callback.header("Location")).get("error"));
    }

    @Test
    void anUnregisteredRedirectUriGetsNoSignIn() {
        given().redirects().follow(false)
            .queryParam("client_id", AccessSignIn.AZURE_CLI).queryParam("redirect_uri", "https://attacker.example/")
            .queryParam("response_type", "code").when().get(AUTHORIZE_PATH)
            .then().statusCode(400).body("error_description", containsString("AADSTS50011"));
        given().redirects().follow(false)
            .queryParam("client_id", "not-a-known-client").queryParam("redirect_uri", AccessSignIn.REDIRECT_URI)
            .queryParam("response_type", "code").when().get(AUTHORIZE_PATH)
            .then().statusCode(400).body("error_description", containsString("AADSTS50011"));
    }

    /** Starts a device code sign-in and signs the person in at the tenant, up to the confirmation page. */
    private static Map<String, String> deviceSignedIn(String objectId) {
        Response start = given().formParam("client_id", AccessSignIn.AZURE_CLI)
            .formParam("scope", AccessSignIn.ARM_SCOPE + " openid offline_access")
            .when().post("/" + AccessSignIn.TENANT + "/oauth2/v2.0/devicecode");
        assertEquals(200, start.statusCode(), start.asString());
        String userCode = start.path("user_code");
        assertTrue(((String) start.path("verification_uri")).endsWith("/_floci/auth/device"));
        Response enter = given().redirects().follow(false).contentType("application/x-www-form-urlencoded")
            .formParam("user_code", userCode).when().post("/_floci/auth/device");
        assertEquals(302, enter.statusCode(), enter.asString());
        Map<String, String> upstream = AccessSignIn.query(enter.header("Location"));
        String code = FakeEntraTenant.running().signIn(objectId, "dev@example.com", List.of(),
            upstream.get("code_challenge"), upstream.get("nonce"));
        Response callback = given().redirects().follow(false).queryParam("state", upstream.get("state"))
            .queryParam("code", code).when().get("/_floci/auth/callback");
        assertEquals(200, callback.statusCode(), callback.asString());
        String page = callback.asString();
        String token = page.replaceAll("(?s).*name=\"confirm_token\" value=\"([^\"]+)\".*", "$1");
        return Map.of("device_code", start.path("device_code"), "user_code", userCode, "confirm_token", token);
    }

    private static Response poll(String deviceCode) {
        return given().formParam("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            .formParam("client_id", AccessSignIn.AZURE_CLI).formParam("device_code", deviceCode)
            .when().post(TOKEN_PATH);
    }

    @Test
    void aDeviceGetsItsTokensOnlyOnceThePersonSignedInAndConfirmed() {
        Map<String, String> device = deviceSignedIn(OBJECT_ID);
        poll(device.get("device_code")).then().statusCode(400).body("error", equalTo("authorization_pending"));
        given().contentType("application/x-www-form-urlencoded").formParam("user_code", device.get("user_code"))
            .formParam("confirm_token", device.get("confirm_token")).formParam("decision", "approve")
            .when().post("/_floci/auth/device/confirm").then().statusCode(200);
        Response tokens = poll(device.get("device_code"));
        assertEquals(200, tokens.statusCode(), tokens.asString());
        BearerClaims claims = BearerClaims.parse("Bearer " + tokens.path("access_token"));
        assertEquals(OBJECT_ID, claims.oid());
        assertEquals("https://management.core.windows.net/", claims.values().get("aud"));
        poll(device.get("device_code")).then().statusCode(400).body("error", equalTo("invalid_grant"));
    }

    @Test
    void aDeclinedDeviceSignInGivesTheDeviceNothing() {
        Map<String, String> device = deviceSignedIn(OBJECT_ID);
        given().contentType("application/x-www-form-urlencoded").formParam("user_code", device.get("user_code"))
            .formParam("confirm_token", "a-guess").formParam("decision", "approve")
            .when().post("/_floci/auth/device/confirm").then().statusCode(400);
        given().contentType("application/x-www-form-urlencoded").formParam("user_code", device.get("user_code"))
            .formParam("confirm_token", device.get("confirm_token")).formParam("decision", "decline")
            .when().post("/_floci/auth/device/confirm").then().statusCode(200);
        poll(device.get("device_code")).then().statusCode(400).body("error", equalTo("authorization_declined"));
    }

    @Test
    void anUnknownUserCodeStartsNoSignIn() {
        given().redirects().follow(false).contentType("application/x-www-form-urlencoded")
            .formParam("user_code", "NOTACODE1").when().post("/_floci/auth/device").then().statusCode(400);
    }

    @Test
    void theConsoleSignsPeopleInOnlyAtItsOwnCallbackAndRedeemsWithItsSecret() {
        given().redirects().follow(false).queryParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .queryParam("redirect_uri", "http://localhost:8400/").queryParam("response_type", "code")
            .when().get(AUTHORIZE_PATH).then().statusCode(400).body("error_description", containsString("AADSTS50011"));
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .queryParam("redirect_uri", AccessModeProfile.CONSOLE_REDIRECT_URI).queryParam("response_type", "code")
            .queryParam("scope", "https://management.azure.com/.default openid offline_access")
            .when().get(AUTHORIZE_PATH);
        assertEquals(302, authorize.statusCode(), authorize.asString());
        Map<String, String> upstream = AccessSignIn.query(authorize.header("Location"));
        String upstreamCode = FakeEntraTenant.running().signIn(OBJECT_ID, "robin@example.com",
            List.of(AccessModeProfile.ADMIN_GROUP), upstream.get("code_challenge"), upstream.get("nonce"));
        Response callback = given().redirects().follow(false).queryParam("state", upstream.get("state"))
            .queryParam("code", upstreamCode).when().get("/_floci/auth/callback");
        String code = AccessSignIn.query(callback.header("Location")).get("code");
        given().formParam("grant_type", "authorization_code").formParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .formParam("client_secret", "wrong").formParam("code", code)
            .formParam("redirect_uri", AccessModeProfile.CONSOLE_REDIRECT_URI)
            .when().post(TOKEN_PATH).then().statusCode(401).body("error_description", containsString("AADSTS7000215"));
    }

    @Test
    void theConsoleRedeemsItsCodeWithItsSecret() {
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .queryParam("redirect_uri", AccessModeProfile.CONSOLE_REDIRECT_URI).queryParam("response_type", "code")
            .queryParam("scope", "https://management.azure.com/.default openid offline_access")
            .when().get(AUTHORIZE_PATH);
        Map<String, String> upstream = AccessSignIn.query(authorize.header("Location"));
        String upstreamCode = FakeEntraTenant.running().signIn(OBJECT_ID, "robin@example.com",
            List.of(AccessModeProfile.ADMIN_GROUP), upstream.get("code_challenge"), upstream.get("nonce"));
        Response callback = given().redirects().follow(false).queryParam("state", upstream.get("state"))
            .queryParam("code", upstreamCode).when().get("/_floci/auth/callback");
        String code = AccessSignIn.query(callback.header("Location")).get("code");
        Response token = given().formParam("grant_type", "authorization_code")
            .formParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .formParam("client_secret", AccessModeProfile.CONSOLE_CLIENT_SECRET).formParam("code", code)
            .formParam("redirect_uri", AccessModeProfile.CONSOLE_REDIRECT_URI)
            .formParam("scope", "https://management.azure.com/.default openid offline_access")
            .when().post(TOKEN_PATH);
        assertEquals(200, token.statusCode(), token.asString());
        BearerClaims claims = BearerClaims.parse("Bearer " + token.path("access_token"));
        assertEquals("https://management.azure.com", claims.values().get("aud"));
        assertEquals(List.of(AccessModeProfile.ADMIN_GROUP), claims.values().get("groups"));
        String refreshed = given().formParam("grant_type", "refresh_token")
            .formParam("client_id", AccessModeProfile.CONSOLE_CLIENT_ID)
            .formParam("client_secret", AccessModeProfile.CONSOLE_CLIENT_SECRET)
            .formParam("refresh_token", (String) token.path("refresh_token"))
            .formParam("scope", "https://storage.azure.com/.default offline_access")
            .when().post(TOKEN_PATH).then().statusCode(200).extract().path("access_token");
        assertEquals("https://storage.azure.com", BearerClaims.parse("Bearer " + refreshed).values().get("aud"));
    }

    @Test
    void thePasswordGrantIsRefused() {
        given().formParam("grant_type", "password").formParam("client_id", AccessSignIn.AZURE_CLI)
            .formParam("username", "dev-user@floci-az.local").formParam("password", "x")
            .formParam("scope", AccessSignIn.ARM_SCOPE).when().post(TOKEN_PATH)
            .then().statusCode(400).body("error", equalTo("unsupported_grant_type"));
    }

    @Test
    void theDevAppAndItsPublicSecretDoNotExist() {
        given().formParam("grant_type", "client_credentials").formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
            .formParam("scope", "https://management.azure.com/.default").when().post(TOKEN_PATH)
            .then().statusCode(400).body("error_description", containsString("AADSTS700016"));
    }

    @Test
    void anUnverifiableClientAssertionIsRefused() {
        given().formParam("grant_type", "client_credentials").formParam("client_id", AccessSignIn.AZURE_CLI)
            .formParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            .formParam("client_assertion", "a.b.c")
            .formParam("scope", "https://management.azure.com/.default").when().post(TOKEN_PATH)
            .then().statusCode(401).body("error_description", containsString("AADSTS700027"));
    }
}
