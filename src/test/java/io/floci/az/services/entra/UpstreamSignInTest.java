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
