package io.floci.az.core.access;

import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: every request needs a credential the emulator verifies")
class AccessModeTest {

    private static String token() {
        return AccessSignIn.armToken("5d9c2f1e-0000-4000-8000-00000000aaaa", "pat@example.com", List.of("other-group"));
    }

    private static String adminToken() {
        return AccessSignIn.armToken("5d9c2f1e-0000-4000-8000-00000000bbbb", "admin@example.com",
            List.of(AccessModeProfile.ADMIN_GROUP));
    }

    @Test
    void healthStaysPublic() {
        given().when().get("/_floci/health").then().statusCode(200);
        given().when().get("/health").then().statusCode(200);
    }

    @Test
    void stateResetNeedsAToken() {
        given().when().post("/_floci/state/reset").then().statusCode(401)
            .body("error.code", equalTo("AuthenticationFailed"));
        given().when().post("/_admin/reset").then().statusCode(401);
    }

    @Test
    void anEmulatorEndpointNeedsTheAdminGroupNotJustAValidToken() {
        given().header("Authorization", "Bearer " + token()).when().get("/_floci/info").then().statusCode(403)
            .body("error.code", equalTo("AuthorizationFailed"));
    }

    @Test
    void aMemberOfTheAdminGroupMayUseTheEmulatorEndpoints() {
        given().header("Authorization", "Bearer " + adminToken()).when().get("/_floci/info").then().statusCode(200);
    }

    @Test
    void aBrowserOpeningTheRootIsSentToTheConsole() {
        given().redirects().follow(false).accept("text/html").when().get("/").then().statusCode(302)
            .header("Location", "/console/");
    }

    @Test
    void armNeedsATokenTheEmulatorIssued() {
        given().when().get("/subscriptions?api-version=2022-12-01").then().statusCode(401);
        given().header("Authorization", "Bearer not.a.token").when().get("/subscriptions?api-version=2022-12-01")
            .then().statusCode(401);
        given().header("Authorization", "Bearer " + token()).when().get("/subscriptions?api-version=2022-12-01")
            .then().statusCode(200);
    }

    @Test
    void aDataPlaneThatVerifiesNothingServesAdminsOnly() {
        given().when().get("/devstoreaccount1-cosmos/dbs").then().statusCode(503)
            .body("error.code", equalTo("ServiceDisabled"));
        given().header("Authorization", "Bearer " + token()).when().get("/devstoreaccount1-cosmos/dbs")
            .then().statusCode(503);
        given().header("Authorization", "Bearer " + adminToken()).when().get("/devstoreaccount1-cosmos/dbs")
            .then().statusCode(200);
        given().header("Authorization", "Bearer " + adminToken()).when().get("/devstoreaccount1-functions/admin/apps")
            .then().statusCode(200);
    }

    @Test
    void managedIdentityRefusesARequestThatCameThroughAProxy() {
        given().header("Metadata", "true").header("X-Forwarded-For", "203.0.113.9")
            .queryParam("api-version", "2018-02-01").queryParam("resource", "https://management.azure.com/")
            .when().get("/metadata/identity/oauth2/token").then().statusCode(403);
    }
}
