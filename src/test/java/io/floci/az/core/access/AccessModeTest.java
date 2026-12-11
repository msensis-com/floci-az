package io.floci.az.core.access;

import io.floci.az.testing.AccessModeProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: every request needs a credential the emulator verifies")
class AccessModeTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String DEV_CLIENT_ID = "11111111-1111-1111-1111-111111111111";

    private static String token() {
        return given().formParam("grant_type", "client_credentials").formParam("client_id", DEV_CLIENT_ID)
            .formParam("client_secret", "floci-az-dev-secret")
            .formParam("scope", "https://management.azure.com/.default")
            .when().post("/" + TENANT + "/oauth2/v2.0/token")
            .then().statusCode(200).extract().path("access_token");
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
    void theConsolePageNeedsTheAdminGroup() {
        given().accept("text/html").when().get("/").then().statusCode(401);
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
    void aDataPlaneThatVerifiesNothingIsOff() {
        given().when().get("/devstoreaccount1-cosmos/dbs").then().statusCode(503)
            .body("error.code", equalTo("ServiceDisabled"));
    }

    @Test
    void managedIdentityRefusesARequestThatCameThroughAProxy() {
        given().header("Metadata", "true").header("X-Forwarded-For", "203.0.113.9")
            .queryParam("api-version", "2018-02-01").queryParam("resource", "https://management.azure.com/")
            .when().get("/metadata/identity/oauth2/token").then().statusCode(403);
    }
}
