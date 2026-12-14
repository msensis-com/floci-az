package io.floci.az.services.graph;

import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.contains;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: Graph lets owners manage their apps, and CI signs in as their service principal")
class AccessModeGraphTest {

    private static final String GRAPH_SCOPE = "https://graph.microsoft.com/.default";
    private static final String OWNER = "2a3b4c5d-0000-4000-8000-00000000e001";
    private static final String STRANGER = "2a3b4c5d-0000-4000-8000-00000000e002";
    private static final String ADMIN = "2a3b4c5d-0000-4000-8000-00000000e003";

    private static String graph(String objectId, List<String> groups) {
        return "Bearer " + AccessSignIn.token(objectId, objectId + "@example.com", groups, GRAPH_SCOPE);
    }

    private static Response createApp(String token) {
        Response created = given().header("Authorization", token).contentType("application/json")
            .body("{\"displayName\":\"ci-" + UUID.randomUUID() + "\"}").when().post("/v1.0/applications");
        assertEquals(201, created.statusCode(), created.asString());
        return created;
    }

    private static Response addPassword(String token, String appObjectId) {
        return given().header("Authorization", token).contentType("application/json")
            .body("{\"passwordCredential\":{\"displayName\":\"ci\"}}")
            .when().post("/v1.0/applications/" + appObjectId + "/addPassword");
    }

    @Test
    void ciSignsInWithASecretItsOwnerAdded() {
        String owner = graph(OWNER, List.of());
        Response app = createApp(owner);
        Response password = addPassword(owner, app.path("id"));
        assertEquals(200, password.statusCode(), password.asString());
        String armToken = given().formParam("grant_type", "client_credentials")
            .formParam("client_id", (String) app.path("appId"))
            .formParam("client_secret", (String) password.path("secretText"))
            .formParam("scope", "https://management.azure.com/.default")
            .when().post("/" + AccessSignIn.TENANT + "/oauth2/v2.0/token")
            .then().statusCode(200).extract().path("access_token");
        given().header("Authorization", "Bearer " + armToken).when().get("/subscriptions?api-version=2022-12-01")
            .then().statusCode(200);
    }

    @Test
    void onlyTheOwnersAndAdminsMayChangeAnApp() {
        Response app = createApp(graph(OWNER, List.of()));
        String stranger = graph(STRANGER, List.of());
        addPassword(stranger, app.path("id")).then().statusCode(403)
            .body("error.code", equalTo("Authorization_RequestDenied"));
        given().header("Authorization", stranger).contentType("application/json").body("{\"displayName\":\"mine\"}")
            .when().patch("/v1.0/applications/" + app.path("id")).then().statusCode(403);
        given().header("Authorization", stranger).when().delete("/v1.0/applications/" + app.path("id"))
            .then().statusCode(403);
        addPassword(graph(ADMIN, List.of(AccessModeProfile.ADMIN_GROUP)), app.path("id")).then().statusCode(200);
    }

    @Test
    void nobodyButAnAdminChangesAGroupsMembers() {
        String stranger = graph(STRANGER, List.of());
        given().header("Authorization", stranger).contentType("application/json")
            .body("{\"@odata.id\":\"https://graph.microsoft.com/v1.0/directoryObjects/" + STRANGER + "\"}")
            .when().post("/v1.0/groups/" + AccessModeProfile.ADMIN_GROUP + "/members/$ref")
            .then().statusCode(403);
    }

    @Test
    void graphTakesATokenForTheGraphResourceTheCloudMetadataNames() {
        // /metadata/endpoints names the emulator's base URL as microsoftGraphResourceId, which az ad asks a token for.
        String token = AccessSignIn.token(OWNER, "o@example.com", List.of(), "http://localhost:4577//.default");
        given().header("Authorization", "Bearer " + token).when().get("/v1.0/applications").then().statusCode(200);
    }

    @Test
    void aServicePrincipalIsCreatedFoundAndReadAsAzAdSpCreateForRbacDoes() {
        String owner = graph(OWNER, List.of());
        String name = "rbac-" + UUID.randomUUID();
        // create-for-rbac first looks for a principal of that name: there is none yet, and none may be made up.
        given().header("Authorization", owner).queryParam("$filter", "displayName eq '" + name + "'")
            .when().get("/v1.0/servicePrincipals").then().statusCode(200).body("value", hasSize(0));
        Response app = given().header("Authorization", owner).contentType("application/json")
            .body("{\"displayName\":\"" + name + "\"}").when().post("/v1.0/applications");
        String appId = app.path("appId");
        Response created = given().header("Authorization", owner).contentType("application/json")
            .body("{\"appId\":\"" + appId + "\",\"accountEnabled\":true}").when().post("/v1.0/servicePrincipals");
        assertEquals(201, created.statusCode(), created.asString());
        String spId = created.path("id");
        given().header("Authorization", owner).queryParam("$filter", "displayName eq '" + name + "'")
            .when().get("/v1.0/servicePrincipals").then().statusCode(200).body("value.id", contains(spId));
        given().header("Authorization", owner).queryParam("$filter", "appId eq '" + appId + "'")
            .when().get("/v1.0/servicePrincipals").then().body("value.id", contains(spId));
        given().header("Authorization", owner).queryParam("$filter", "servicePrincipalNames/any(c:c eq '" + appId + "')")
            .when().get("/v1.0/servicePrincipals").then().body("value.id", contains(spId));
        given().header("Authorization", owner).when().get("/v1.0/servicePrincipals/" + spId)
            .then().statusCode(200).body("appId", equalTo(appId));
    }

    @Test
    void noServicePrincipalIsMadeUpForAnUnknownApp() {
        String owner = graph(OWNER, List.of());
        String unknown = UUID.randomUUID().toString();
        given().header("Authorization", owner).queryParam("$filter", "appId eq '" + unknown + "'")
            .when().get("/v1.0/servicePrincipals").then().statusCode(200).body("value", hasSize(0));
        given().header("Authorization", owner).contentType("application/json").body("{\"appId\":\"" + unknown + "\"}")
            .when().post("/v1.0/servicePrincipals").then().statusCode(400)
            .body("error.message", containsString("does not reference a valid application object"));
    }

    @Test
    void meOwnedObjectsListsTheCallersAppsAndTheirPrincipals() {
        String owner = graph(OWNER, List.of());
        Response app = createApp(owner);
        String appId = app.path("appId");
        given().header("Authorization", owner).when().get("/v1.0/me/ownedObjects").then().statusCode(200)
            .body("value.findAll { it.'@odata.type' == '#microsoft.graph.application' }.appId", hasItem(appId))
            .body("value.findAll { it.'@odata.type' == '#microsoft.graph.servicePrincipal' }.appId", hasItem(appId));
        given().header("Authorization", graph(STRANGER, List.of())).when().get("/v1.0/me/ownedObjects")
            .then().statusCode(200).body("value.appId", not(hasItem(appId)));
    }

    @Test
    void anAppOnlyTokenHasNoMe() {
        String owner = graph(OWNER, List.of());
        Response app = createApp(owner);
        Response password = addPassword(owner, app.path("id"));
        String appToken = given().formParam("grant_type", "client_credentials")
            .formParam("client_id", (String) app.path("appId"))
            .formParam("client_secret", (String) password.path("secretText"))
            .formParam("scope", "https://graph.microsoft.com/.default")
            .when().post("/" + AccessSignIn.TENANT + "/oauth2/v2.0/token")
            .then().statusCode(200).extract().path("access_token");
        given().header("Authorization", "Bearer " + appToken).when().get("/v1.0/me/ownedObjects")
            .then().statusCode(400).body("error.message", containsString("delegated"));
    }

    @Test
    void graphTakesOnlyItsOwnTokens() {
        given().header("Authorization", "Bearer " + AccessSignIn.armToken(OWNER, "o@example.com", List.of()))
            .when().get("/v1.0/applications").then().statusCode(401);
        given().when().get("/v1.0/applications").then().statusCode(401);
    }
}
