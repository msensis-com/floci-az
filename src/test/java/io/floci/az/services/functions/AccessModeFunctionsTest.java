package io.floci.az.services.functions;

import io.floci.az.services.authorization.AccessEvaluator;
import io.floci.az.services.functions.PythonAppIndexer.IndexedFunction;
import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.InjectMock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: function apps answer the people whose roles reach their ARM site")
class AccessModeFunctionsTest {

    private static final String FUNCTIONS = "/devstoreaccount1-functions";

    @InjectMock
    PythonAppIndexer indexer;

    private record Person(String objectId, String bearer) {
    }

    private static Person person() {
        String objectId = UUID.randomUUID().toString();
        return new Person(objectId, "Bearer " + AccessSignIn.armToken(objectId, objectId + "@example.com", List.of()));
    }

    /** A function app of {@code owner}'s, made through ARM in their personal subscription. */
    private static String functionApp(Person owner) {
        String app = "fn" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String group = "/subscriptions/" + AccessEvaluator.personalSubscriptionId(owner.objectId())
            + "/resourceGroups/rg-fn";
        given().header("Authorization", owner.bearer()).contentType("application/json").body("{\"location\":\"eastus\"}")
            .when().put(group + "?api-version=2022-09-01").then().statusCode(anyOf(equalTo(200), equalTo(201)));
        given().header("Authorization", owner.bearer()).contentType("application/json")
            .body("{\"location\":\"eastus\",\"kind\":\"functionapp,linux\",\"properties\":{\"siteConfig\":"
                + "{\"linuxFxVersion\":\"Node|20\"}}}")
            .when().put(group + "/providers/Microsoft.Web/sites/" + app + "?api-version=2023-12-01")
            .then().statusCode(anyOf(equalTo(200), equalTo(201)));
        return app;
    }

    private static String functionZip(String authLevel) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            zip.putNextEntry(new ZipEntry("function.json"));
            zip.write(("{\"bindings\":[{\"authLevel\":\"" + authLevel + "\",\"type\":\"httpTrigger\",\"direction\":\"in\","
                + "\"name\":\"req\"},{\"type\":\"http\",\"direction\":\"out\",\"name\":\"res\"}]}")
                .getBytes(StandardCharsets.UTF_8));
            zip.putNextEntry(new ZipEntry("index.js"));
            zip.write("module.exports = async function (context) { context.res = {body: 'hi'}; };"
                .getBytes(StandardCharsets.UTF_8));
        }
        return Base64.getEncoder().encodeToString(bytes.toByteArray());
    }

    private static ValidatableResponse deploy(String bearer, String app, String fn,
                                              String authLevel) throws IOException {
        RequestSpecification request = given().contentType("application/json")
            .body("{\"handler\":\"index.handler\",\"zipBase64\":\"" + functionZip(authLevel) + "\"}");
        if (bearer != null) {
            request.header("Authorization", bearer);
        }
        return request.when().put(FUNCTIONS + "/admin/apps/" + app + "/functions/" + fn).then();
    }

    @Test
    void theOwnerDeploysAndOthersCannot() throws IOException {
        Person owner = person();
        Person stranger = person();
        String app = functionApp(owner);
        deploy(owner.bearer(), app, "hello", "function").statusCode(201);
        deploy(stranger.bearer(), app, "hello", "function").statusCode(403);
        deploy(null, app, "hello", "function").statusCode(401);
    }

    @Test
    void eachPersonListsOnlyTheAppsTheyMayRead() {
        Person owner = person();
        Person stranger = person();
        String app = functionApp(owner);
        given().header("Authorization", owner.bearer()).when().get(FUNCTIONS + "/admin/apps").then().statusCode(200)
            .body("value.name", hasItem(app));
        given().header("Authorization", stranger.bearer()).when().get(FUNCTIONS + "/admin/apps").then().statusCode(200)
            .body("value.name", not(hasItem(app)));
        given().when().get(FUNCTIONS + "/admin/apps").then().statusCode(401);
    }

    @Test
    void anAnonymousFunctionIsPublicAsInAzure() throws IOException {
        Person owner = person();
        String app = functionApp(owner);
        deploy(owner.bearer(), app, "open", "anonymous").statusCode(201);
        given().when().get(FUNCTIONS + "/api/" + app + "/open").then().statusCode(200);
    }

    private static String pythonV2Zip() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            zip.putNextEntry(new ZipEntry("host.json"));
            zip.write("{\"version\":\"2.0\"}".getBytes(StandardCharsets.UTF_8));
            zip.putNextEntry(new ZipEntry("function_app.py"));
            zip.write("import azure.functions as func\n".getBytes(StandardCharsets.UTF_8));
        }
        return Base64.getEncoder().encodeToString(bytes.toByteArray());
    }

    @Test
    void aPythonV2FunctionItsCodeDeclaresAnonymousIsPublic() throws IOException {
        Person owner = person();
        String app = functionApp(owner);
        when(indexer.index(eq(app), any(), any(), any())).thenReturn(List.of(
            new IndexedFunction("hello", "httpTrigger", "hello", null, "anonymous"),
            new IndexedFunction("secret", "httpTrigger", "secret", null, "function")));
        given().header("Authorization", owner.bearer()).contentType("application/json")
            .body("{\"zipBase64\":\"" + pythonV2Zip() + "\"}")
            .when().put(FUNCTIONS + "/admin/apps/" + app + "/functions/function_app").then().statusCode(201);

        given().when().get(FUNCTIONS + "/api/" + app + "/hello").then().statusCode(200);
        given().when().get(FUNCTIONS + "/api/" + app + "/secret").then().statusCode(401);
        given().header("Authorization", owner.bearer()).when().get(FUNCTIONS + "/api/" + app + "/secret")
            .then().statusCode(200);
    }

    @Test
    void deletingTheResourceGroupDeletesItsFunctionApps() throws IOException {
        Person owner = person();
        String app = functionApp(owner);
        deploy(owner.bearer(), app, "hello", "anonymous").statusCode(201);
        given().when().get(FUNCTIONS + "/api/" + app + "/hello").then().statusCode(200);

        given().header("Authorization", owner.bearer())
            .when().delete("/subscriptions/" + AccessEvaluator.personalSubscriptionId(owner.objectId())
                + "/resourceGroups/rg-fn?api-version=2022-09-01")
            .then().statusCode(202);

        given().when().get(FUNCTIONS + "/api/" + app + "/hello").then().statusCode(404);
    }

    @Test
    void anyOtherFunctionNeedsARoleOnTheApp() throws IOException {
        Person owner = person();
        Person stranger = person();
        String app = functionApp(owner);
        deploy(owner.bearer(), app, "closed", "function").statusCode(201);
        given().when().get(FUNCTIONS + "/api/" + app + "/closed").then().statusCode(401);
        given().header("Authorization", stranger.bearer()).when().get(FUNCTIONS + "/api/" + app + "/closed")
            .then().statusCode(403);
        given().header("Authorization", owner.bearer()).when().get(FUNCTIONS + "/api/" + app + "/closed")
            .then().statusCode(200);
    }

    @Test
    void anAppWithNoArmSiteIsForAdminsOnly() {
        Person someone = person();
        given().header("Authorization", someone.bearer()).contentType("application/json")
            .body("{\"runtime\":\"node\"}").when().put(FUNCTIONS + "/admin/apps/orphan-app").then().statusCode(403);
    }
}
