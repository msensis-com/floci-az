package io.floci.az.services.authorization;

import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.testing.AccessModeNamingProfile;
import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(AccessModeNamingProfile.class)
@DisplayName("Access mode: globally named resources start with their subscription's prefix")
class AccessModeNamingPolicyTest {

    private static final String STORAGE = "?api-version=2025-08-01";
    private static final String STORAGE_BODY =
        "{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}";

    @Inject
    AzureDirectory directory;

    private record Person(String alias, String bearer, String subscription) {
    }

    /** Someone signed in for the first time, with a mail alias of their own. */
    private static Person person(List<String> groups) {
        String objectId = UUID.randomUUID().toString();
        String alias = "p" + UUID.randomUUID().toString().replace("-", "").substring(0, 6);
        String bearer = "Bearer " + AccessSignIn.armToken(objectId, alias + "@example.com", groups);
        return new Person(alias, bearer, AccessEvaluator.personalSubscriptionId(objectId));
    }

    private static String group(String bearer, String subscription) {
        String group = "/subscriptions/" + subscription + "/resourceGroups/any-name-" + UUID.randomUUID();
        given().header("Authorization", bearer).contentType("application/json").body("{\"location\":\"eastus\"}")
            .when().put(group + "?api-version=2022-09-01").then().statusCode(anyOf(equalTo(200), equalTo(201)));
        return group;
    }

    private static ValidatableResponse storageAccount(String bearer, String group, String name) {
        return given().header("Authorization", bearer).contentType("application/json").body(STORAGE_BODY)
            .when().put(group + "/providers/Microsoft.Storage/storageAccounts/" + name + STORAGE).then();
    }

    private static String unique() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }

    @Test
    void aPersonsStorageAccountMustStartWithTheirAlias() {
        Person person = person(List.of());
        String group = group(person.bearer(), person.subscription());

        storageAccount(person.bearer(), group, "files" + unique()).statusCode(403)
            .body("error.code", equalTo("RequestDisallowedByPolicy"))
            .body("error.message", containsString("must start with its subscription's prefix"));
        storageAccount(person.bearer(), group, person.alias() + unique()).statusCode(anyOf(equalTo(200), equalTo(202)));
    }

    @Test
    void aPersonsSiteMustStartWithTheirAlias() {
        Person person = person(List.of());
        String group = group(person.bearer(), person.subscription());
        String body = "{\"location\":\"eastus\",\"kind\":\"functionapp,linux\",\"properties\":{\"siteConfig\":"
            + "{\"linuxFxVersion\":\"Node|20\"}}}";

        given().header("Authorization", person.bearer()).contentType("application/json").body(body)
            .when().put(group + "/providers/Microsoft.Web/sites/api-" + unique() + "?api-version=2023-12-01")
            .then().statusCode(403).body("error.code", equalTo("RequestDisallowedByPolicy"));
        given().header("Authorization", person.bearer()).contentType("application/json").body(body)
            .when().put(group + "/providers/Microsoft.Web/sites/" + person.alias() + "-api-" + unique()
                + "?api-version=2023-12-01")
            .then().statusCode(anyOf(equalTo(200), equalTo(201)));
    }

    @Test
    void aTeamsResourcesStartWithTheTeamsPrefix() {
        Person member = person(List.of(AccessModeProfile.TEAM_GROUP));
        String group = group(member.bearer(), AccessModeProfile.TEAM_SUBSCRIPTION);

        storageAccount(member.bearer(), group, member.alias() + unique()).statusCode(403);
        storageAccount(member.bearer(), group, AccessModeNamingProfile.TEAM_PREFIX + unique())
            .statusCode(anyOf(equalTo(200), equalTo(202)));
    }

    @Test
    void aNameUnderSomeoneElsesLongerPrefixIsTheirs() {
        Person longer = person(List.of());
        group(longer.bearer(), longer.subscription());
        // A second person whose alias is the start of the first one's.
        String objectId = UUID.randomUUID().toString();
        String shortAlias = longer.alias().substring(0, 4);
        String bearer = "Bearer " + AccessSignIn.armToken(objectId, shortAlias + "@example.com", List.of());
        String group = group(bearer, AccessEvaluator.personalSubscriptionId(objectId));

        storageAccount(bearer, group, longer.alias() + unique()).statusCode(403);
        storageAccount(bearer, group, shortAlias + "x" + unique()).statusCode(anyOf(equalTo(200), equalTo(202)));
    }

    @Test
    void theAdminsDefaultSubscriptionIsNotCovered() {
        String admin = "Bearer " + AccessSignIn.armToken(UUID.randomUUID().toString(), "admin@example.com",
            List.of(AccessModeProfile.ADMIN_GROUP));
        String group = group(admin, directory.defaultSubscriptionId());

        storageAccount(admin, group, "anything" + unique()).statusCode(anyOf(equalTo(200), equalTo(202)));
    }

    @Test
    void nobodyButAnAdminExemptsTheirSubscriptionOrRemovesThePolicy() {
        Person person = person(List.of());
        String group = group(person.bearer(), person.subscription());
        String assignment = "/providers/Microsoft.Management/managementGroups/" + directory.defaultTenantId()
            + "/providers/Microsoft.Authorization/policyAssignments/" + NamingPolicy.NAME;

        given().header("Authorization", person.bearer()).contentType("application/json")
            .body("{\"properties\":{\"policyAssignmentId\":\"" + assignment + "\",\"exemptionCategory\":\"Waiver\"}}")
            .when().put("/subscriptions/" + person.subscription()
                + "/providers/Microsoft.Authorization/policyExemptions/escape?api-version=2022-07-01-preview")
            .then().statusCode(403).body("error.code", equalTo("AuthorizationFailed"));
        given().header("Authorization", person.bearer())
            .when().delete(assignment + "?api-version=2023-04-01")
            .then().statusCode(403);

        storageAccount(person.bearer(), group, "files" + unique()).statusCode(403);
    }
}
