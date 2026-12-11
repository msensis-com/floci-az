package io.floci.az.services.authorization;

import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.equalToIgnoringCase;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: people and teams see and change only what their roles allow")
class AccessModeIsolationTest {

    private static final String API = "?api-version=2022-09-01";
    private static final String RBAC_API = "?api-version=2022-04-01";
    private static final String READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
    private static final String CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c";

    private record Person(String objectId, String token) {
        String bearer() {
            return "Bearer " + token;
        }

        String personalSubscription() {
            return AccessEvaluator.personalSubscriptionId(objectId);
        }
    }

    private static Person person(List<String> groups) {
        String objectId = UUID.randomUUID().toString();
        return new Person(objectId, AccessSignIn.armToken(objectId, objectId + "@example.com", groups));
    }

    private static String group(String subscription) {
        return "/subscriptions/" + subscription + "/resourceGroups/rg-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static void createGroup(Person person, String group) {
        given().header("Authorization", person.bearer()).contentType("application/json")
            .body("{\"location\":\"eastus\"}").when().put(group + API)
            .then().statusCode(anyOf(equalTo(200), equalTo(201)));
    }

    private static void assign(Person by, String scope, String role, Person to) {
        given().header("Authorization", by.bearer()).contentType("application/json")
            .body("{\"properties\":{\"roleDefinitionId\":\"/providers/Microsoft.Authorization/roleDefinitions/" + role
                + "\",\"principalId\":\"" + to.objectId() + "\"}}")
            .when().put(scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID() + RBAC_API)
            .then().statusCode(201);
    }

    @Test
    void everyoneSeesTheirOwnSubscriptionAndNotAnyoneElses() {
        Person alice = person(List.of());
        Person bob = person(List.of());
        given().header("Authorization", alice.bearer()).when().get("/subscriptions" + API).then().statusCode(200)
            .body("value.subscriptionId", hasItem(alice.personalSubscription()))
            .body("value.subscriptionId", not(hasItem(bob.personalSubscription())))
            .body("value.displayName", hasItem(containsString(alice.objectId())));
        given().header("Authorization", bob.bearer()).when().get("/subscriptions/" + alice.personalSubscription() + API)
            .then().statusCode(403).body("error.code", equalTo("AuthorizationFailed"));
    }

    @Test
    void nobodyChangesAnotherPersonsSubscription() {
        Person alice = person(List.of());
        Person bob = person(List.of());
        createGroup(alice, group(alice.personalSubscription()));
        given().header("Authorization", bob.bearer()).contentType("application/json").body("{\"location\":\"eastus\"}")
            .when().put(group(alice.personalSubscription()) + API).then().statusCode(403)
            .body("error.message", containsString("Microsoft.Resources/subscriptions/resourceGroups/write"));
    }

    @Test
    void aReaderReadsButNeitherWritesNorListsKeys() {
        Person alice = person(List.of());
        Person bob = person(List.of());
        String group = group(alice.personalSubscription());
        createGroup(alice, group);
        assign(alice, group, READER, bob);
        given().header("Authorization", bob.bearer()).when().get(group + API).then().statusCode(200);
        given().header("Authorization", bob.bearer()).contentType("application/json").body("{\"location\":\"eastus\"}")
            .when().put(group + API).then().statusCode(403);
        given().header("Authorization", bob.bearer()).when()
            .post(group + "/providers/Microsoft.Storage/storageAccounts/whatever/listKeys?api-version=2025-08-01")
            .then().statusCode(403).body("error.message", containsString("listKeys/action"));
        // A role anywhere in a subscription is enough to read the subscription itself, as Azure lists it.
        given().header("Authorization", bob.bearer()).when().get("/subscriptions/" + alice.personalSubscription() + API)
            .then().statusCode(200);
    }

    @Test
    void aContributorCannotHandOutRoles() {
        Person alice = person(List.of());
        Person bob = person(List.of());
        Person carol = person(List.of());
        String group = group(alice.personalSubscription());
        createGroup(alice, group);
        assign(alice, group, CONTRIBUTOR, bob);
        given().header("Authorization", bob.bearer()).contentType("application/json").body("{\"location\":\"westus\"}")
            .when().put(group + API).then().statusCode(anyOf(equalTo(200), equalTo(201)));
        given().header("Authorization", bob.bearer()).contentType("application/json")
            .body("{\"properties\":{\"roleDefinitionId\":\"/providers/Microsoft.Authorization/roleDefinitions/"
                + CONTRIBUTOR + "\",\"principalId\":\"" + carol.objectId() + "\"}}")
            .when().put(group + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID() + RBAC_API)
            .then().statusCode(403).body("error.message", containsString("Microsoft.Authorization/roleAssignments/write"));
    }

    @Test
    void resourceGraphAnswersEachCallerWithWhatTheyMayRead() {
        Person alice = person(List.of());
        Person bob = person(List.of());
        String group = group(alice.personalSubscription());
        createGroup(alice, group);
        String query = "{\"query\":\"resourcecontainers | project id\"}";
        given().header("Authorization", alice.bearer()).contentType("application/json").body(query)
            .when().post("/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01").then().statusCode(200)
            .body("data.id", hasItem(equalToIgnoringCase(group)));
        given().header("Authorization", bob.bearer()).contentType("application/json").body(query)
            .when().post("/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01").then().statusCode(200)
            .body("data.id", not(hasItem(equalToIgnoringCase(group))))
            .body("data.id", not(hasItem(equalToIgnoringCase("/subscriptions/" + alice.personalSubscription()))));
    }

    @Test
    void theTeamsGroupOwnsTheTeamSubscription() {
        Person member = person(List.of(AccessModeProfile.TEAM_GROUP));
        Person outsider = person(List.of());
        createGroup(member, group(AccessModeProfile.TEAM_SUBSCRIPTION));
        given().header("Authorization", member.bearer()).when().get("/subscriptions" + API).then()
            .body("value.subscriptionId", hasItem(AccessModeProfile.TEAM_SUBSCRIPTION));
        given().header("Authorization", outsider.bearer()).contentType("application/json")
            .body("{\"location\":\"eastus\"}").when().put(group(AccessModeProfile.TEAM_SUBSCRIPTION) + API)
            .then().statusCode(403);
        given().header("Authorization", outsider.bearer()).when().get("/subscriptions" + API).then()
            .body("value.subscriptionId", not(hasItem(AccessModeProfile.TEAM_SUBSCRIPTION)));
    }

    @Test
    void onlyAdminsUseTheDefaultSubscriptionAndWriteAtTheTenant() {
        String defaultSubscription = "/subscriptions/00000000-0000-0000-0000-000000000001";
        Person someone = person(List.of());
        Person admin = person(List.of(AccessModeProfile.ADMIN_GROUP));
        given().header("Authorization", someone.bearer()).when().get(defaultSubscription + API).then().statusCode(403);
        given().header("Authorization", admin.bearer()).when().get(defaultSubscription + API).then().statusCode(200);
        given().header("Authorization", someone.bearer()).contentType("application/json")
            .body("{\"properties\":{\"displayName\":\"mine\"}}")
            .when().put("/providers/Microsoft.Management/managementGroups/mine?api-version=2021-04-01")
            .then().statusCode(403);
    }
}
