package io.floci.az.core.access;

import io.floci.az.core.auth.StorageAccountKeys;
import io.floci.az.testing.AccessModeProfile;
import io.floci.az.testing.AccessSignIn;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(AccessModeProfile.class)
@DisplayName("Access mode: the storage and Key Vault data planes verify every caller")
class AccessModeDataPlaneTest {

    private static final String PERSON = "1c2d3e4f-0000-4000-8000-00000000d001";
    private static final String VERSION = "2025-01-05";
    private static final DateTimeFormatter RFC1123 = DateTimeFormatter.RFC_1123_DATE_TIME.withZone(ZoneOffset.UTC);

    private String account;
    private String key1;

    private static String armToken() {
        return AccessSignIn.armToken(PERSON, "kim@example.com", List.of());
    }

    @BeforeEach
    void createAStorageAccount() {
        String arm = "Bearer " + armToken();
        String subscription = given().header("Authorization", arm).when().get("/subscriptions?api-version=2022-12-01")
            .then().statusCode(200).extract().path("value[0].subscriptionId");
        String group = "/subscriptions/" + subscription + "/resourceGroups/rg-access";
        given().header("Authorization", arm).contentType("application/json").body("{\"location\":\"eastus\"}")
            .when().put(group + "?api-version=2022-09-01").then().statusCode(anyOf(
                equalTo(200), equalTo(201)));
        account = "acc" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String accountId = group + "/providers/Microsoft.Storage/storageAccounts/" + account;
        given().header("Authorization", arm).contentType("application/json")
            .body("{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}")
            .when().put(accountId + "?api-version=2025-08-01").then().statusCode(anyOf(
                equalTo(200), equalTo(202)));
        key1 = given().header("Authorization", arm).when().post(accountId + "/listKeys?api-version=2025-08-01")
            .then().statusCode(200).extract().path("keys[0].value");
    }

    private RequestSpecification signedListContainers(String key) {
        String date = RFC1123.format(Instant.now());
        String stringToSign = "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:" + date + "\nx-ms-version:" + VERSION + "\n/"
            + account + "/" + account + "/\ncomp:list";
        return given().header("x-ms-date", date).header("x-ms-version", VERSION)
            .header("Authorization", "SharedKey " + account + ":" + hmac(key, stringToSign));
    }

    @Test
    void aStorageRequestWithNoCredentialIsRefused() {
        given().header("x-ms-version", VERSION).when().get("/" + account + "/?comp=list")
            .then().statusCode(403).body(containsString("carries no credential"));
    }

    @Test
    void theAccountsOwnKeySignsAndTheWellKnownDevelopmentKeyDoesNot() {
        signedListContainers(key1).when().get("/" + account + "/?comp=list").then().statusCode(200);
        signedListContainers(StorageAccountKeys.DEVELOPMENT_KEY).when().get("/" + account + "/?comp=list")
            .then().statusCode(403);
    }

    @Test
    void aBearerTokenMustBeForStorage() {
        String storage = AccessSignIn.token(PERSON, "kim@example.com", List.of(), "https://storage.azure.com/.default");
        given().header("Authorization", "Bearer " + storage).header("x-ms-version", VERSION)
            .when().get("/" + account + "/?comp=list").then().statusCode(200);
        given().header("Authorization", "Bearer " + armToken()).header("x-ms-version", VERSION)
            .when().get("/" + account + "/?comp=list").then().statusCode(401);
    }

    @Test
    void aQueueServiceSasIsRefusedSinceItsSignatureCannotBeChecked() {
        given().header("x-ms-version", VERSION)
            .queryParam("sv", VERSION).queryParam("se", "2099-01-01T00:00:00Z").queryParam("sp", "r")
            .queryParam("sig", "Zm9yZ2Vk")
            .when().get("/" + account + "-queue/somequeue/messages").then().statusCode(403);
    }

    @Test
    void keyVaultChallengesAndThenTakesOnlyItsOwnTokens() {
        String secrets = "/" + account + "-keyvault/secrets?api-version=7.4";
        given().when().get(secrets).then().statusCode(401)
            .header("WWW-Authenticate", containsString("resource=\"https://vault.azure.net\""));
        given().header("Authorization", "Basic dXNlcjpwYXNz").when().get(secrets).then().statusCode(401);
        given().header("Authorization", "Bearer " + armToken()).when().get(secrets).then().statusCode(401);
        String vault = AccessSignIn.token(PERSON, "kim@example.com", List.of(), "https://vault.azure.net/.default");
        given().header("Authorization", "Bearer " + vault).when().get(secrets).then().statusCode(200);
    }

    private static String hmac(String key, String stringToSign) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(Base64.getDecoder().decode(key), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
