package io.floci.az.testing;

import io.restassured.response.Response;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;

/**
 * Signs a person in to floci-az in access mode the way the Azure CLI does, through {@link FakeEntraTenant}: authorize
 * at floci-az, "sign in" at the organization's tenant, follow its callback, and redeem floci-az's code.
 */
public final class AccessSignIn {

    /** The emulator's default tenant. */
    public static final String TENANT = "00000000-0000-0000-0000-000000000002";
    /** The Azure CLI's client id: a public client access mode knows by default. */
    public static final String AZURE_CLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
    public static final String REDIRECT_URI = "http://localhost:8400/";
    public static final String ARM_SCOPE = "https://management.core.windows.net//.default";

    private AccessSignIn() {
    }

    /** An ARM access token for a person with these groups. */
    public static String armToken(String objectId, String userPrincipalName, List<String> groups) {
        return token(objectId, userPrincipalName, groups, ARM_SCOPE);
    }

    /** An access token for {@code scope}, for a person with these groups. */
    public static String token(String objectId, String userPrincipalName, List<String> groups, String scope) {
        return redeem(signIn(objectId, userPrincipalName, groups, scope)).path("access_token");
    }

    /** A finished sign-in: the code and the verifier that redeem it. */
    public record Code(String code, String verifier, String scope) {
    }

    /** Signs in up to the code floci-az hands the client back. */
    public static Code signIn(String objectId, String userPrincipalName, List<String> groups, String scope) {
        String verifier = random();
        Response authorize = given().redirects().follow(false)
            .queryParam("client_id", AZURE_CLI).queryParam("redirect_uri", REDIRECT_URI)
            .queryParam("response_type", "code").queryParam("scope", scope + " openid offline_access")
            .queryParam("state", "client-state").queryParam("code_challenge", FakeEntraTenant.challenge(verifier))
            .queryParam("code_challenge_method", "S256")
            .when().get("/" + TENANT + "/oauth2/v2.0/authorize");
        if (authorize.statusCode() != 302) {
            throw new AssertionError("authorize answered " + authorize.statusCode() + ": " + authorize.asString());
        }
        Map<String, String> upstream = query(authorize.header("Location"));
        String upstreamCode = FakeEntraTenant.running().signIn(objectId, userPrincipalName, groups,
            upstream.get("code_challenge"), upstream.get("nonce"));
        Response callback = given().redirects().follow(false)
            .queryParam("state", upstream.get("state")).queryParam("code", upstreamCode)
            .when().get("/_floci/auth/callback");
        if (callback.statusCode() != 302) {
            throw new AssertionError("callback answered " + callback.statusCode() + ": " + callback.asString());
        }
        Map<String, String> back = query(callback.header("Location"));
        if (!"client-state".equals(back.get("state")) || back.get("code") == null) {
            throw new AssertionError("callback redirected to " + callback.header("Location"));
        }
        return new Code(back.get("code"), verifier, scope);
    }

    /** Redeems a code at floci-az's token endpoint, as the Azure CLI does. */
    public static Response redeem(Code code) {
        Response token = given().formParam("grant_type", "authorization_code").formParam("client_id", AZURE_CLI)
            .formParam("code", code.code()).formParam("redirect_uri", REDIRECT_URI)
            .formParam("code_verifier", code.verifier()).formParam("scope", code.scope() + " openid offline_access")
            .when().post("/" + TENANT + "/oauth2/v2.0/token");
        if (token.statusCode() != 200) {
            throw new AssertionError("token answered " + token.statusCode() + ": " + token.asString());
        }
        return token;
    }

    public static Map<String, String> query(String url) {
        Map<String, String> values = new HashMap<>();
        String query = URI.create(url).getRawQuery();
        if (query == null) {
            return values;
        }
        for (String pair : query.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                values.put(URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
        return values;
    }

    private static String random() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
