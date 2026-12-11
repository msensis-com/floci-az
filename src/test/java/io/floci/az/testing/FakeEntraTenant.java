package io.floci.az.testing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * A stand-in for the organization's real Entra ID tenant in access-mode tests: publishes a signing key, and answers
 * the token endpoint with an RS256 ID token for whoever a test says signed in. Started once per test profile as a
 * Quarkus test resource, which points {@code floci-az.access.upstream} at it.
 */
public class FakeEntraTenant implements QuarkusTestResourceLifecycleManager {

    public static final String TENANT_ID = "7a1b2c3d-0000-4000-8000-00000000c0de";
    public static final String CLIENT_ID = "0f1e2d3c-0000-4000-8000-0000000f10c1";
    public static final String CLIENT_SECRET = "fake-upstream-secret";

    /** Who signs in when a code is redeemed, and the PKCE challenge and nonce the authorize request carried. */
    public record SignIn(String objectId, String userPrincipalName, List<String> groups, String codeChallenge,
                         String nonce) {
    }

    private static volatile FakeEntraTenant running;

    private final Map<String, SignIn> codes = new ConcurrentHashMap<>();
    private HttpServer server;
    private KeyPair keys;
    private String authority;

    /** The tenant the current test profile started. */
    public static FakeEntraTenant running() {
        return running;
    }

    @Override
    public Map<String, String> start() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            keys = generator.generateKeyPair();
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Could not start the fake Entra tenant", e);
        }
        server.createContext("/" + TENANT_ID + "/discovery/v2.0/keys", this::keys);
        server.createContext("/" + TENANT_ID + "/oauth2/v2.0/token", this::token);
        server.start();
        authority = "http://127.0.0.1:" + server.getAddress().getPort();
        running = this;
        return Map.of(
            "floci-az.access.upstream.authority", authority,
            "floci-az.access.upstream.tenant-id", TENANT_ID,
            "floci-az.access.upstream.client-id", CLIENT_ID,
            "floci-az.access.upstream.client-secret", CLIENT_SECRET);
    }

    @Override
    public void stop() {
        if (server != null) {
            server.stop(0);
        }
        running = null;
    }

    /**
     * What the real tenant would do after the person signs in at its authorize URL: returns the code it sends back
     * to floci-az's callback, bound to the challenge and nonce of that URL.
     */
    public String signIn(String objectId, String userPrincipalName, List<String> groups, String codeChallenge,
                         String nonce) {
        String code = UUID.randomUUID().toString();
        codes.put(code, new SignIn(objectId, userPrincipalName, groups, codeChallenge, nonce));
        return code;
    }

    public String authority() {
        return authority;
    }

    private void keys(HttpExchange exchange) throws IOException {
        RSAPublicKey key = (RSAPublicKey) keys.getPublic();
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String body = "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"fake-key\",\"n\":\""
            + encoder.encodeToString(unsigned(key.getModulus().toByteArray())) + "\",\"e\":\""
            + encoder.encodeToString(unsigned(key.getPublicExponent().toByteArray())) + "\"}]}";
        respond(exchange, 200, body);
    }

    private void token(HttpExchange exchange) throws IOException {
        Map<String, String> form = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        SignIn signIn = codes.remove(form.getOrDefault("code", ""));
        if (signIn == null || !CLIENT_SECRET.equals(form.get("client_secret"))
                || !CLIENT_ID.equals(form.get("client_id"))
                || !signIn.codeChallenge().equals(challenge(form.getOrDefault("code_verifier", "")))) {
            respond(exchange, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS70000: bad code\"}");
            return;
        }
        long now = Instant.now().getEpochSecond();
        String groups = signIn.groups().stream().map(group -> "\"" + group + "\"").collect(Collectors.joining(","));
        String claims = "{\"iss\":\"" + authority + "/" + TENANT_ID + "/v2.0\",\"aud\":\"" + CLIENT_ID
            + "\",\"tid\":\"" + TENANT_ID + "\",\"oid\":\"" + signIn.objectId() + "\",\"sub\":\"s\""
            + ",\"preferred_username\":\"" + signIn.userPrincipalName() + "\",\"name\":\"Test Person\""
            + ",\"nonce\":\"" + signIn.nonce() + "\",\"iat\":" + now + ",\"nbf\":" + now + ",\"exp\":" + (now + 3600)
            + ",\"groups\":[" + groups + "]}";
        respond(exchange, 200, "{\"token_type\":\"Bearer\",\"id_token\":\"" + sign(claims) + "\"}");
    }

    private String sign(String claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String unsigned = encoder.encodeToString("{\"alg\":\"RS256\",\"kid\":\"fake-key\",\"typ\":\"JWT\"}"
            .getBytes(StandardCharsets.UTF_8)) + "." + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(keys.getPrivate());
            signature.update(unsigned.getBytes(StandardCharsets.US_ASCII));
            return unsigned + "." + encoder.encodeToString(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign the fake ID token", e);
        }
    }

    public static String challenge(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] unsigned(byte[] twosComplement) {
        if (twosComplement.length > 1 && twosComplement[0] == 0) {
            byte[] trimmed = new byte[twosComplement.length - 1];
            System.arraycopy(twosComplement, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return twosComplement;
    }

    private static Map<String, String> form(String body) {
        Map<String, String> values = new HashMap<>();
        for (String pair : body.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                values.put(URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
        return values;
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
