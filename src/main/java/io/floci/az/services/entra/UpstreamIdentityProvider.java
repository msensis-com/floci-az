package io.floci.az.services.entra;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.JacksonConfig;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * The real Microsoft Entra ID tenant that access mode signs people in with ({@code floci-az.access.upstream}): builds
 * the authorize URL, redeems the code it returns, and checks the ID token it issues. floci-az trusts only what this
 * class verified: an RS256 ID token signed by a key the tenant publishes, issued by that tenant for floci-az's app
 * registration, in its lifetime, and carrying the nonce floci-az sent.
 */
@ApplicationScoped
public class UpstreamIdentityProvider {

    private static final Logger LOG = Logger.getLogger(UpstreamIdentityProvider.class);
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    private static final Duration TIMEOUT = Duration.ofSeconds(15);
    /** How long a refresh of the signing keys is skipped after one, so an unknown kid cannot hammer the tenant. */
    private static final Duration KEY_REFRESH_INTERVAL = Duration.ofMinutes(5);
    /** The path of floci-az's callback, under its base URL. */
    public static final String CALLBACK_PATH = "_floci/auth/callback";

    /** Who the real tenant says signed in. */
    public record UpstreamIdentity(String objectId, String tenantId, String userPrincipalName, String displayName,
                                   String mail, List<String> groups) {
    }

    /** The upstream refused the sign-in, or its answer did not verify. */
    public static class UpstreamSignInException extends Exception {
        public UpstreamSignInException(String message) {
            super(message);
        }

        public UpstreamSignInException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private final String authority;
    private final String tenantId;
    private final String clientId;
    private final String clientSecret;
    private final String callbackUri;
    private final HttpClient http;
    private final Clock clock;
    private final Map<String, PublicKey> signingKeys = new ConcurrentHashMap<>();
    private volatile Instant keysFetchedAt = Instant.MIN;

    @Inject
    public UpstreamIdentityProvider(EmulatorConfig config) {
        this(config.access().upstream().authority(), config.access().upstream().tenantId().orElse(""),
            config.access().upstream().clientId().orElse(""), config.access().upstream().clientSecret().orElse(""),
            trimTrailingSlash(config.effectiveBaseUrl()) + "/" + CALLBACK_PATH,
            HttpClient.newBuilder().connectTimeout(TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build(),
            Clock.systemUTC());
    }

    UpstreamIdentityProvider(String authority, String tenantId, String clientId, String clientSecret,
                             String callbackUri, HttpClient http, Clock clock) {
        this.authority = trimTrailingSlash(authority);
        this.tenantId = tenantId;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.callbackUri = callbackUri;
        this.http = http;
        this.clock = clock;
    }

    /** The prompts a client may ask the real tenant for; any other is replaced by {@link #DEFAULT_PROMPT}. */
    private static final Set<String> FORWARDED_PROMPTS = Set.of("select_account", "login", "consent");
    /**
     * Microsoft's account picker. Without a prompt Microsoft silently reuses an account the browser is already signed
     * in to, so someone holding a second account ends up signed in as the wrong one with no chance to choose.
     */
    static final String DEFAULT_PROMPT = "select_account";

    /**
     * The real tenant's authorize URL for one sign-in; {@code state} names the pending sign-in. {@code prompt} is the
     * client's own: {@code login} and {@code consent} are passed on, anything else (none included, since the person has
     * to reach the tenant to be signed in here) becomes Microsoft's account picker.
     */
    public String authorizeUrl(String state, String nonce, String codeChallenge, String loginHint, String prompt) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("client_id", clientId);
        params.put("response_type", "code");
        params.put("redirect_uri", callbackUri);
        params.put("response_mode", "query");
        params.put("scope", "openid profile email");
        params.put("state", state);
        params.put("nonce", nonce);
        params.put("code_challenge", codeChallenge);
        params.put("code_challenge_method", "S256");
        params.put("prompt", prompt != null && FORWARDED_PROMPTS.contains(prompt) ? prompt : DEFAULT_PROMPT);
        if (loginHint != null && !loginHint.isBlank()) {
            params.put("login_hint", loginHint);
        }
        return tenantBase() + "/oauth2/v2.0/authorize?" + form(params);
    }

    /** Redeems the code the real tenant returned and verifies the ID token it answers with. */
    public UpstreamIdentity redeem(String code, String codeVerifier, String expectedNonce)
            throws UpstreamSignInException {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("grant_type", "authorization_code");
        params.put("client_id", clientId);
        params.put("client_secret", clientSecret);
        params.put("code", code);
        params.put("redirect_uri", callbackUri);
        params.put("code_verifier", codeVerifier);
        params.put("scope", "openid profile email");
        JsonNode answer = post(tenantBase() + "/oauth2/v2.0/token", form(params));
        String idToken = answer.path("id_token").asString("");
        if (idToken.isEmpty()) {
            throw new UpstreamSignInException("The tenant answered the code without an ID token: "
                + answer.path("error_description").asString(answer.path("error").asString("no error given")));
        }
        return verify(idToken, expectedNonce);
    }

    /** The identity in an ID token, once its signature, issuer, audience, tenant, lifetime and nonce check out. */
    UpstreamIdentity verify(String idToken, String expectedNonce) throws UpstreamSignInException {
        String[] parts = idToken.split("\\.", -1);
        if (parts.length != 3) {
            throw new UpstreamSignInException("The ID token is not a JSON Web Token");
        }
        try {
            JsonNode header = decode(parts[0]);
            JsonNode claims = decode(parts[1]);
            if (!"RS256".equals(header.path("alg").asString())) {
                throw new UpstreamSignInException("The ID token is not signed with RS256");
            }
            PublicKey key = signingKey(header.path("kid").asString(""));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(key);
            signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!signature.verify(Base64.getUrlDecoder().decode(parts[2]))) {
                throw new UpstreamSignInException("The ID token signature does not verify");
            }
            requireEqual("iss", claims, tenantBase() + "/v2.0");
            requireEqual("aud", claims, clientId);
            requireEqual("tid", claims, tenantId);
            requireEqual("nonce", claims, expectedNonce);
            requireLifetime(claims);
            String objectId = claims.path("oid").asString("");
            if (objectId.isBlank()) {
                throw new UpstreamSignInException("The ID token names no object id (oid)");
            }
            String upn = firstPresent(claims, "preferred_username", "upn", "email");
            List<String> groups = new ArrayList<>();
            for (JsonNode group : claims.path("groups")) {
                groups.add(group.asString());
            }
            return new UpstreamIdentity(objectId, tenantId, upn, firstPresent(claims, "name"),
                firstPresent(claims, "email"), List.copyOf(groups));
        } catch (IllegalArgumentException | IOException | JacksonException e) {
            throw new UpstreamSignInException("The ID token could not be read", e);
        } catch (GeneralSecurityException e) {
            throw new UpstreamSignInException("The ID token signature could not be checked", e);
        }
    }

    private PublicKey signingKey(String kid) throws UpstreamSignInException {
        PublicKey key = signingKeys.get(kid);
        if (key != null) {
            return key;
        }
        Instant now = clock.instant();
        if (Duration.between(keysFetchedAt, now).compareTo(KEY_REFRESH_INTERVAL) > 0) {
            keysFetchedAt = now;
            refreshSigningKeys();
            key = signingKeys.get(kid);
        }
        if (key == null) {
            throw new UpstreamSignInException("The ID token is signed by key '" + kid
                + "', which the tenant does not publish");
        }
        return key;
    }

    private void refreshSigningKeys() throws UpstreamSignInException {
        JsonNode jwks = get(tenantBase() + "/discovery/v2.0/keys");
        Map<String, PublicKey> fresh = new LinkedHashMap<>();
        for (JsonNode jwk : jwks.path("keys")) {
            if (!"RSA".equals(jwk.path("kty").asString()) || jwk.path("kid").asString("").isEmpty()) {
                continue;
            }
            try {
                BigInteger modulus = new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("n").asString()));
                BigInteger exponent = new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("e").asString()));
                fresh.put(jwk.path("kid").asString(),
                    KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent)));
            } catch (IllegalArgumentException | GeneralSecurityException e) {
                LOG.warnv("Skipping an unreadable signing key {0} of the upstream tenant: {1}",
                    jwk.path("kid").asString(), e.getMessage());
            }
        }
        signingKeys.clear();
        signingKeys.putAll(fresh);
    }

    private void requireEqual(String claim, JsonNode claims, String expected) throws UpstreamSignInException {
        String actual = claims.path(claim).asString("");
        if (!actual.equals(expected)) {
            throw new UpstreamSignInException("The ID token's " + claim + " is '" + actual + "', not '" + expected + "'");
        }
    }

    private void requireLifetime(JsonNode claims) throws UpstreamSignInException {
        Instant now = clock.instant();
        if (!claims.path("exp").isNumber()
                || now.isAfter(Instant.ofEpochSecond(claims.path("exp").asLong()).plus(CLOCK_SKEW))) {
            throw new UpstreamSignInException("The ID token has expired");
        }
        if (claims.path("nbf").isNumber()
                && now.plus(CLOCK_SKEW).isBefore(Instant.ofEpochSecond(claims.path("nbf").asLong()))) {
            throw new UpstreamSignInException("The ID token is not valid yet");
        }
    }

    private static String firstPresent(JsonNode claims, String... names) {
        for (String name : names) {
            String value = claims.path(name).asString("");
            if (!value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private JsonNode get(String url) throws UpstreamSignInException {
        return send(HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT).GET().build());
    }

    private JsonNode post(String url, String form) throws UpstreamSignInException {
        return send(HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form)).build());
    }

    private JsonNode send(HttpRequest request) throws UpstreamSignInException {
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            return MAPPER.readTree(response.body());
        } catch (IOException | JacksonException e) {
            throw new UpstreamSignInException("The tenant could not be reached at " + request.uri().getHost(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpstreamSignInException("Interrupted while calling the tenant", e);
        }
    }

    private String tenantBase() {
        return authority + "/" + tenantId;
    }

    private static JsonNode decode(String part) throws IOException {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(part));
    }

    private static String form(Map<String, String> params) {
        return params.entrySet().stream()
            .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    }

    private static String trimTrailingSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }
}
