package io.floci.az.services.entra;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.services.entra.EntraModels.AuthorizationCode;
import io.floci.az.services.entra.EntraModels.DeviceAuthorization;
import io.floci.az.services.entra.EntraModels.PendingSignIn;
import io.floci.az.services.entra.UpstreamIdentityProvider.UpstreamIdentity;
import io.floci.az.services.entra.UpstreamIdentityProvider.UpstreamSignInException;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Access mode's sign-in: {@code /authorize} hands the person to the organization's real Entra ID tenant, and its
 * callback turns who that tenant says signed in into an emulator authorization code for the client that asked.
 * Clients keep signing in against floci-az exactly as before; only the step where a person proves who they are
 * moves to the real tenant.
 *
 * <p>Each sign-in updates the person's directory entry: their user object, under the object id the real tenant
 * gives them, and their membership of the real groups its ID token names. Groups that exist only in the emulator
 * keep the members they were given.
 */
@ApplicationScoped
public class UpstreamSignIn {

    private static final Logger LOG = Logger.getLogger(UpstreamSignIn.class);
    /** How long a person has to finish signing in at the real tenant. */
    private static final Duration PENDING_LIFETIME = Duration.ofMinutes(10);
    /** How long the emulator code the callback mints stays redeemable, as {@link AuthorizeEndpoint}'s do. */
    private static final Duration CODE_LIFETIME = Duration.ofMinutes(5);
    /** Marks a directory group that mirrors a real one, whose members each sign-in replaces. */
    static final String UPSTREAM_SOURCE = "flociUpstreamGroup";

    private final boolean enabled;
    private final Set<String> publicClients;
    /** The web console's client id and callback ({@code access.console}); null when no console is configured. */
    private final String consoleClientId;
    private final String consoleRedirectUri;
    private final EntraStore store;
    private final GraphDirectoryStore directoryStore;
    private final DirectoryReader directory;
    private final UpstreamIdentityProvider upstream;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public UpstreamSignIn(EmulatorConfig config, EntraStore store, GraphDirectoryStore directoryStore,
                          DirectoryReader directory, UpstreamIdentityProvider upstream) {
        this.enabled = config.access().enabled();
        this.publicClients = Set.copyOf(config.access().publicClients());
        this.consoleClientId = config.access().console().clientId().filter(id -> !id.isBlank()).orElse(null);
        this.consoleRedirectUri = config.access().console().redirectUri().filter(uri -> !uri.isBlank()).orElse(null);
        this.store = store;
        this.directoryStore = directoryStore;
        this.directory = directory;
        this.upstream = upstream;
    }

    /** Whether sign-in goes to the real tenant: in access mode. */
    public boolean enabled() {
        return enabled;
    }

    /**
     * Whether {@code clientId} may receive a code at {@code redirectUri}: a redirect URI its app registration in the
     * emulator's directory lists, or a loopback address for one of {@code access.public-clients}.
     */
    public boolean clientMayRedirect(String directoryTenantId, String clientId, String redirectUri) {
        if (consoleClientId != null && consoleClientId.equals(clientId)) {
            // The web console gets its codes at its own callback, and nowhere else.
            return consoleRedirectUri != null && consoleRedirectUri.equals(redirectUri);
        }
        for (String platform : List.of("web", "spa", "publicClient")) {
            if (directory.hasRedirectUri(directoryTenantId, clientId, platform, redirectUri)) {
                return true;
            }
        }
        return publicClients.contains(clientId) && isLoopback(redirectUri);
    }

    /** Whether the emulator's directory holds an app registration for {@code clientId}. */
    public boolean clientRegistered(String directoryTenantId, String clientId) {
        return directory.applicationByAppId(directoryTenantId, clientId).isPresent();
    }

    /** Whether a public client may redeem codes and refresh tokens without a secret. */
    public boolean isPublicClient(String clientId) {
        return enabled && clientId != null && publicClients.contains(clientId);
    }

    /** Parks the client's {@code /authorize} request and sends the person to the real tenant to sign in. */
    public Response start(EntraRequest request, Map<String, String> params, String clientId, String redirectUri,
                          String responseMode) {
        String verifier = randomToken();
        PendingSignIn pending = new PendingSignIn(randomToken(), request.tenantId(), request.directoryTenantId(),
            clientId, redirectUri, responseMode, params.get("scope"), params.get("state"), params.get("nonce"),
            params.get("code_challenge"), params.getOrDefault("code_challenge_method", "plain"), randomToken(),
            verifier, Instant.now().plus(PENDING_LIFETIME), null);
        store.putPendingSignIn(pending);
        String location = upstream.authorizeUrl(pending.key(), pending.upstreamNonce(), challenge(verifier),
            params.get("login_hint"), params.get("prompt"));
        return Response.status(Response.Status.FOUND).location(URI.create(location)).build();
    }

    /**
     * Finishes a sign-in when the real tenant calls back: redeems its code, records who signed in, and sends the
     * client its emulator code, or the error, at the redirect URI it asked for.
     */
    public Response complete(String state, String code, String error, String errorDescription) {
        Optional<PendingSignIn> found = state == null ? Optional.empty() : store.consumePendingSignIn(state);
        if (found.isEmpty() || found.get().expiresAt().isBefore(Instant.now())) {
            return page(Response.Status.BAD_REQUEST, "This sign-in has expired or was already used. "
                + "Start it again from your tool.");
        }
        PendingSignIn pending = found.get();
        if (error != null || code == null) {
            LOG.infov("The organization's tenant refused a sign-in for client {0}: {1} {2}",
                pending.clientId(), error, errorDescription);
            return redirectError(pending, "access_denied",
                errorDescription == null ? "The organization's tenant did not sign the user in." : errorDescription);
        }
        UpstreamIdentity identity;
        try {
            identity = upstream.redeem(code, pending.upstreamVerifier(), pending.upstreamNonce());
        } catch (UpstreamSignInException e) {
            LOG.warnv("A sign-in through the organization's tenant failed for client {0}: {1}",
                pending.clientId(), e.getMessage());
            return redirectError(pending, "access_denied", "The sign-in could not be verified.");
        }
        recordSignIn(pending.directoryTenantId(), identity);
        if (pending.deviceCode() != null) {
            return deviceSignedIn(pending.deviceCode(), identity);
        }
        AuthorizationCode authorizationCode = new AuthorizationCode(randomToken(), pending.tenantId(),
            pending.clientId(), pending.redirectUri(), pending.codeChallenge(), pending.codeChallengeMethod(),
            pending.scope(), identity.objectId(), pending.nonce(), pending.state(), Instant.now().plus(CODE_LIFETIME));
        store.putAuthorizationCode(authorizationCode);
        LOG.infov("Signed in {0} ({1}) through the organization's tenant for client {2}",
            identity.userPrincipalName(), identity.objectId(), pending.clientId());
        return AuthorizationResponse.code(pending.redirectUri(), pending.responseMode(), authorizationCode.code(),
            pending.state());
    }

    /** Sends the person to the organization's tenant to sign in for a device code sign-in. */
    public Response startDevice(DeviceAuthorization device) {
        String verifier = randomToken();
        PendingSignIn pending = new PendingSignIn(randomToken(), device.tenantId(), device.directoryTenantId(),
            device.clientId(), null, null, device.scope(), null, null, null, null, randomToken(), verifier,
            Instant.now().plus(PENDING_LIFETIME), device.deviceCode());
        store.putPendingSignIn(pending);
        String location = upstream.authorizeUrl(pending.key(), pending.upstreamNonce(), challenge(verifier), null, null);
        return Response.status(Response.Status.FOUND).location(URI.create(location)).build();
    }

    /**
     * Records who signed in for a device code and asks them to confirm it: until they do, the device gets nothing.
     * A link someone else sent, which signs the person in without them meaning to, stops at this question.
     */
    private Response deviceSignedIn(String deviceCode, UpstreamIdentity identity) {
        Optional<DeviceAuthorization> device = store.deviceAuthorization(deviceCode);
        if (device.isEmpty() || device.get().expiresAt().isBefore(Instant.now())) {
            return page(Response.Status.BAD_REQUEST, "This code has expired. Start the sign-in again on your device.");
        }
        String confirmToken = randomToken();
        store.putDeviceAuthorization(device.get().signedIn(identity.objectId(), confirmToken));
        String who = identity.userPrincipalName() == null ? identity.objectId() : identity.userPrincipalName();
        return confirmationPage(device.get(), who, confirmToken);
    }

    /** The person's answer to the confirmation: approve gives the device its tokens on its next poll. */
    public Response confirmDevice(String userCode, String confirmToken, boolean approve) {
        Optional<DeviceAuthorization> device = userCode == null ? Optional.empty()
            : store.deviceAuthorizationByUserCode(userCode);
        if (device.isEmpty() || device.get().confirmToken() == null || confirmToken == null
                || !MessageDigest.isEqual(device.get().confirmToken().getBytes(StandardCharsets.UTF_8),
                    confirmToken.getBytes(StandardCharsets.UTF_8))
                || device.get().expiresAt().isBefore(Instant.now())) {
            return page(Response.Status.BAD_REQUEST, "This sign-in has expired or was already answered.");
        }
        store.putDeviceAuthorization(device.get().decided(approve));
        LOG.infov("Device code sign-in for client {0} {1}", device.get().clientId(), approve ? "approved" : "declined");
        return page(Response.Status.OK, approve
            ? "You have signed in. You can close this window and return to your device."
            : "The sign-in was declined. You can close this window.");
    }

    private static Response confirmationPage(DeviceAuthorization device, String who, String confirmToken) {
        String html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>floci-az sign-in</title></head><body>"
            + "<p>Are you trying to sign in to floci-az as <b>" + Html.escape(who) + "</b> on another device, with the "
            + "application <code>" + Html.escape(device.clientId()) + "</code>?</p>"
            + "<p>Only continue if you started this sign-in yourself.</p>"
            + "<form method=\"post\" action=\"/_floci/auth/device/confirm\">"
            + "<input type=\"hidden\" name=\"user_code\" value=\"" + Html.escape(device.userCode()) + "\">"
            + "<input type=\"hidden\" name=\"confirm_token\" value=\"" + Html.escape(confirmToken) + "\">"
            + "<button type=\"submit\" name=\"decision\" value=\"approve\">Continue</button> "
            + "<button type=\"submit\" name=\"decision\" value=\"decline\">Cancel</button>"
            + "</form></body></html>";
        return Response.ok(html).type(MediaType.TEXT_HTML_TYPE.withCharset("UTF-8")).build();
    }

    /** Writes the person's user object and their membership of the real groups the tenant named. */
    synchronized void recordSignIn(String tenantId, UpstreamIdentity identity) {
        directoryStore.put(GraphDirectoryStore.user(tenantId, identity.objectId(), identity.userPrincipalName(),
            identity.displayName() == null ? identity.userPrincipalName() : identity.displayName(), identity.mail()));
        Set<String> current = new HashSet<>(identity.groups());
        for (String groupId : current) {
            if (directoryStore.get(tenantId, DirectoryEntitySet.GROUPS, groupId).isEmpty()) {
                DirectoryObject group = GraphDirectoryStore.group(tenantId, groupId, groupId, true);
                ObjectNode props = group.props();
                props.put(UPSTREAM_SOURCE, true);
                directoryStore.put(group);
            }
            directoryStore.addLink(tenantId, groupId, GraphDirectoryStore.MEMBERS, identity.objectId());
        }
        for (String groupId : directory.memberGroupIds(tenantId, identity.objectId())) {
            boolean mirrorsARealGroup = directoryStore.get(tenantId, DirectoryEntitySet.GROUPS, groupId)
                .map(group -> group.props().path(UPSTREAM_SOURCE).asBoolean(false)).orElse(false);
            if (mirrorsARealGroup && !current.contains(groupId)) {
                directoryStore.removeLink(tenantId, groupId, GraphDirectoryStore.MEMBERS, identity.objectId());
            }
        }
    }

    private Response redirectError(PendingSignIn pending, String error, String description) {
        return AuthorizationResponse.error(pending.redirectUri(), pending.responseMode(), error, description,
            pending.state());
    }

    static Response page(Response.Status status, String message) {
        String html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>floci-az sign-in</title></head>"
            + "<body><p>" + Html.escape(message) + "</p></body></html>";
        return Response.status(status).type(MediaType.TEXT_HTML_TYPE.withCharset("UTF-8")).entity(html).build();
    }

    /** {@code http://localhost}, {@code http://127.0.0.1} or {@code http://[::1]}, on any port and path. */
    static boolean isLoopback(String redirectUri) {
        if (redirectUri == null) {
            return false;
        }
        try {
            URI uri = new URI(redirectUri);
            String host = uri.getHost();
            return "http".equalsIgnoreCase(uri.getScheme()) && uri.getUserInfo() == null && host != null
                && (host.equalsIgnoreCase("localhost") || host.equals("127.0.0.1") || host.equals("[::1]"));
        } catch (URISyntaxException expected) {
            // Not a URI at all, so certainly not a loopback redirect.
            return false;
        }
    }

    private String randomToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challenge(String verifier) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

}
