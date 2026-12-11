package io.floci.az.services.entra;

import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * The pages a person uses to finish a device code sign-in in access mode: {@code /_floci/auth/device} asks for the
 * code the device shows and sends them to the organization's tenant; {@code /_floci/auth/device/confirm} takes their
 * answer to "is this you?" after they signed in.
 */
@Path("/" + DeviceCodeEndpoint.VERIFICATION_PATH)
public class DeviceCodeResource {

    private final UpstreamSignIn signIn;
    private final EntraStore store;

    @Inject
    public DeviceCodeResource(UpstreamSignIn signIn, EntraStore store) {
        this.signIn = signIn;
        this.store = store;
    }

    @GET
    public Response form(@QueryParam("user_code") String userCode) {
        if (!signIn.enabled()) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        String html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>floci-az sign-in</title></head><body>"
            + "<p>Enter the code your device shows to sign in to floci-az.</p>"
            + "<form method=\"post\" action=\"/" + DeviceCodeEndpoint.VERIFICATION_PATH + "\">"
            + "<input name=\"user_code\" autocomplete=\"off\" autofocus value=\"" + Html.escape(userCode) + "\"> "
            + "<button type=\"submit\">Next</button></form></body></html>";
        return Response.ok(html).type(MediaType.TEXT_HTML_TYPE.withCharset("UTF-8")).build();
    }

    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response enterCode(@FormParam("user_code") String userCode) {
        if (!signIn.enabled()) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        String normalized = userCode == null ? "" : userCode.trim().replace("-", "").toUpperCase(Locale.ROOT);
        Optional<EntraModels.DeviceAuthorization> device = normalized.isEmpty() ? Optional.empty()
            : store.deviceAuthorizationByUserCode(normalized);
        if (device.isEmpty() || device.get().expiresAt().isBefore(Instant.now()) || device.get().approved()
                || device.get().declined()) {
            return UpstreamSignIn.page(Response.Status.BAD_REQUEST,
                "That code is not valid or has expired. Check the code on your device and try again.");
        }
        return signIn.startDevice(device.get());
    }

    @POST
    @Path("confirm")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response confirm(@FormParam("user_code") String userCode, @FormParam("confirm_token") String confirmToken,
                            @FormParam("decision") String decision) {
        if (!signIn.enabled()) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        return signIn.confirmDevice(userCode, confirmToken, "approve".equals(decision));
    }
}
