package io.floci.az.services.entra;

import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Response;

/**
 * {@code GET /_floci/auth/callback}: where the organization's real Entra ID tenant returns a person after they sign
 * in, in access mode. The redirect URI of floci-az's app registration in that tenant.
 */
@Path("/" + UpstreamIdentityProvider.CALLBACK_PATH)
public class UpstreamCallbackResource {

    private final UpstreamSignIn signIn;

    @Inject
    public UpstreamCallbackResource(UpstreamSignIn signIn) {
        this.signIn = signIn;
    }

    @GET
    public Response callback(@QueryParam("state") String state, @QueryParam("code") String code,
                             @QueryParam("error") String error,
                             @QueryParam("error_description") String errorDescription) {
        if (!signIn.enabled()) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        return signIn.complete(state, code, error, errorDescription);
    }
}
