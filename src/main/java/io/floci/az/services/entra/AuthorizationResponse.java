package io.floci.az.services.entra;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Hands the client the outcome of {@code /authorize} the way its {@code response_mode} asks: on the redirect URI's query
 * ({@code query}, the default for {@code response_type=code}), in its fragment ({@code fragment}), or as a form the
 * browser posts to it ({@code form_post}), which recent MSAL versions, the Azure CLI's included, insist on.
 */
final class AuthorizationResponse {

    /** The response modes {@code /authorize} serves, as discovery advertises them. */
    static final List<String> MODES = List.of("query", "fragment", "form_post");

    private AuthorizationResponse() {
    }

    /** Sends {@code code} and {@code state} to the client. */
    static Response code(String redirectUri, String responseMode, String code, String state) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("code", code);
        putIfPresent(params, "state", state);
        return send(redirectUri, responseMode, params);
    }

    /** Sends an OAuth error to the client. */
    static Response error(String redirectUri, String responseMode, String error, String description, String state) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("error", error);
        params.put("error_description", description);
        putIfPresent(params, "state", state);
        return send(redirectUri, responseMode, params);
    }

    private static Response send(String redirectUri, String responseMode, Map<String, String> params) {
        if ("form_post".equals(responseMode)) {
            return formPost(redirectUri, params);
        }
        StringBuilder location = new StringBuilder(redirectUri);
        location.append("fragment".equals(responseMode) ? '#' : (redirectUri.contains("?") ? '&' : '?'));
        boolean first = true;
        for (Map.Entry<String, String> param : params.entrySet()) {
            if (!first) {
                location.append('&');
            }
            first = false;
            location.append(encode(param.getKey())).append('=').append(encode(param.getValue()));
        }
        return Response.status(Response.Status.FOUND).location(URI.create(location.toString())).build();
    }

    /** A page whose form the browser submits to the redirect URI at once, as Entra answers {@code form_post}. */
    private static Response formPost(String redirectUri, Map<String, String> params) {
        StringBuilder html = new StringBuilder("<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
            + "<title>Working...</title></head><body onload=\"document.forms[0].submit()\">"
            + "<form method=\"POST\" action=\"").append(Html.escape(redirectUri)).append("\">");
        params.forEach((name, value) -> html.append("<input type=\"hidden\" name=\"").append(Html.escape(name))
            .append("\" value=\"").append(Html.escape(value)).append("\">"));
        html.append("<noscript><p>Script is disabled. Click Submit to continue.</p>"
            + "<input type=\"submit\" value=\"Submit\"></noscript></form></body></html>");
        return Response.ok(html.toString()).type(MediaType.TEXT_HTML_TYPE.withCharset("UTF-8"))
            .header("Cache-Control", "no-store").build();
    }

    private static void putIfPresent(Map<String, String> params, String name, String value) {
        if (value != null) {
            params.put(name, value);
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
