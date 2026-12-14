package io.floci.az.services.graph;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.GraphDirectoryStore;
import io.floci.az.services.entra.TokenIssuer;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /v1.0/servicePrincipals}: list (with the {@code $filter} forms the Azure CLI and azurerm send), get by object id,
 * and create one for an application of the tenant, as {@code az ad sp create} and {@code az ad sp create-for-rbac} do.
 *
 * <p>Creating an application already gives it a service principal here, unlike Graph, which needs a separate create.
 * So a create for an application that has one answers {@code 201} with that principal rather than Graph's {@code 409}:
 * the clients that create both, as Graph requires, then work unchanged.
 */
final class GraphServicePrincipals {

    private static final Pattern EQUALS = Pattern.compile("\\s*(appId|displayName|id)\\s+eq\\s+'([^']*)'\\s*",
        Pattern.CASE_INSENSITIVE);
    private static final Pattern NAMES_ANY = Pattern.compile(
        "\\s*servicePrincipalNames/any\\(\\s*(\\w+)\\s*:\\s*\\1\\s+eq\\s+'([^']*)'\\s*\\)\\s*", Pattern.CASE_INSENSITIVE);
    /** What an unknown appId filter answered before this class: azurerm's local flow reads it back. */
    private static final String PLACEHOLDER_ID = "00000000-0000-0000-0000-000000000010";

    private final GraphDirectoryStore store;
    private final ObjectMapper mapper;
    private final String tenantId;
    private final String baseContext;
    private final boolean placeholderForUnknownAppId;

    /**
     * @param placeholderForUnknownAppId whether an {@code appId eq} filter that names no principal answers one
     *                                   placeholder, as this emulator always has outside access mode, rather than none
     */
    GraphServicePrincipals(GraphDirectoryStore store, ObjectMapper mapper, String tenantId, String baseContext,
                           boolean placeholderForUnknownAppId) {
        this.store = store;
        this.mapper = mapper;
        this.tenantId = tenantId;
        this.baseContext = baseContext;
        this.placeholderForUnknownAppId = placeholderForUnknownAppId;
    }

    /** Routes a {@code servicePrincipals...} path; null when the path is not one. */
    Response handle(AzureRequest request, String[] segments) {
        if (!segments[0].equalsIgnoreCase("servicePrincipals")) {
            return null;
        }
        String method = request.method().toUpperCase(Locale.ROOT);
        if (segments.length == 1) {
            return switch (method) {
                case "GET" -> list(request.queryParams().get("$filter"));
                case "POST" -> create(request);
                default -> methodNotAllowed();
            };
        }
        if (segments.length == 2 && method.equals("GET")) {
            return store.get(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, segments[1])
                .map(sp -> json(withContext(servicePrincipal(sp), "$metadata#servicePrincipals/$entity")))
                .orElseGet(() -> notFound(segments[1]));
        }
        return segments.length == 2 ? methodNotAllowed()
            : graphError(400, "Request_BadRequest", "Unsupported servicePrincipals segment: " + segments[2]);
    }

    private Response list(String filter) {
        Predicate<DirectoryObject> matches;
        String unknownAppId = null;
        if (filter == null || filter.isBlank()) {
            matches = sp -> true;
        } else {
            Matcher equals = EQUALS.matcher(filter);
            Matcher namesAny = NAMES_ANY.matcher(filter);
            if (equals.matches()) {
                String property = equals.group(1).toLowerCase(Locale.ROOT);
                String value = equals.group(2);
                matches = switch (property) {
                    case "appid" -> sp -> value.equalsIgnoreCase(sp.text("appId"));
                    case "displayname" -> sp -> value.equals(sp.text("displayName"));
                    default -> sp -> value.equalsIgnoreCase(sp.id());
                };
                unknownAppId = property.equals("appid") ? value : null;
            } else if (namesAny.matches()) {
                String value = namesAny.group(2);
                matches = sp -> value.equalsIgnoreCase(sp.text("appId"));
            } else {
                return graphError(400, "Request_UnsupportedQuery", "Unsupported query: " + filter);
            }
        }
        List<Map<String, Object>> value = store.list(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS).stream()
            .filter(matches)
            .map(this::servicePrincipal)
            .toList();
        if (value.isEmpty() && unknownAppId != null && placeholderForUnknownAppId) {
            value = List.of(Map.of("id", PLACEHOLDER_ID, "appId", unknownAppId));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("@odata.context", baseContext + "$metadata#servicePrincipals");
        body.put("value", value);
        return json(body);
    }

    private Response create(AzureRequest request) {
        Map<String, Object> body;
        try {
            byte[] bytes = request.bodyStream() == null ? new byte[0] : request.bodyStream().readAllBytes();
            body = bytes.length == 0 ? Map.of() : mapper.readValue(bytes, Map.class);
        } catch (IOException | JacksonException e) {
            return graphError(400, "Request_BadRequest", "The request body is not JSON.");
        }
        if (!(body.get("appId") instanceof String appId) || appId.isBlank()) {
            return graphError(400, "Request_BadRequest", "The service principal must name an appId.");
        }
        Optional<DirectoryObject> app = store.findByAlternateKey(tenantId, DirectoryEntitySet.APPLICATIONS, "appId", appId);
        if (app.isEmpty()) {
            // az ad sp create-for-rbac retries on this message, as Graph answers it while replication catches up.
            return graphError(400, "Request_BadRequest", "The appId '" + appId
                + "' of the service principal does not reference a valid application object.");
        }
        DirectoryObject sp = store.findByAlternateKey(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, "appId", appId)
            .orElseGet(() -> {
                DirectoryObject created = GraphDirectoryStore.servicePrincipal(tenantId,
                    TokenIssuer.deterministicGuid("sp:" + appId), appId, app.get().text("displayName"));
                store.put(created);
                return created;
            });
        return Response.status(201).entity(write(withContext(servicePrincipal(sp), "$metadata#servicePrincipals/$entity")))
            .type(MediaType.APPLICATION_JSON).build();
    }

    /**
     * The service principals of the applications {@code appIds} names, typed as {@code /me/ownedObjects} lists them. A
     * principal's owners are not recorded here, so a principal is taken to be owned by whoever owns its application,
     * which created it.
     */
    List<Map<String, Object>> ofApplications(Set<String> appIds) {
        return store.list(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS).stream()
            .filter(sp -> sp.text("appId") != null && appIds.contains(sp.text("appId").toLowerCase(Locale.ROOT)))
            .map(sp -> {
                Map<String, Object> typed = new LinkedHashMap<>();
                typed.put("@odata.type", "#microsoft.graph.servicePrincipal");
                typed.putAll(servicePrincipal(sp));
                return typed;
            })
            .toList();
    }

    /** A service principal as Graph returns one, with the properties the Azure CLI reads. */
    private Map<String, Object> servicePrincipal(DirectoryObject sp) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", sp.id());
        out.put("appId", sp.text("appId"));
        out.put("displayName", sp.text("displayName"));
        out.put("accountEnabled", true);
        out.put("servicePrincipalType", "Application");
        out.put("servicePrincipalNames", List.of(sp.text("appId")));
        out.put("appOwnerOrganizationId", tenantId);
        return out;
    }

    private Map<String, Object> withContext(Map<String, Object> entity, String context) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("@odata.context", baseContext + context);
        out.putAll(entity);
        return out;
    }

    private Response notFound(String id) {
        return graphError(404, "Request_ResourceNotFound", "Resource '" + id + "' does not exist or one of its queried "
            + "reference-property objects are not present.");
    }

    private Response methodNotAllowed() {
        return graphError(405, "Request_BadRequest", "The method is not allowed on this resource.");
    }

    private Response graphError(int status, String code, String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("code", code);
        error.put("message", message);
        error.put("innerError", Map.of("date", Instant.now().toString(), "request-id", UUID.randomUUID().toString(),
            "client-request-id", UUID.randomUUID().toString()));
        return Response.status(status).entity(write(Map.of("error", error))).type(MediaType.APPLICATION_JSON).build();
    }

    private Response json(Object body) {
        return Response.ok(write(body)).type(MediaType.APPLICATION_JSON).build();
    }

    private String write(Object body) {
        try {
            return mapper.writeValueAsString(body);
        } catch (JacksonException e) {
            throw new IllegalStateException("Could not write a Graph response", e);
        }
    }
}
