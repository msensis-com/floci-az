package io.floci.az.services.functions;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureErrorResponse;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.AzureServiceHandler;
import io.floci.az.core.JacksonConfig;
import io.floci.az.core.Resettable;
import io.floci.az.core.ServiceRoutes;
import io.floci.az.core.StoredObject;
import io.floci.az.core.access.AccessPolicy;
import io.floci.az.services.authorization.DataPlaneAuthorizer;
import io.floci.az.services.functions.FunctionModels.AppListResponse;
import io.floci.az.services.functions.FunctionModels.AppResponse;
import io.floci.az.services.functions.FunctionModels.CreateAppRequest;
import io.floci.az.services.functions.FunctionModels.DeployFunctionRequest;
import io.floci.az.services.functions.FunctionModels.FunctionApp;
import io.floci.az.services.functions.FunctionModels.FunctionDefinition;
import io.floci.az.services.functions.FunctionModels.FunctionListResponse;
import io.floci.az.services.functions.FunctionModels.FunctionResponse;
import io.floci.az.services.functions.PythonAppIndexer.IndexedFunction;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.cfg.DateTimeFeature;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Handles all Azure Functions emulation requests:
 *
 *   Management  — /{account}-functions/admin/apps/…
 *   Invocation  — /{account}-functions/api/{appName}/{funcName}
 */
@ApplicationScoped
public class FunctionsServiceHandler implements AzureServiceHandler, Resettable {

    private static final Logger LOG = Logger.getLogger(FunctionsServiceHandler.class);

    private static final String APP_PREFIX  = "__app__:";

    private final DataPlaneAuthorizer dataPlane;
    private final PythonAppIndexer indexer;
    private final StorageBackend<String, StoredObject> store;
    private final FunctionCodeStore codeStore;
    private final FunctionsExecutorService executor;
    private final WarmPool warmPool;
    private final EmulatorConfig config;
    private final ObjectMapper mapper;

    @Inject
    public FunctionsServiceHandler(StorageFactory storageFactory,
                                   FunctionCodeStore codeStore,
                                   FunctionsExecutorService executor,
                                   WarmPool warmPool,
                                   EmulatorConfig config,
                                   DataPlaneAuthorizer dataPlane,
                                   PythonAppIndexer indexer) {
        this.dataPlane = dataPlane;
        this.indexer   = indexer;
        this.store     = storageFactory.create("functions");
        this.codeStore = codeStore;
        this.executor  = executor;
        this.warmPool  = warmPool;
        this.config    = config;
        // Built here rather than injected, so it carries the large-payload string limit itself:
        // without it a function ZIP over 20 MB is rejected, which real Azure Functions accepts.
        this.mapper    = JacksonConfig.largePayloadMapperBuilder()
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();
    }

    @Override public String getServiceType() { return "functions"; }

    @Override
    public boolean enabled(String serviceType) {
        return config.services().functions().enabled();
    }

    @Override
    public AccessPolicy accessPolicy(String serviceType) {
        return AccessPolicy.VERIFIED;
    }

    @Override
    public ServiceRoutes routes() {
        return ServiceRoutes.builder()
                .account("-functions", "functions")
                .build();
    }

    @Override
    public Response handle(AzureRequest request) {
        String path   = request.resourcePath();
        String method = request.method();
        LOG.infof("FunctionsService: %s %s", method, path);

        if (path.startsWith("admin/")) {
            return handleAdmin(request, path.substring(6), method);
        }
        if (path.startsWith("api/")) {
            return handleInvoke(request, path.substring(4));
        }
        return error("NotImplemented", "Not implemented", 501);
    }

    // ── Management API ────────────────────────────────────────────────────────

    private Response handleAdmin(AzureRequest request, String subPath, String method) {
        // subPath examples: "apps", "apps/{appName}", "apps/{appName}/functions",
        //                   "apps/{appName}/functions/{funcName}"
        String[] parts = subPath.split("/", -1);
        if (parts.length == 0 || !parts[0].equals("apps")) {
            return error("NotImplemented", "Only /admin/apps/... is supported", 501);
        }

        if (parts.length == 1) {
            // admin/apps
            return "GET".equalsIgnoreCase(method) ? listApps(request) : methodNotAllowed();
        }

        String appName = parts[1];
        Optional<Response> refused = refusal(request, appName, siteAction(method, parts.length == 2));
        if (refused.isPresent()) {
            return refused.get();
        }

        if (parts.length == 2) {
            // admin/apps/{appName}
            return switch (method.toUpperCase()) {
                case "PUT"    -> createApp(request, appName);
                case "GET"    -> getApp(request, appName);
                case "DELETE" -> deleteApp(request, appName);
                default       -> methodNotAllowed();
            };
        }

        if (parts.length == 3 && parts[2].equals("functions")) {
            // admin/apps/{appName}/functions
            return "GET".equalsIgnoreCase(method) ? listFunctions(request, appName) : methodNotAllowed();
        }

        if (parts.length == 4 && parts[2].equals("functions")) {
            String funcName = parts[3];
            return switch (method.toUpperCase()) {
                case "PUT"    -> deployFunction(request, appName, funcName);
                case "GET"    -> getFunction(request, appName, funcName);
                case "DELETE" -> deleteFunction(request, appName, funcName);
                default       -> methodNotAllowed();
            };
        }

        return error("NotImplemented", "Unrecognised admin path: " + subPath, 501);
    }

    private Response createApp(AzureRequest request, String appName) {
        try {
            CreateAppRequest body = mapper.readValue(request.bodyStream(), CreateAppRequest.class);
            String runtime = body.runtime();
            if ((runtime == null || runtime.isBlank()) && body.linuxFxVersion() != null) {
                runtime = FunctionRuntime.runtimeFromLinuxFxVersion(body.linuxFxVersion());
            }
            if (runtime == null || runtime.isBlank()) {
                return error("InvalidInput", "runtime is required", 400);
            }
            FunctionRuntime.resolveImage(runtime, body.linuxFxVersion());
            String key = appKey(request.accountName(), appName);
            FunctionApp app = new FunctionApp(appName, request.accountName(),
                    runtime, body.linuxFxVersion(), body.environment(), Instant.now());
            store.put(key, toStoredObject(app));
            return Response.status(201).type(MediaType.APPLICATION_JSON)
                    .entity(toAppResponse(app)).build();
        } catch (JacksonException | IllegalArgumentException e) {
            return error("InvalidInput", "Invalid request body: " + e.getMessage(), 400);
        }
    }

    public void upsertApp(String accountName, String appName, String runtime, String linuxFxVersion,
                          Map<String, String> environment) {
        FunctionRuntime.resolveImage(runtime, linuxFxVersion);
        FunctionApp app = new FunctionApp(appName, accountName, runtime, linuxFxVersion,
                environment, Instant.now());
        store.put(appKey(accountName, appName), toStoredObject(app));
    }

    /**
     * Restarts a Function App as App Service's restart does: its warm containers are stopped, so its next invocation
     * starts a new one. An app with no warm container is left as it is.
     */
    public void restartApp(String accountName, String appName) {
        warmPool.drain(accountName + "/" + appName);
    }

    private Response getApp(AzureRequest request, String appName) {
        return store.get(appKey(request.accountName(), appName))
                .map(so -> {
                    try {
                        FunctionApp app = mapper.readValue(so.data(), FunctionApp.class);
                        return Response.ok(toAppResponse(app)).type(MediaType.APPLICATION_JSON).build();
                    } catch (JacksonException e) {
                        return Response.serverError().build();
                    }
                })
                .orElseGet(() -> error("AppNotFound", "Function app '" + appName + "' not found", 404));
    }

    private Response listApps(AzureRequest request) {
        if (dataPlane.enabled()) {
            Optional<Response> unauthenticated = refusal(request, "", "Microsoft.Web/sites/read")
                .filter(response -> response.getStatus() == 401);
            if (unauthenticated.isPresent()) {
                return unauthenticated.get();
            }
        }
        String prefix = appKey(request.accountName(), "");
        List<AppResponse> apps = store.scan(k -> k.startsWith(prefix)).stream()
                .filter(so -> so.key().startsWith(APP_PREFIX))
                .map(so -> {
                    try { return toAppResponse(mapper.readValue(so.data(), FunctionApp.class)); }
                    catch (JacksonException e) { return null; }
                })
                .filter(Objects::nonNull)
                // Access mode lists the apps the caller may read, as ARM lists the sites they can see.
                .filter(app -> dataPlane.functionAppRefusal(request, app.name(), "Microsoft.Web/sites/read").isEmpty())
                .collect(Collectors.toList());
        return Response.ok(new AppListResponse(apps)).type(MediaType.APPLICATION_JSON).build();
    }

    private Response deleteApp(AzureRequest request, String appName) {
        removeApp(request.accountName(), appName);
        return Response.noContent().build();
    }

    /**
     * Removes a Function App with everything it runs: its warm containers, its functions and their code. ARM calls
     * this when the site is deleted, on its own or with its resource group, as Azure removes a deleted app's
     * functions with it. An app that does not exist is left alone.
     */
    public void removeApp(String accountName, String appName) {
        // Drain the shared app container pool before removing all functions.
        warmPool.drain(accountName + "/" + appName);
        String fnPrefix = fnScanPrefix(accountName, appName);
        // Delete all function entries
        store.keys().stream()
                .filter(k -> k.startsWith(fnPrefix))
                .toList()
                .forEach(store::delete);
        // Delete app entry
        store.delete(appKey(accountName, appName));
        // Delete code
        codeStore.deleteApp(accountName, appName);
    }

    private synchronized Response deployFunction(AzureRequest request, String appName, String funcName) {
        // Verify app exists and get runtime
        Optional<StoredObject> appSo = store.get(appKey(request.accountName(), appName));
        if (appSo.isEmpty()) {
            return error("AppNotFound", "Function app '" + appName + "' not found", 404);
        }
        FunctionApp app;
        try {
            app = mapper.readValue(appSo.get().data(), FunctionApp.class);
        } catch (JacksonException e) {
            return Response.serverError().build();
        }

        try {
            DeployFunctionRequest body = mapper.readValue(request.bodyStream(), DeployFunctionRequest.class);

            // Decode and store code
            String codePath = null;
            if (body.zipBase64() != null && !body.zipBase64().isBlank()) {
                byte[] zipBytes = Base64.getDecoder().decode(body.zipBase64());
                codePath = codeStore.storeCode(
                        request.accountName(), appName, funcName, zipBytes).toString();
            }

            // Merge environment: app-level + function-level
            Map<String, String> env = new LinkedHashMap<>();
            if (app.environment() != null) env.putAll(app.environment());
            if (body.environment() != null) env.putAll(body.environment());
            int timeoutSeconds = body.timeoutSeconds() > 0 ? body.timeoutSeconds() : 230;

            if (codePath != null && codeStore.isPackageRootLayout(Path.of(codePath))) {
                return deployPythonApp(request.accountName(), app, funcName, body, Path.of(codePath),
                        env.isEmpty() ? null : env, timeoutSeconds);
            }

            if (hasIncompatibleLayout(request.accountName(), appName, funcName, false)) {
                codeStore.deleteCode(request.accountName(), appName, funcName);
                return error("IncompatibleFunctionLayout",
                        "Function app '" + appName + "' holds a Python v2 app, which cannot be mixed "
                                + "with v1 function directories", 409);
            }

            FunctionDefinition def = new FunctionDefinition(
                    appName, funcName, request.accountName(),
                    app.runtime(),
                    app.linuxFxVersion(),
                    body.handler() != null ? body.handler() : "index.handler",
                    timeoutSeconds,
                    env.isEmpty() ? null : env,
                    codePath,
                    Instant.now(),
                    false,
                    null,
                    null,
                    null);

            // Drain the app container on redeploy — container must restart with updated code.
            warmPool.drain(def.appKey());
            store.put(fnKey(request.accountName(), appName, funcName), toStoredObject(def));

            return Response.status(201).type(MediaType.APPLICATION_JSON)
                    .entity(toFunctionResponse(def, request.accountName())).build();
        } catch (JacksonException | IOException e) {
            return error("InvalidInput", "Invalid request body: " + e.getMessage(), 400);
        }
    }

    private Response getFunction(AzureRequest request, String appName, String funcName) {
        return store.get(fnKey(request.accountName(), appName, funcName))
                .map(so -> {
                    try {
                        FunctionDefinition def = readDefinition(so);
                        return Response.ok(toFunctionResponse(def, request.accountName()))
                                .type(MediaType.APPLICATION_JSON).build();
                    } catch (IOException | JacksonException e) {
                        return Response.serverError().build();
                    }
                })
                .orElseGet(() -> error("FunctionNotFound",
                        "Function '" + funcName + "' not found in app '" + appName + "'", 404));
    }

    private Response listFunctions(AzureRequest request, String appName) {
        String prefix = fnScanPrefix(request.accountName(), appName);
        List<FunctionResponse> fns = store.scan(k -> k.startsWith(prefix)).stream()
                .map(so -> {
                    try { return toFunctionResponse(
                            readDefinition(so), request.accountName()); }
                    catch (IOException | JacksonException e) { return null; }
                })
                .filter(Objects::nonNull)
                .collect(Collectors.toList());
        return Response.ok(new FunctionListResponse(fns)).type(MediaType.APPLICATION_JSON).build();
    }

    private Response deleteFunction(AzureRequest request, String appName, String funcName) {
        String key = fnKey(request.accountName(), appName, funcName);
        // Drain the app container — it must restart without the removed function.
        warmPool.drain(request.accountName() + "/" + appName);
        Optional<FunctionDefinition> removed = store.get(key).flatMap(stored -> {
            try {
                return Optional.of(readDefinition(stored));
            } catch (IOException | JacksonException e) {
                LOG.warnv("Deleting unreadable function {0}: {1}", key, e.getMessage());
                return Optional.empty();
            }
        });
        store.delete(key);
        if (removed.isPresent() && removed.get().packageRootLayout() && removed.get().codeLocalPath() != null) {
            // The functions of a Python v2 app share its package: it goes with the last of them.
            String shared = removed.get().codeLocalPath();
            boolean stillUsed = functionsOf(request.accountName(), appName).stream()
                    .anyMatch(other -> shared.equals(other.codeLocalPath()));
            if (!stillUsed) {
                codeStore.deleteCodeAt(Path.of(shared));
            }
        } else {
            codeStore.deleteCode(request.accountName(), appName, funcName);
        }
        return Response.noContent().build();
    }

    // ── Invocation ────────────────────────────────────────────────────────────

    private Response handleInvoke(AzureRequest request, String subPath) {
        // subPath: "{appName}/{funcName}[/extra...]"
        String[] parts = subPath.split("/", 3);
        if (parts.length < 2 || parts[0].isBlank() || parts[1].isBlank()) {
            return error("InvalidPath", "Expected api/{appName}/{funcName}", 400);
        }
        String appName  = parts[0];
        String funcName = parts[1];

        Optional<StoredObject> fnSo = store.get(fnKey(request.accountName(), appName, funcName));
        if (fnSo.isEmpty()) {
            LOG.warnf("Function NOT FOUND: %s/%s", appName, funcName);
            return error("FunctionNotFound",
                    "Function '" + funcName + "' not found in app '" + appName + "'", 404);
        }

        Optional<Response> refused = invocationRefusal(request, appName, fnSo.get());
        if (refused.isPresent()) {
            return refused.get();
        }

        if (config.services().functions().mocked()) {
            // Mocked mode: no runtime container is launched, so user code cannot execute.
            // Return a synthetic 200 stub so callers get a success shape.
            return Response.ok(Map.of(
                            "mocked", true,
                            "app", appName,
                            "function", funcName,
                            "message", "floci-az functions mocked mode: invocation not executed "
                                    + "(set floci-az.services.functions.mocked=false to run real functions)"))
                    .type(MediaType.APPLICATION_JSON)
                    .build();
        }

        try {
            FunctionDefinition def = readDefinition(fnSo.get());

            // All functions in the app share one container — collect them all so the
            // launcher can inject every function's code before starting the host.
            String fnPrefix = fnScanPrefix(request.accountName(), appName);
            List<FunctionModels.FunctionDefinition> appDefs = store.scan(k -> k.startsWith(fnPrefix)).stream()
                    .map(so -> {
                        try { return readDefinition(so); }
                        catch (IOException | JacksonException e) { return null; }
                    })
                    .filter(Objects::nonNull)
                    .collect(Collectors.toList());

            return executor.invoke(def, appDefs, request);
        } catch (IOException | JacksonException e) {
            return Response.serverError().build();
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    public void clear() {
        store.clear();
    }

    private FunctionDefinition readDefinition(StoredObject stored) throws IOException {
        return codeStore.normalize(mapper.readValue(stored.data(), FunctionDefinition.class));
    }

    /**
     * Registers every HTTP function of a Python v2 app, as the Functions host indexes them: the package is uploaded
     * once, under any name, and replaces the functions an earlier upload registered. Each answers at its Python
     * function name, routed to its decorator's route, with the auth level its code declares.
     */
    private Response deployPythonApp(String accountName, FunctionApp app, String uploadName, DeployFunctionRequest body,
                                     Path codePath, Map<String, String> env, int timeoutSeconds) throws IOException {
        String appName = app.appName();
        if (hasIncompatibleLayout(accountName, appName, uploadName, true)) {
            codeStore.deleteCode(accountName, appName, uploadName);
            return error("IncompatibleFunctionLayout",
                    "Function app '" + appName + "' holds v1 function directories, which cannot be mixed "
                            + "with a Python v2 app", 409);
        }
        String routePrefix = codeStore.routePrefix(codePath);
        List<FunctionDefinition> definitions = new ArrayList<>();
        try {
            for (IndexedFunction function : indexer.index(appName, codePath, app.runtime(), app.linuxFxVersion())) {
                if (function.isHttp()) {
                    definitions.add(pythonFunction(accountName, app, function.name(), function.route(),
                            function.authLevel() == null ? null : function.authLevel().toLowerCase(Locale.ROOT),
                            codePath, env, timeoutSeconds, routePrefix));
                }
            }
        } catch (PythonAppIndexer.AppCodeException e) {
            codeStore.deleteCode(accountName, appName, uploadName);
            return error("InvalidFunctionApp", "function_app.py failed to load: " + e.getMessage(), 400);
        } catch (RuntimeException e) {
            if (!config.services().functions().mocked()) {
                codeStore.deleteCode(accountName, appName, uploadName);
                LOG.warnv("Could not run {0}''s runtime to list its functions: {1}", appName, e.getMessage());
                return error("ServiceUnavailable",
                        "Could not start the Python runtime to read function_app.py: " + e.getMessage(), 503);
            }
            // Mocked Functions run no code: without a runtime to ask, the upload stands for one function.
            LOG.debugv("Registering {0} as uploaded, without reading its functions: {1}", uploadName, e.getMessage());
            definitions.add(pythonFunction(accountName, app, uploadName, null, null, codePath, env, timeoutSeconds,
                    routePrefix));
        }
        if (definitions.isEmpty()) {
            codeStore.deleteCode(accountName, appName, uploadName);
            return error("InvalidFunctionApp", "function_app.py declares no HTTP function", 400);
        }

        warmPool.drain(accountName + "/" + appName);
        for (FunctionDefinition earlier : functionsOf(accountName, appName)) {
            store.delete(fnKey(accountName, appName, earlier.funcName()));
            if (earlier.codeLocalPath() != null && !Path.of(earlier.codeLocalPath()).equals(codePath)) {
                codeStore.deleteCodeAt(Path.of(earlier.codeLocalPath()));
            }
        }
        for (FunctionDefinition definition : definitions) {
            store.put(fnKey(accountName, appName, definition.funcName()), toStoredObject(definition));
        }
        LOG.infov("Python v2 app {0}: {1}", appName,
                definitions.stream().map(FunctionDefinition::funcName).collect(Collectors.joining(", ")));
        FunctionDefinition answered = definitions.stream()
                .filter(definition -> definition.funcName().equals(uploadName))
                .findFirst().orElse(definitions.getFirst());
        return Response.status(201).type(MediaType.APPLICATION_JSON)
                .entity(toFunctionResponse(answered, accountName)).build();
    }

    private static FunctionDefinition pythonFunction(String accountName, FunctionApp app, String name, String route,
                                                     String authLevel, Path codePath, Map<String, String> env,
                                                     int timeoutSeconds, String routePrefix) {
        return new FunctionDefinition(app.appName(), name, accountName, app.runtime(), app.linuxFxVersion(),
                "function_app." + name, timeoutSeconds, env, codePath.toString(), Instant.now(), true, routePrefix,
                route, authLevel);
    }

    private List<FunctionDefinition> functionsOf(String accountName, String appName) {
        String prefix = fnScanPrefix(accountName, appName);
        List<FunctionDefinition> definitions = new ArrayList<>();
        for (StoredObject stored : store.scan(key -> key.startsWith(prefix))) {
            try {
                definitions.add(readDefinition(stored));
            } catch (IOException | JacksonException e) {
                LOG.warnv("Skipping unreadable function {0}: {1}", stored.key(), e.getMessage());
            }
        }
        return definitions;
    }

    private boolean hasIncompatibleLayout(String accountName, String appName,
                                          String funcName, boolean packageRootLayout) {
        String prefix = fnScanPrefix(accountName, appName);
        return store.scan(key -> key.startsWith(prefix)).stream()
                .filter(stored -> !stored.key().equals(fnKey(accountName, appName, funcName)))
                .map(stored -> {
                    try { return readDefinition(stored); }
                    catch (IOException | JacksonException e) { return null; }
                })
                .filter(Objects::nonNull)
                .filter(definition -> definition.codeLocalPath() != null)
                .anyMatch(definition -> packageRootLayout != definition.packageRootLayout());
    }

    private StoredObject toStoredObject(Object obj) {
        try {
            byte[] data = mapper.writeValueAsBytes(obj);
            String key = obj instanceof FunctionApp a ? appKey(a.accountName(), a.appName())
                    : obj instanceof FunctionDefinition d ? fnKey(d.accountName(), d.appName(), d.funcName())
                    : UUID.randomUUID().toString();
            return new StoredObject(key, data, Map.of(), Instant.now(), UUID.randomUUID().toString());
        } catch (Exception e) {
            throw new RuntimeException("Serialization error", e);
        }
    }

    private AppResponse toAppResponse(FunctionApp app) {
        return new AppResponse(app.appName(), app.runtime(), app.linuxFxVersion(),
                "Running", app.createdAt());
    }

    private FunctionResponse toFunctionResponse(FunctionDefinition def, String accountName) {
        String invokeUrl = config.effectiveBaseUrl() + "/" + accountName
                + "-functions/api/" + def.appName() + "/" + def.funcName();
        return new FunctionResponse(
                def.funcName(), def.appName(), def.runtime(), def.linuxFxVersion(), def.handler(),
                def.timeoutSeconds(), invokeUrl,
                def.codeLocalPath() != null ? "Ready" : "AwaitingDeploy",
                def.createdAt());
    }

    private static String appKey(String account, String appName) {
        return APP_PREFIX + account + "/" + appName;
    }

    private static String fnKey(String account, String appName, String funcName) {
        return account + "/" + appName + "/" + funcName;
    }

    private static String fnScanPrefix(String account, String appName) {
        return account + "/" + appName + "/";
    }

    /**
     * Access mode's refusal for invoking a function: none for an anonymous one, which Azure serves to anyone. Azure asks
     * a function key for any other; floci-az has none, so it asks a token with a role on the app instead.
     */
    private Optional<Response> invocationRefusal(AzureRequest request, String appName, StoredObject function) {
        if (!dataPlane.enabled()) {
            return Optional.empty();
        }
        try {
            if (isAnonymous(readDefinition(function))) {
                return Optional.empty();
            }
        } catch (IOException | JacksonException e) {
            LOG.debugv("Could not read function {0}, so it is not taken to be anonymous: {1}", function.key(),
                e.getMessage());
        }
        return refusal(request, appName, "Microsoft.Web/sites/read");
    }

    /** The action a management call needs on the app's ARM site: deleting the app itself is a delete. */
    private static String siteAction(String method, boolean appItself) {
        return switch (method.toUpperCase(Locale.ROOT)) {
            case "GET", "HEAD" -> "Microsoft.Web/sites/read";
            case "DELETE" -> appItself ? "Microsoft.Web/sites/delete" : "Microsoft.Web/sites/write";
            default -> "Microsoft.Web/sites/write";
        };
    }

    /** The refusal access mode answers for the caller of {@code appName}: 401 without a token, 403 without the role. */
    private Optional<Response> refusal(AzureRequest request, String appName, String action) {
        return dataPlane.functionAppRefusal(request, appName, action).map(reason -> reason.startsWith("This request needs")
            ? error("Unauthorized", reason, 401) : error("AuthorizationFailed", reason, 403));
    }

    /**
     * Whether an HTTP function is open to anyone, as Azure serves one whose trigger says {@code authLevel: anonymous}:
     * in its {@code function.json}, or for a Python v2 app as its code declared it when the app was indexed.
     */
    private boolean isAnonymous(FunctionDefinition definition) {
        if (definition.packageRootLayout()) {
            return "anonymous".equals(definition.authLevel());
        }
        if (definition.codeLocalPath() == null) {
            return false;
        }
        Path functionJson = Path.of(definition.codeLocalPath()).resolve("function.json");
        try {
            JsonNode bindings = mapper.readTree(Files.readString(functionJson)).path("bindings");
            for (JsonNode binding : bindings) {
                if ("httpTrigger".equalsIgnoreCase(binding.path("type").asString(""))) {
                    return "anonymous".equalsIgnoreCase(binding.path("authLevel").asString(""));
                }
            }
            return false;
        } catch (IOException | JacksonException e) {
            LOG.debugv("Could not read {0}, so the function is not taken to be anonymous: {1}", functionJson,
                e.getMessage());
            return false;
        }
    }

    private static Response error(String code, String message, int status) {
        return new AzureErrorResponse(code, message).toJsonResponse(status);
    }

    private static Response methodNotAllowed() {
        return error("MethodNotAllowed", "HTTP method not allowed on this resource", 405);
    }
}
