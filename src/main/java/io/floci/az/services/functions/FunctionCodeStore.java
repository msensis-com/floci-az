package io.floci.az.services.functions;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.JacksonConfig;
import io.floci.az.services.functions.FunctionModels.FunctionDefinition;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * Manages function code packages on disk.
 * Each function's code lives at {basePath}/{account}/{appName}/{funcName}/.
 */
@ApplicationScoped
public class FunctionCodeStore {

    private static final Logger LOG = Logger.getLogger(FunctionCodeStore.class);
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private final EmulatorConfig config;
    private final FunctionZipExtractor extractor;

    @Inject
    public FunctionCodeStore(EmulatorConfig config, FunctionZipExtractor extractor) {
        this.config    = config;
        this.extractor = extractor;
    }

    /**
     * Extracts the ZIP into the code directory and returns the absolute path.
     */
    public Path storeCode(String account, String appName, String funcName, byte[] zipBytes)
            throws IOException {
        Path dir = codeDir(account, appName, funcName);
        deleteDir(dir);
        extractor.extractTo(zipBytes, dir);
        LOG.infov("Stored code for {0}/{1}/{2} at {3}", account, appName, funcName, dir);
        return dir;
    }

    public Path getCodePath(String account, String appName, String funcName) {
        return codeDir(account, appName, funcName);
    }

    public boolean isPackageRootLayout(Path codePath) {
        return Files.isRegularFile(codePath.resolve("function_app.py"));
    }

    public String routePrefix(Path codePath) throws IOException {
        Path hostJson = codePath.resolve("host.json");
        if (!Files.isRegularFile(hostJson)) {
            return null;
        }
        JsonNode root = MAPPER.readTree(Files.readString(hostJson, StandardCharsets.UTF_8));
        JsonNode routePrefix = root.path("extensions").path("http").get("routePrefix");
        return routePrefix != null && routePrefix.isString() ? routePrefix.asString() : null;
    }

    public FunctionDefinition normalize(FunctionDefinition definition) throws IOException {
        if (definition.codeLocalPath() == null) {
            return definition;
        }
        Path codePath = Path.of(definition.codeLocalPath());
        if (!isPackageRootLayout(codePath)) {
            return definition;
        }
        String prefix = definition.routePrefix() == null
                ? routePrefix(codePath) : definition.routePrefix();
        if (definition.packageRootLayout() && Objects.equals(prefix, definition.routePrefix())) {
            return definition;
        }
        return new FunctionDefinition(
                definition.appName(), definition.funcName(), definition.accountName(),
                definition.runtime(), definition.linuxFxVersion(), definition.handler(),
                definition.timeoutSeconds(), definition.environment(), definition.codeLocalPath(),
                definition.createdAt(), true, prefix, definition.functionRoute(), definition.authLevel());
    }

    /** Deletes a stored package by its path, as long as it lies under the code store. */
    public void deleteCodeAt(Path codePath) {
        Path normalized = codePath.toAbsolutePath().normalize();
        if (!normalized.startsWith(basePath().toAbsolutePath().normalize())) {
            LOG.warnv("Not deleting {0}: it is outside the function code store", codePath);
            return;
        }
        try {
            deleteDir(normalized);
        } catch (IOException e) {
            LOG.warnv("Failed to delete code at {0}: {1}", codePath, e.getMessage());
        }
    }

    public void deleteCode(String account, String appName, String funcName) {
        try {
            deleteDir(codeDir(account, appName, funcName));
        } catch (IOException e) {
            LOG.warnv("Failed to delete code for {0}/{1}/{2}: {3}", account, appName, funcName, e.getMessage());
        }
    }

    public void deleteApp(String account, String appName) {
        try {
            deleteDir(appDir(account, appName));
        } catch (IOException e) {
            LOG.warnv("Failed to delete app code for {0}/{1}: {2}", account, appName, e.getMessage());
        }
    }

    private Path codeDir(String account, String appName, String funcName) {
        return basePath().resolve(sanitize(account)).resolve(sanitize(appName)).resolve(sanitize(funcName));
    }

    private Path appDir(String account, String appName) {
        return basePath().resolve(sanitize(account)).resolve(sanitize(appName));
    }

    private Path basePath() {
        return Path.of(config.services().functions().codePath()
                .replace("${user.home}", System.getProperty("user.home")));
    }

    private static String sanitize(String name) {
        return name.replaceAll("[^a-zA-Z0-9_\\-.]", "_");
    }

    private static void deleteDir(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.delete(p); } catch (IOException ignored) {}
            });
        }
    }
}
