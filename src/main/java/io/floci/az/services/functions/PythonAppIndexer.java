package io.floci.az.services.functions;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.JacksonConfig;
import io.floci.az.core.docker.ContainerBuilder;
import io.floci.az.core.docker.ContainerLifecycleManager;
import io.floci.az.core.docker.ContainerLifecycleManager.ContainerStateInfo;
import io.floci.az.core.docker.ContainerSpec;
import io.floci.az.core.docker.ContainerStorageHelper;
import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Lists the functions of a Python v2 app by asking Python itself. The Azure Functions host learns a decorator app's
 * functions by importing {@code function_app.py} and reading what the {@code azure-functions} library registered;
 * this does the same, once per deployment, in the app's own runtime image with networking off. Blueprints, the app's
 * {@code http_auth_level}, a route's own {@code auth_level} and {@code @app.function_name} all come out as Azure
 * resolves them.
 */
@ApplicationScoped
public class PythonAppIndexer {

    private static final Logger LOG = Logger.getLogger(PythonAppIndexer.class);
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String SCRIPT_RESOURCE = "functions/python-index.py";
    private static final String SCRIPT_PATH = "/floci-index.py";
    private static final String RESULT = "FLOCI_INDEX ";
    private static final String FAILURE = "FLOCI_INDEX_ERROR ";
    private static final Duration TIMEOUT = Duration.ofSeconds(60);
    private static final int MEMORY_MB = 512;

    /** One function as the azure-functions library registered it. */
    @RegisterForReflection
    public record IndexedFunction(String name, String trigger, String route, List<String> methods, String authLevel) {
        public boolean isHttp() {
            return "httpTrigger".equalsIgnoreCase(trigger);
        }
    }

    /** The app's own code failed to import or to register its functions: the deployer's error to fix. */
    public static final class AppCodeException extends RuntimeException {
        public AppCodeException(String message) {
            super(message);
        }
    }

    private final ContainerBuilder containerBuilder;
    private final ContainerLifecycleManager lifecycleManager;
    private final ContainerLauncher launcher;
    private final EmulatorConfig config;

    @Inject
    public PythonAppIndexer(ContainerBuilder containerBuilder, ContainerLifecycleManager lifecycleManager,
                            ContainerLauncher launcher, EmulatorConfig config) {
        this.containerBuilder = containerBuilder;
        this.lifecycleManager = lifecycleManager;
        this.launcher = launcher;
        this.config = config;
    }

    /**
     * The functions the package at {@code codePath} declares.
     *
     * @throws AppCodeException when the app's Python fails, with Python's traceback as the message
     * @throws IllegalStateException when the runtime container could not be run at all
     */
    public List<IndexedFunction> index(String appName, Path codePath, String runtime, String linuxFxVersion)
            throws IOException {
        String image = FunctionRuntime.resolveImage(runtime, linuxFxVersion);
        ContainerSpec spec = containerBuilder.newContainer(image)
                .withName(ContainerStorageHelper.dockerName(config,
                        "fn-index-" + appName + "-" + UUID.randomUUID().toString().substring(0, 8)))
                .withLabels(launcher.labels(appName))
                .withNetworkMode("none")
                .withEntrypoint(List.of("python", SCRIPT_PATH))
                .withCmd(List.of())
                .withMemoryMb(MEMORY_MB)
                .build();
        String containerId = lifecycleManager.create(spec);
        Path archive = Files.createTempFile("floci-python-index-", ".tar");
        try {
            writeArchive(codePath, archive);
            try (InputStream tar = Files.newInputStream(archive)) {
                lifecycleManager.copyArchiveToContainer(containerId, tar);
            }
            lifecycleManager.start(containerId);
            awaitExit(containerId);
            return parse(lifecycleManager.logs(containerId, null, false));
        } finally {
            Files.deleteIfExists(archive);
            lifecycleManager.stopAndRemove(containerId, null);
        }
    }

    private static void writeArchive(Path codePath, Path archive) throws IOException {
        byte[] script;
        try (InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(SCRIPT_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + SCRIPT_RESOURCE);
            }
            script = in.readAllBytes();
        }
        try (OutputStream out = Files.newOutputStream(archive);
             TarArchiveOutputStream tar = ContainerLauncher.newTar(out)) {
            ContainerLauncher.writeTree(tar, codePath, "home/site/wwwroot/");
            TarArchiveEntry entry = new TarArchiveEntry(SCRIPT_PATH.substring(1));
            entry.setSize(script.length);
            entry.setMode(0644);
            tar.putArchiveEntry(entry);
            tar.write(script);
            tar.closeArchiveEntry();
        }
    }

    private void awaitExit(String containerId) {
        Instant deadline = Instant.now().plus(TIMEOUT);
        while (Instant.now().isBefore(deadline)) {
            Optional<ContainerStateInfo> state = lifecycleManager.containerState(containerId);
            if (state.isEmpty() || "exited".equals(state.get().status()) || "dead".equals(state.get().status())) {
                return;
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while reading the app's functions", e);
            }
        }
        throw new AppCodeException("Importing function_app.py took longer than " + TIMEOUT.toSeconds() + " seconds");
    }

    static List<IndexedFunction> parse(String output) {
        for (String line : output.split("\\R")) {
            try {
                if (line.startsWith(RESULT)) {
                    return MAPPER.readValue(line.substring(RESULT.length()), new TypeReference<List<IndexedFunction>>() { });
                }
                if (line.startsWith(FAILURE)) {
                    throw new AppCodeException(MAPPER.readValue(line.substring(FAILURE.length()), String.class).strip());
                }
            } catch (JacksonException e) {
                throw new IllegalStateException("Unreadable index output: " + e.getMessage(), e);
            }
        }
        LOG.debugv("The Python index printed no result: {0}", output);
        throw new IllegalStateException("The Python runtime printed no index"
                + (output.isBlank() ? "" : ": " + output.strip()));
    }
}
