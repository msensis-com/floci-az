package io.floci.az.services.web;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code GET /providers/Microsoft.Web/functionAppStacks} ({@code Provider_GetFunctionAppStacks}): the runtimes a function
 * app can be created with, in the shape of the spec's {@code GetFunctionAppStacks.json} example. The Azure CLI's
 * {@code az functionapp create} reads it to resolve {@code --runtime} and {@code --runtime-version} into the app's
 * {@code linuxFxVersion} and {@code FUNCTIONS_WORKER_RUNTIME}.
 *
 * <p>Only the runtimes floci-az runs are listed (Node.js, Python, Java, .NET isolated), each at the versions that are
 * still supported and that have an {@code mcr.microsoft.com/azure-functions} image floci-az starts for them. Every
 * version supports Functions {@code ~4} only, as Azure's current versions do.
 */
final class FunctionAppStacks {

    /** One runtime version: its {@code value}, display text, {@code linuxFxVersion} and end-of-life date. */
    private record Version(String value, String displayText, String linuxFxVersion, String endOfLife,
                           String gitHubVersion, boolean windows) {
    }

    /** One runtime and its versions, newest first. */
    private record Stack(String name, String displayText, String workerRuntime, String preferredOs,
                         List<Version> versions) {
    }

    private static final List<Stack> STACKS = List.of(
        new Stack("dotnet", ".NET", "dotnet-isolated", "windows", List.of(
            new Version("10.0", ".NET 10 Isolated", "DOTNET-ISOLATED|10.0", "2028-11-14", "10.0.x", true))),
        new Stack("node", "Node.js", "node", "windows", List.of(
            new Version("24", "Node.js 24", "Node|24", "2028-04-30", "24.x", true),
            new Version("22", "Node.js 22", "Node|22", "2027-04-30", "22.x", true))),
        new Stack("python", "Python", "python", "linux", List.of(
            new Version("3.13", "Python 3.13", "Python|3.13", "2029-10-31", "3.13", false),
            new Version("3.12", "Python 3.12", "Python|3.12", "2028-10-31", "3.12", false),
            new Version("3.11", "Python 3.11", "Python|3.11", "2027-10-31", "3.11", false))),
        new Stack("java", "Java", "java", "windows", List.of(
            new Version("25", "Java 25", "Java|25", "2031-09-30", "25", true),
            new Version("21", "Java 21", "Java|21", "2028-09-30", "21", true),
            new Version("17", "Java 17", "Java|17", "2027-09-30", "17", true))));

    private FunctionAppStacks() {
    }

    /**
     * The stacks, for {@code stackOsType} {@code Linux}, {@code Windows} or {@code All} (absent means all): a version's
     * settings for the other OS are left out, and a stack with no version for the OS asked for is too.
     */
    static Map<String, Object> list(String stackOsType) {
        String os = stackOsType == null ? "all" : stackOsType.toLowerCase(Locale.ROOT);
        boolean linux = !os.equals("windows");
        boolean windows = !os.equals("linux");
        List<Map<String, Object>> value = new ArrayList<>();
        for (Stack stack : STACKS) {
            List<Map<String, Object>> majors = new ArrayList<>();
            for (Version version : stack.versions()) {
                Map<String, Object> settings = new LinkedHashMap<>();
                if (linux) {
                    settings.put("linuxRuntimeSettings", linuxSettings(stack, version));
                }
                if (windows && version.windows()) {
                    settings.put("windowsRuntimeSettings", windowsSettings(stack, version));
                }
                if (settings.isEmpty()) {
                    continue;
                }
                Map<String, Object> minor = new LinkedHashMap<>();
                minor.put("displayText", version.displayText());
                minor.put("value", version.value());
                minor.put("stackSettings", settings);
                Map<String, Object> major = new LinkedHashMap<>();
                major.put("displayText", version.displayText());
                major.put("value", version.value());
                major.put("minorVersions", List.of(minor));
                majors.add(major);
            }
            if (majors.isEmpty()) {
                continue;
            }
            Map<String, Object> properties = new LinkedHashMap<>();
            properties.put("displayText", stack.displayText());
            properties.put("value", stack.name());
            properties.put("preferredOs", stack.preferredOs());
            properties.put("majorVersions", majors);
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", "/providers/Microsoft.Web/functionAppStacks/" + stack.name());
            entry.put("name", stack.name());
            entry.put("type", "Microsoft.Web/functionAppStacks");
            entry.put("properties", properties);
            value.add(entry);
        }
        return Map.of("value", value);
    }

    private static Map<String, Object> linuxSettings(Stack stack, Version version) {
        Map<String, Object> siteConfig = new LinkedHashMap<>();
        siteConfig.put("use32BitWorkerProcess", false);
        siteConfig.put("linuxFxVersion", version.linuxFxVersion());
        return settings(version.linuxFxVersion(), Map.of("FUNCTIONS_WORKER_RUNTIME", stack.workerRuntime()), siteConfig,
            version);
    }

    private static Map<String, Object> windowsSettings(Stack stack, Version version) {
        Map<String, String> appSettings = new LinkedHashMap<>();
        appSettings.put("FUNCTIONS_WORKER_RUNTIME", stack.workerRuntime());
        String runtimeVersion = version.value();
        if (stack.name().equals("node")) {
            runtimeVersion = "~" + version.value();
            appSettings.put("WEBSITE_NODE_DEFAULT_VERSION", runtimeVersion);
        }
        Map<String, Object> siteConfig = new LinkedHashMap<>();
        siteConfig.put("use32BitWorkerProcess", false);
        if (stack.name().equals("java")) {
            siteConfig.put("javaVersion", version.value());
        } else if (stack.name().equals("dotnet")) {
            siteConfig.put("netFrameworkVersion", "v" + version.value());
        }
        return settings(runtimeVersion, appSettings, siteConfig, version);
    }

    private static Map<String, Object> settings(String runtimeVersion, Map<String, String> appSettings,
                                                Map<String, Object> siteConfig, Version version) {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("runtimeVersion", runtimeVersion);
        settings.put("isPreview", false);
        settings.put("isDeprecated", false);
        settings.put("isHidden", false);
        settings.put("remoteDebuggingSupported", false);
        settings.put("appInsightsSettings", Map.of("isSupported", true));
        settings.put("gitHubActionSettings", Map.of("isSupported", true, "supportedVersion", version.gitHubVersion()));
        settings.put("appSettingsDictionary", appSettings);
        settings.put("siteConfigPropertiesDictionary", siteConfig);
        settings.put("supportedFunctionsExtensionVersions", List.of("~4"));
        settings.put("endOfLifeDate", version.endOfLife() + "T00:00:00Z");
        return settings;
    }
}
