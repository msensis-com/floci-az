package io.floci.az.core.access;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureServiceRegistry;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Refuses to start in access mode while a secret is still one every copy of floci-az ships with, since anyone who has
 * read the source could use it, and says which data planes access mode serves.
 *
 * <p>Unlike a sidecar's startup, this failure is fatal on purpose: an instance that comes up open, on a network where
 * access mode was asked for, is worse than one that does not come up.
 */
@ApplicationScoped
public class AccessModeStartupCheck {

    private static final Logger LOG = Logger.getLogger(AccessModeStartupCheck.class);

    /** The SignalR access key every copy of floci-az ships with. */
    static final String DEFAULT_SIGNALR_KEY = "bG9jYWwtc2lnbmFsci1kZXZlbG9wbWVudC1rZXk=";

    /** The App Service managed identity header secret every copy of floci-az ships with. */
    static final String DEFAULT_MSI_HEADER_SECRET = "floci-az-msi-secret";

    private final EmulatorConfig config;
    private final AzureServiceRegistry registry;

    @Inject
    public AccessModeStartupCheck(EmulatorConfig config, AzureServiceRegistry registry) {
        this.config = config;
        this.registry = registry;
    }

    void onStart(@Observes StartupEvent event) {
        if (!config.access().enabled()) {
            return;
        }
        List<String> problems = problems(config);
        if (!problems.isEmpty()) {
            throw new IllegalStateException("Access mode refuses to start: " + String.join("; ", problems));
        }
        if (config.access().adminGroup().filter(group -> !group.isBlank()).isEmpty()) {
            LOG.warn("Access mode: no access.admin-group is set, so nobody can use the admin endpoints or the console");
        }
        TreeSet<String> served = new TreeSet<>();
        TreeSet<String> off = new TreeSet<>();
        for (Map.Entry<String, Boolean> service : registry.serviceEnablement().entrySet()) {
            if (service.getValue()) {
                AccessPolicy policy = registry.resolve(service.getKey())
                    .map(handler -> handler.accessPolicy(service.getKey())).orElse(AccessPolicy.UNHARDENED);
                (policy == AccessPolicy.UNHARDENED ? off : served).add(service.getKey());
            }
        }
        LOG.infov("Access mode: data planes served: {0}", served.isEmpty() ? "none" : String.join(", ", served));
        LOG.infov("Access mode: data planes off until they verify their callers: {0}",
            off.isEmpty() ? "none" : String.join(", ", off));
    }

    /** What keeps access mode from starting with this configuration; empty when nothing does. */
    static List<String> problems(EmulatorConfig config) {
        List<String> problems = new ArrayList<>();
        if (config.services().signalr().enabled() && DEFAULT_SIGNALR_KEY.equals(config.services().signalr().accessKey())) {
            problems.add("services.signalr.access-key is the public default; set FLOCI_AZ_SERVICES_SIGNALR_ACCESS_KEY "
                + "to a random base64 key, or disable SignalR");
        }
        if (config.services().managedIdentity().enabled()
                && config.services().managedIdentity().appServiceEnabled()
                && DEFAULT_MSI_HEADER_SECRET.equals(config.services().managedIdentity().appServiceHeaderSecret())) {
            problems.add("services.managed-identity.app-service-header-secret is the public default; set "
                + "FLOCI_AZ_SERVICES_MANAGED_IDENTITY_APP_SERVICE_HEADER_SECRET to a random value");
        }
        Set<String> subscriptions = new HashSet<>();
        subscriptions.add(config.services().arm().defaultSubscriptionId().toLowerCase(Locale.ROOT));
        config.subscriptions().forEach(subscription -> subscriptions.add(subscription.id().toLowerCase(Locale.ROOT)));
        for (EmulatorConfig.TeamConfig team : config.access().teams()) {
            if (!subscriptions.contains(team.subscriptionId().toLowerCase(Locale.ROOT))) {
                problems.add("access.teams names subscription " + team.subscriptionId()
                    + ", which is not listed under floci-az.subscriptions");
            }
        }
        EmulatorConfig.UpstreamConfig upstream = config.access().upstream();
        for (String missing : missingUpstreamSettings(upstream)) {
            problems.add("access.upstream." + missing + " is not set; set FLOCI_AZ_ACCESS_UPSTREAM_"
                + missing.toUpperCase(Locale.ROOT).replace('-', '_')
                + " to the organization's Entra ID tenant and floci-az's app registration in it");
        }
        return problems;
    }

    private static List<String> missingUpstreamSettings(EmulatorConfig.UpstreamConfig upstream) {
        List<String> missing = new ArrayList<>();
        if (upstream.tenantId().filter(value -> !value.isBlank()).isEmpty()) {
            missing.add("tenant-id");
        }
        if (upstream.clientId().filter(value -> !value.isBlank()).isEmpty()) {
            missing.add("client-id");
        }
        if (upstream.clientSecret().filter(value -> !value.isBlank()).isEmpty()) {
            missing.add("client-secret");
        }
        return missing;
    }
}
