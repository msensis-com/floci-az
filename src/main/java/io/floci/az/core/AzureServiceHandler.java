package io.floci.az.core;

import io.floci.az.core.access.AccessPolicy;
import jakarta.ws.rs.core.Response;

import java.util.Set;

public interface AzureServiceHandler {
    String getServiceType();                     // "blob", "queue", "table"
    Response handle(AzureRequest request);

    /**
     * Returns true if this handler can process requests for the given service type.
     * The default implementation delegates to {@link #getServiceType()}.
     * Override for handlers that serve multiple service types.
     */
    default boolean handlesServiceType(String serviceType) {
        return getServiceType().equals(serviceType);
    }

    /**
     * The host suffixes, account-name suffixes and ARM provider namespaces this handler claims.
     * {@link AzureRoutingFilter} assembles its dispatch tables from every handler at startup.
     * Handlers reachable only through path-shape stages (Entra, Monitor, ...) keep the default.
     */
    default ServiceRoutes routes() {
        return ServiceRoutes.NONE;
    }

    /**
     * Whether this handler currently serves {@code serviceType}. Handlers own their enablement so that
     * adding a service does not mean editing a central switch.
     *
     * <p>The parameter exists for the one multi-type handler: {@code CosmosEngineHandler} serves six
     * engine types whose enabled-state differs at runtime. Single-type handlers ignore it and simply
     * return their config flag.</p>
     *
     * <p>Must stay cheap and side-effect free — {@link AzureServiceRegistry} calls this on every
     * dispatch and deliberately does <em>not</em> cache the result, because Cosmos engine enablement
     * changes while the emulator runs.</p>
     */
    default boolean enabled(String serviceType) {
        return true;
    }

    /**
     * What access mode ({@code floci-az.access.enabled}) may let through to this handler's data plane for
     * {@code serviceType}. The default, {@link AccessPolicy#UNHARDENED}, keeps the data plane off in access mode, so a
     * handler is only reachable there once it declares that it verifies its callers. ARM requests are checked by the
     * ARM request gate whatever this says.
     */
    default AccessPolicy accessPolicy(String serviceType) {
        return AccessPolicy.UNHARDENED;
    }

    /**
     * The audiences a Bearer token to this handler's data plane may be issued for, as Azure's own service checks them
     * ({@code https://storage.azure.com}, {@code https://vault.azure.net}). Empty accepts any token the emulator
     * issued. Read in access mode only.
     */
    default Set<String> tokenAudiences(String serviceType) {
        return Set.of();
    }
}
