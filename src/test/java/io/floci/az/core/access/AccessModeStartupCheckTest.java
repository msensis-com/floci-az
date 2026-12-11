package io.floci.az.core.access;

import io.floci.az.config.EmulatorConfig;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AccessModeStartupCheckTest {

    private static EmulatorConfig config(String signalRKey, String msiSecret) {
        EmulatorConfig config = mock(EmulatorConfig.class, RETURNS_DEEP_STUBS);
        when(config.services().signalr().enabled()).thenReturn(true);
        when(config.services().signalr().accessKey()).thenReturn(signalRKey);
        when(config.services().managedIdentity().enabled()).thenReturn(true);
        when(config.services().managedIdentity().appServiceEnabled()).thenReturn(true);
        when(config.services().managedIdentity().appServiceHeaderSecret()).thenReturn(msiSecret);
        when(config.services().arm().defaultSubscriptionId()).thenReturn("default-subscription");
        when(config.access().upstream().tenantId()).thenReturn(Optional.of("tenant"));
        when(config.access().upstream().clientId()).thenReturn(Optional.of("client"));
        when(config.access().upstream().clientSecret()).thenReturn(Optional.of("secret"));
        return config;
    }

    @Test
    void aTeamsSubscriptionMustBeConfigured() {
        EmulatorConfig config = config("b3du", "own-secret");
        EmulatorConfig.TeamConfig team = mock(EmulatorConfig.TeamConfig.class);
        when(team.subscriptionId()).thenReturn("unlisted");
        when(team.groupId()).thenReturn("group");
        when(config.access().teams()).thenReturn(List.of(team));
        List<String> problems = AccessModeStartupCheck.problems(config);
        assertEquals(1, problems.size());
        assertTrue(problems.get(0).contains("unlisted"));
        when(team.subscriptionId()).thenReturn("DEFAULT-subscription");
        assertTrue(AccessModeStartupCheck.problems(config).isEmpty());
    }

    @Test
    void accessModeCannotStartWithoutTheOrganizationsTenant() {
        EmulatorConfig config = config("b3du", "own-secret");
        when(config.access().upstream().tenantId()).thenReturn(Optional.empty());
        when(config.access().upstream().clientSecret()).thenReturn(Optional.of(" "));
        List<String> problems = AccessModeStartupCheck.problems(config);
        assertEquals(2, problems.size());
        assertTrue(problems.get(0).contains("FLOCI_AZ_ACCESS_UPSTREAM_TENANT_ID"));
        assertTrue(problems.get(1).contains("FLOCI_AZ_ACCESS_UPSTREAM_CLIENT_SECRET"));
    }

    @Test
    void theSecretsEveryCopyShipsWithKeepAccessModeFromStarting() {
        List<String> problems = AccessModeStartupCheck.problems(config(
            AccessModeStartupCheck.DEFAULT_SIGNALR_KEY, AccessModeStartupCheck.DEFAULT_MSI_HEADER_SECRET));
        assertEquals(2, problems.size());
        assertTrue(problems.get(0).contains("FLOCI_AZ_SERVICES_SIGNALR_ACCESS_KEY"));
        assertTrue(problems.get(1).contains("FLOCI_AZ_SERVICES_MANAGED_IDENTITY_APP_SERVICE_HEADER_SECRET"));
    }

    @Test
    void ownSecretsLetItStart() {
        assertTrue(AccessModeStartupCheck.problems(config("b3du", "own-secret")).isEmpty());
    }

    @Test
    void aDisabledServiceNeedsNoSecret() {
        EmulatorConfig config = config(AccessModeStartupCheck.DEFAULT_SIGNALR_KEY, "own-secret");
        when(config.services().signalr().enabled()).thenReturn(false);
        assertTrue(AccessModeStartupCheck.problems(config).isEmpty());
    }
}
