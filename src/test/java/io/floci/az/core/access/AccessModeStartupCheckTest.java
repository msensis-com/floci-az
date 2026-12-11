package io.floci.az.core.access;

import io.floci.az.config.EmulatorConfig;
import org.junit.jupiter.api.Test;

import java.util.List;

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
        return config;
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
