package io.floci.az.testing;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.List;
import java.util.Map;

/**
 * Access mode ({@code floci-az.access.enabled}) with the secrets it refuses to start without. Shared by every test
 * of access mode, since each distinct profile costs a Quarkus build.
 */
public class AccessModeProfile implements QuarkusTestProfile {

    /** The admin group's object id. */
    public static final String ADMIN_GROUP = "6f0e3c55-6d1b-4c4b-9f43-1d8a7c2b5e10";
    /** A team: the members of {@link #TEAM_GROUP} own {@link #TEAM_SUBSCRIPTION}. */
    public static final String TEAM_GROUP = "7a8b9c0d-6d1b-4c4b-9f43-1d8a7c2b5e20";
    public static final String TEAM_SUBSCRIPTION = "5eedc0de-0000-4000-8000-00000000fee1";

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of(
            "floci-az.subscriptions[0].id", TEAM_SUBSCRIPTION,
            "floci-az.subscriptions[0].display-name", "Team",
            "floci-az.access.teams[0].subscription-id", TEAM_SUBSCRIPTION,
            "floci-az.access.teams[0].group-id", TEAM_GROUP,
            "floci-az.access.enabled", "true",
            "floci-az.access.admin-group", ADMIN_GROUP,
            "floci-az.services.signalr.access-key", "dGVzdC1vbmx5LXNpZ25hbHIta2V5LWZvci1hY2Nlc3M=",
            "floci-az.services.managed-identity.app-service-header-secret", "test-only-msi-secret");
    }

    /** The organization's tenant, faked: sign-in in access mode always goes through it. */
    @Override
    public List<TestResourceEntry> testResources() {
        return List.of(new TestResourceEntry(FakeEntraTenant.class));
    }
}
