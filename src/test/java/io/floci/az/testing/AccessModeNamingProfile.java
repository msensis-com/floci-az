package io.floci.az.testing;

import java.util.HashMap;
import java.util.Map;

/**
 * {@link AccessModeProfile} with {@code access.naming-policy} on, and the team given the prefix {@link #TEAM_PREFIX}.
 * Its own profile, since the policy refuses the names the other access-mode tests choose.
 */
public class AccessModeNamingProfile extends AccessModeProfile {

    public static final String TEAM_PREFIX = "team";

    @Override
    public Map<String, String> getConfigOverrides() {
        Map<String, String> overrides = new HashMap<>(super.getConfigOverrides());
        overrides.put("floci-az.access.naming-policy", "true");
        overrides.put("floci-az.access.teams[0].prefix", TEAM_PREFIX);
        return overrides;
    }
}
