package io.floci.az.services.entra;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UserTokenClaimsTest {

    @Test
    void inAccessModeASignInLastsTheSessionLifetimeAndTokensCarryTheUsersGroups() {
        DirectoryReader directory = mock(DirectoryReader.class);
        when(directory.memberGroupIds("tenant", "user")).thenReturn(Set.of("g2", "g1"));
        UserTokenClaims claims = new UserTokenClaims(true, Duration.ofHours(2), directory);
        Instant expiry = claims.refreshTokenExpiry(false);
        assertTrue(expiry.isBefore(Instant.now().plus(Duration.ofHours(2)).plusSeconds(5)));
        assertTrue(expiry.isAfter(Instant.now().plus(Duration.ofHours(2)).minusSeconds(5)));
        assertEquals(List.of("g1", "g2"), claims.of("2.0", "tenant", "user", "u@example.com").get("groups"));
    }

    @Test
    void outsideAccessModeEntrasOwnLifetimesApplyAndNoGroupsAreAdded() {
        UserTokenClaims claims = new UserTokenClaims(false, Duration.ofHours(2), mock(DirectoryReader.class));
        assertTrue(claims.refreshTokenExpiry(false).isAfter(Instant.now().plus(Duration.ofDays(89))));
        assertFalse(claims.of("2.0", "tenant", "user", "u@example.com").containsKey("groups"));
    }
}
