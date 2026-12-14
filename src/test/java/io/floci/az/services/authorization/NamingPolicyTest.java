package io.floci.az.services.authorization;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class NamingPolicyTest {

    @Test
    void aPersonalSubscriptionsPrefixIsItsOwnersAliasInLettersAndDigits() {
        assertEquals("jdoe", NamingPolicy.personalAlias("Personal (J.Doe@example.com)"));
        assertEquals("annmarie2", NamingPolicy.personalAlias("Personal (ann-marie_2@example.com)"));
    }

    @Test
    void subscriptionsWithoutAMailAliasHaveNoPrefix() {
        assertNull(NamingPolicy.personalAlias("Personal (3fa85f64-5717-4562-b3fc-2c963f66afa6)"));
        assertNull(NamingPolicy.personalAlias("Team"));
        assertNull(NamingPolicy.personalAlias(null));
    }

    @Test
    void twoSubscriptionsNeverShareAPrefix() {
        assertEquals("jdoe2", NamingPolicy.distinct("jdoe", Map.of("s1", "jdoe")));
        assertEquals("jdoe3", NamingPolicy.distinct("jdoe", Map.of("s1", "jdoe", "s2", "jdoe2")));
        assertEquals("jordan", NamingPolicy.distinct("jordan", Map.of("s1", "jo")));
        assertEquals("kim", NamingPolicy.distinct("kim", Map.of("s1", "jdoe")));
    }

    @Test
    void aLongAliasIsCutToLeaveRoomForAName() {
        assertEquals("christophera", NamingPolicy.distinct("christopheralexandropoulos", Map.of()));
        assertEquals("christopher2", NamingPolicy.distinct("christopheralexandropoulos",
            Map.of("s1", "christophera")));
    }
}
