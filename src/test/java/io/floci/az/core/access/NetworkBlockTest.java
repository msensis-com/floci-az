package io.floci.az.core.access;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkBlockTest {

    @Test
    void anAddressInsideTheBlockMatchesAndOneOutsideDoesNot() {
        NetworkBlock block = NetworkBlock.parse("172.16.0.0/12");
        assertTrue(block.contains("172.16.0.1"));
        assertTrue(block.contains("172.31.255.254"));
        assertFalse(block.contains("172.32.0.1"));
        assertFalse(block.contains("8.8.8.8"));
    }

    @Test
    void aPrefixThatIsNotAWholeNumberOfBytesComparesOnlyItsBits() {
        NetworkBlock block = NetworkBlock.parse("10.1.2.128/25");
        assertTrue(block.contains("10.1.2.200"));
        assertFalse(block.contains("10.1.2.127"));
    }

    @Test
    void ipv6AndIpv4NeverMatchEachOther() {
        assertTrue(NetworkBlock.parse("::1/128").contains("::1"));
        assertFalse(NetworkBlock.parse("::1/128").contains("127.0.0.1"));
        assertFalse(NetworkBlock.parse("127.0.0.0/8").contains("::1"));
    }

    @Test
    void aHostNameIsNeverResolvedAndNeverMatches() {
        assertFalse(NetworkBlock.parse("0.0.0.0/0").contains("localhost"));
        assertFalse(NetworkBlock.parse("0.0.0.0/0").contains(""));
    }

    @Test
    void aMalformedBlockIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> NetworkBlock.parse("10.0.0.0"));
        assertThrows(IllegalArgumentException.class, () -> NetworkBlock.parse("10.0.0.0/33"));
        assertThrows(IllegalArgumentException.class, () -> NetworkBlock.parse("example.com/8"));
    }
}
