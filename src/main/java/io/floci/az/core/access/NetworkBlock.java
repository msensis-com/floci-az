package io.floci.az.core.access;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/** One CIDR block ({@code 10.0.0.0/8}, {@code ::1/128}) and whether an address falls inside it. */
record NetworkBlock(byte[] network, int prefixLength) {

    static NetworkBlock parse(String cidr) {
        String trimmed = cidr.trim();
        int slash = trimmed.indexOf('/');
        if (slash < 0) {
            throw new IllegalArgumentException("Not a CIDR block (address/prefix): " + cidr);
        }
        byte[] address = literal(trimmed.substring(0, slash), cidr);
        int prefix;
        try {
            prefix = Integer.parseInt(trimmed.substring(slash + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Not a CIDR prefix length: " + cidr, e);
        }
        if (prefix < 0 || prefix > address.length * 8) {
            throw new IllegalArgumentException("CIDR prefix length out of range: " + cidr);
        }
        return new NetworkBlock(address, prefix);
    }

    boolean contains(String address) {
        byte[] candidate;
        try {
            candidate = literal(address, address);
        } catch (IllegalArgumentException notAnAddress) {
            // A remote address that is not an IP literal cannot be inside any block.
            return false;
        }
        if (candidate.length != network.length) {
            return false;
        }
        int fullBytes = prefixLength / 8;
        if (!Arrays.equals(candidate, 0, fullBytes, network, 0, fullBytes)) {
            return false;
        }
        int remainingBits = prefixLength % 8;
        if (remainingBits == 0) {
            return true;
        }
        int mask = 0xFF << (8 - remainingBits) & 0xFF;
        return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
    }

    /** The bytes of an IP literal. Never resolves a host name: only digits, dots, colons and hex are accepted. */
    private static byte[] literal(String text, String original) {
        String value = text.startsWith("[") && text.endsWith("]") ? text.substring(1, text.length() - 1) : text;
        if (value.isEmpty() || !value.matches("[0-9A-Fa-f:.]+")) {
            throw new IllegalArgumentException("Not an IP address: " + original);
        }
        try {
            return InetAddress.getByName(value).getAddress();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Not an IP address: " + original, e);
        }
    }
}
