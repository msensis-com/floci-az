package io.floci.az.core.access;

/**
 * What a handler's data plane needs from {@link AccessGate} in access mode. ARM requests pass the ARM request gate,
 * which checks their tokens whatever the handler declares, so this is about every other request a handler serves.
 */
public enum AccessPolicy {
    /**
     * The handler checks no credential of its own, so access mode serves its data plane only to a member of the admin
     * group, with a token the emulator issued.
     */
    UNHARDENED,
    /**
     * The handler refuses a request whose credential it cannot verify, a missing one included. The gate checks any
     * Bearer token before the handler runs.
     */
    VERIFIED,
    /**
     * The handler takes only Bearer tokens, and answers a request with no {@code Authorization} header itself (Key
     * Vault's challenge). The gate refuses any other scheme and checks the token.
     */
    BEARER,
    /** Open to anyone, as the same endpoint is in Azure: a web app's own site. The gate asks for nothing. */
    PUBLIC
}
