import {AsyncLocalStorage} from 'node:async_hooks'

/**
 * A person signed in to the console through Floci-AZ's Entra ID (`FLOCI_CONSOLE_SIGNIN=floci-az`).
 * Their refresh token stays on the server, in memory; the browser holds only an opaque
 * session id in an HttpOnly cookie. Access tokens are fetched per audience and cached.
 */
export interface ConsoleSession {
    readonly id: string
    readonly name: string
    readonly objectId: string
    refreshToken: string
    readonly accessTokens: Map<string, {token: string; expiresAt: number}>
    readonly expiresAt: number
}

/** The audiences Floci-AZ checks, as the Azure services themselves do. */
export const AUDIENCES = {
    arm: 'https://management.azure.com',
    storage: 'https://storage.azure.com',
    vault: 'https://vault.azure.net',
    graph: 'https://graph.microsoft.com',
} as const

export type Audience = (typeof AUDIENCES)[keyof typeof AUDIENCES]

const current = new AsyncLocalStorage<ConsoleSession>()

/** Runs `work` as `session`, so the runtime clients it reaches call Floci-AZ as that person. */
export function runAs<T>(session: ConsoleSession, work: () => T): T {
    return current.run(session, work)
}

/** The person the current request is made for, when the console signs people in. */
export function currentSession(): ConsoleSession | undefined {
    return current.getStore()
}

/**
 * The audience a Floci-AZ path is served for: ARM at `/subscriptions`, `/providers` and
 * `/tenants`; Graph at `/v1.0`; Key Vault for `{vault}-keyvault`; storage for an account's
 * blob, queue, table and Data Lake paths. Any other data plane (Cosmos DB, Functions, App
 * Configuration, ...) gets the ARM token: Floci-AZ in access mode serves the ones that check
 * no caller to admins only, and needs a token it issued to tell who is asking.
 */
export function audienceForPath(path: string): Audience {
    const first = path.replace(/^\/+/, '').split(/[/?]/)[0] ?? ''
    if (first === 'subscriptions' || first === 'providers' || first === 'tenants') return AUDIENCES.arm
    if (first === 'v1.0') return AUDIENCES.graph
    if (first.endsWith('-keyvault')) return AUDIENCES.vault
    if (!first.includes('-') || /-(queue|table|dfs)$/.test(first)) return AUDIENCES.storage
    return AUDIENCES.arm
}
