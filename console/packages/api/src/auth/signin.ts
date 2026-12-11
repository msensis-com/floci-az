import {Hono, type MiddlewareHandler} from 'hono'
import {deleteCookie, getCookie, setCookie} from 'hono/cookie'
import {createHash, randomBytes} from 'node:crypto'
import {AUDIENCES, type Audience, type ConsoleSession, currentSession, runAs} from './session'

/**
 * Signing people in to the console through Floci-AZ's Entra ID, for a Floci-AZ in access mode
 * (`FLOCI_CONSOLE_SIGNIN=floci-az`). The console is a confidential client of Floci-AZ: the browser
 * goes to Floci-AZ's /authorize, which signs the person in at the organization's tenant; the code
 * comes back here and is redeemed server-side with the client secret. Every API call then runs as
 * that person, with their token, so Floci-AZ applies their roles.
 */
export interface SignInConfig {
    /** The Floci-AZ address the browser reaches, which is also the authority: `https://azure.example.com`. */
    publicUrl: string
    /** The Floci-AZ address this server reaches, for redeeming codes and refreshing tokens. */
    tokenUrl: string
    tenant: string
    clientId: string
    clientSecret: string
    /** The path the console is served under, `/console`, or empty at the root. */
    basePath: string
    /** How long a session lasts; Floci-AZ's own session lifetime ends it sooner if shorter. */
    sessionLifetimeMs: number
}

export const SESSION_COOKIE = 'floci_console_session'
const LOGIN_LIFETIME_MS = 10 * 60 * 1000
/** A token is refreshed this long before it expires, so a request never carries one that lapses in flight. */
const TOKEN_MARGIN_MS = 2 * 60 * 1000

/** Reads the sign-in settings; null when the console does not sign people in. */
export function signInConfigFromEnv(env: NodeJS.ProcessEnv = process.env, basePath = ''): SignInConfig | null {
    if (env.FLOCI_CONSOLE_SIGNIN !== 'floci-az') return null
    const required = ['FLOCI_CONSOLE_PUBLIC_URL', 'FLOCI_CONSOLE_CLIENT_ID', 'FLOCI_CONSOLE_CLIENT_SECRET'] as const
    const missing = required.filter((name) => !env[name]?.trim())
    if (missing.length > 0) {
        throw new Error(`FLOCI_CONSOLE_SIGNIN=floci-az needs ${missing.join(', ')}`)
    }
    const publicUrl = env.FLOCI_CONSOLE_PUBLIC_URL!.trim().replace(/\/+$/, '')
    return {
        publicUrl,
        tokenUrl: (env.FLOCI_AZURE_ENDPOINT ?? publicUrl).trim().replace(/\/+$/, ''),
        tenant: env.FLOCI_AZURE_TENANT_ID?.trim() || 'organizations',
        clientId: env.FLOCI_CONSOLE_CLIENT_ID!.trim(),
        clientSecret: env.FLOCI_CONSOLE_CLIENT_SECRET!.trim(),
        basePath,
        sessionLifetimeMs: 24 * 60 * 60 * 1000,
    }
}

interface PendingLogin {
    verifier: string
    expiresAt: number
}

/** Sessions and logins in progress, in memory: a restart signs everyone out, which is safe. */
export class SignIn {
    private readonly sessions = new Map<string, ConsoleSession>()
    private readonly logins = new Map<string, PendingLogin>()

    constructor(
        private readonly config: SignInConfig,
        private readonly fetchImpl: typeof fetch = globalThis.fetch,
    ) {}

    /** The routes under `/auth`, and the middleware that makes every `/api` call run as its person. */
    routes(): Hono {
        const auth = new Hono()
        auth.get('/login', (c) => {
            this.prune()
            const state = token()
            const verifier = token()
            this.logins.set(state, {verifier, expiresAt: Date.now() + LOGIN_LIFETIME_MS})
            const params = new URLSearchParams({
                client_id: this.config.clientId,
                response_type: 'code',
                redirect_uri: this.redirectUri(),
                response_mode: 'query',
                scope: `${AUDIENCES.arm}/.default openid offline_access`,
                state,
                code_challenge: challenge(verifier),
                code_challenge_method: 'S256',
            })
            return c.redirect(`${this.config.publicUrl}/${this.config.tenant}/oauth2/v2.0/authorize?${params}`)
        })
        auth.get('/callback', async (c) => {
            const state = c.req.query('state') ?? ''
            const login = this.logins.get(state)
            this.logins.delete(state)
            const error = c.req.query('error')
            if (!login || login.expiresAt < Date.now()) {
                return c.text('This sign-in has expired. Open the console again to sign in.', 400)
            }
            if (error) {
                return c.text(`Sign-in failed: ${c.req.query('error_description') ?? error}`, 403)
            }
            const answer = await this.tokenRequest({
                grant_type: 'authorization_code',
                code: c.req.query('code') ?? '',
                redirect_uri: this.redirectUri(),
                code_verifier: login.verifier,
                scope: `${AUDIENCES.arm}/.default openid offline_access`,
            })
            if (!answer.ok || !answer.body.refresh_token || !answer.body.access_token) {
                return c.text(`Sign-in failed: ${answer.body.error_description ?? answer.body.error ?? answer.status}`, 403)
            }
            const claims = decodeClaims(answer.body.access_token)
            const session: ConsoleSession = {
                id: token(),
                name: String(claims.preferred_username ?? claims.upn ?? claims.oid ?? 'unknown'),
                objectId: String(claims.oid ?? ''),
                refreshToken: answer.body.refresh_token,
                accessTokens: new Map([[AUDIENCES.arm, {
                    token: answer.body.access_token,
                    expiresAt: Date.now() + Number(answer.body.expires_in ?? 3599) * 1000,
                }]]),
                expiresAt: Date.now() + this.config.sessionLifetimeMs,
            }
            this.sessions.set(session.id, session)
            setCookie(c, SESSION_COOKIE, session.id, {
                httpOnly: true,
                secure: this.config.publicUrl.startsWith('https://'),
                sameSite: 'Lax',
                path: this.config.basePath || '/',
                maxAge: Math.floor(this.config.sessionLifetimeMs / 1000),
            })
            return c.redirect(`${this.config.basePath}/`)
        })
        auth.get('/logout', (c) => {
            const id = getCookie(c, SESSION_COOKIE)
            if (id) this.sessions.delete(id)
            deleteCookie(c, SESSION_COOKIE, {path: this.config.basePath || '/'})
            // Not the console itself, whose first call would start a new sign-in at once.
            return c.redirect(`${this.config.basePath}/auth/signed-out`)
        })
        auth.get('/signed-out', (c) => c.html(
            '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Signed out</title></head><body>'
            + '<p>You have signed out of the console.</p>'
            + `<p><a href="${this.config.basePath}/auth/login">Sign in again</a>, as the same account or another.</p>`
            + '</body></html>'))
        auth.get('/me', (c) => {
            const session = this.session(getCookie(c, SESSION_COOKIE))
            return session ? c.json({name: session.name, objectId: session.objectId}) : c.json({signedIn: false}, 401)
        })
        return auth
    }

    /**
     * Refuses an `/api` call without a session (the frontend then starts a sign-in), and runs the
     * call as the session's person otherwise. The health route stays open: an emulator polls it.
     */
    middleware(): MiddlewareHandler {
        return async (c, next) => {
            if (c.req.path === '/api/health' || c.req.path.startsWith('/api/health/')) return next()
            const session = this.session(getCookie(c, SESSION_COOKIE))
            if (!session) {
                return c.json({error: 'signin_required', login: `${this.config.basePath}/auth/login`}, 401)
            }
            return runAs(session, () => next())
        }
    }

    /** The current person's access token for `audience`, refreshed when it is about to lapse. */
    async accessToken(audience: Audience): Promise<string | null> {
        const session = currentSession()
        if (!session) return null
        const cached = session.accessTokens.get(audience)
        if (cached && cached.expiresAt - TOKEN_MARGIN_MS > Date.now()) return cached.token
        const answer = await this.tokenRequest({
            grant_type: 'refresh_token',
            refresh_token: session.refreshToken,
            scope: `${audience}/.default offline_access`,
        })
        if (!answer.ok || !answer.body.access_token) {
            // The session ended at Floci-AZ (its own lifetime, or a reset): sign in again.
            this.sessions.delete(session.id)
            return null
        }
        if (answer.body.refresh_token) session.refreshToken = answer.body.refresh_token
        session.accessTokens.set(audience, {
            token: answer.body.access_token,
            expiresAt: Date.now() + Number(answer.body.expires_in ?? 3599) * 1000,
        })
        return answer.body.access_token
    }

    private session(id: string | undefined): ConsoleSession | undefined {
        if (!id) return undefined
        const session = this.sessions.get(id)
        if (session && session.expiresAt < Date.now()) {
            this.sessions.delete(id)
            return undefined
        }
        return session
    }

    private redirectUri(): string {
        return `${this.config.publicUrl}${this.config.basePath}/auth/callback`
    }

    private async tokenRequest(form: Record<string, string>): Promise<{ok: boolean; status: number; body: TokenAnswer}> {
        const body = new URLSearchParams({...form, client_id: this.config.clientId, client_secret: this.config.clientSecret})
        const res = await this.fetchImpl(`${this.config.tokenUrl}/${this.config.tenant}/oauth2/v2.0/token`, {
            method: 'POST',
            headers: {'content-type': 'application/x-www-form-urlencoded'},
            body,
        })
        let parsed: TokenAnswer = {}
        try {
            parsed = await res.json() as TokenAnswer
        } catch {
            parsed = {error: `HTTP ${res.status}`}
        }
        return {ok: res.ok, status: res.status, body: parsed}
    }

    private prune(): void {
        const now = Date.now()
        for (const [state, login] of this.logins) if (login.expiresAt < now) this.logins.delete(state)
        for (const [id, session] of this.sessions) if (session.expiresAt < now) this.sessions.delete(id)
    }
}

interface TokenAnswer {
    access_token?: string
    refresh_token?: string
    expires_in?: number | string
    error?: string
    error_description?: string
}

function token(): string {
    return randomBytes(32).toString('base64url')
}

function challenge(verifier: string): string {
    return createHash('sha256').update(verifier).digest('base64url')
}

/** The claims of a token Floci-AZ just issued to this server; read for the person's name only. */
function decodeClaims(jwt: string): Record<string, unknown> {
    try {
        return JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<string, unknown>
    } catch {
        return {}
    }
}

let active: SignIn | null = null

/** The sign-in the server runs with, for the runtime clients to take tokens from; null when off. */
export function activeSignIn(): SignIn | null {
    return active
}

export function setActiveSignIn(signIn: SignIn | null): void {
    active = signIn
}
