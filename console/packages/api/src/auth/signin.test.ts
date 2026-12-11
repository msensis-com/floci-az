import {describe, expect, test} from 'bun:test'
import {Hono} from 'hono'
import {AUDIENCES, currentSession} from './session'
import {SESSION_COOKIE, SignIn, type SignInConfig, signInConfigFromEnv} from './signin'

const CONFIG: SignInConfig = {
    publicUrl: 'https://azure.example.com',
    tokenUrl: 'http://floci-az:4577',
    tenant: 'tenant-1',
    clientId: 'console-client',
    clientSecret: 'console-secret',
    basePath: '/console',
    sessionLifetimeMs: 60_000,
}

function jwt(claims: Record<string, unknown>): string {
    const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
    return `${part({alg: 'RS256'})}.${part(claims)}.sig`
}

/** A token endpoint that redeems one code and refreshes, recording what it was sent. */
function tokenEndpoint(sent: URLSearchParams[]) {
    return (async (_url: string | URL | Request, init?: RequestInit) => {
        const form = new URLSearchParams(String(init?.body))
        sent.push(form)
        if (form.get('grant_type') === 'authorization_code' && form.get('code') === 'good-code') {
            return Response.json({access_token: jwt({oid: 'oid-1', preferred_username: 'kim@example.com'}),
                refresh_token: 'rt-1', expires_in: 3599})
        }
        if (form.get('grant_type') === 'refresh_token' && form.get('refresh_token') === 'rt-1') {
            return Response.json({access_token: `token-for-${form.get('scope')}`, refresh_token: 'rt-2', expires_in: 3599})
        }
        return Response.json({error: 'invalid_grant'}, {status: 400})
    }) as typeof fetch
}

function app(signIn: SignIn): Hono {
    const app = new Hono()
    app.route('/auth', signIn.routes())
    app.use('/api/*', signIn.middleware())
    app.get('/api/health', (c) => c.json({ok: true}))
    app.get('/api/whoami', async (c) => c.json({
        name: currentSession()?.name,
        storage: await signIn.accessToken(AUDIENCES.storage),
    }))
    return app
}

async function signedIn(signIn: SignIn): Promise<string> {
    const login = await app(signIn).request('/auth/login')
    const location = new URL(login.headers.get('location')!)
    const callback = await app(signIn).request(`/auth/callback?code=good-code&state=${location.searchParams.get('state')}`)
    expect(callback.status).toBe(302)
    const cookie = callback.headers.get('set-cookie')!
    expect(cookie).toContain('HttpOnly')
    expect(cookie).toContain('Secure')
    expect(cookie).toContain('Path=/console')
    return cookie.split(';')[0]!
}

describe('console sign-in through Floci-AZ', () => {
    test('login sends the browser to Floci-AZ with PKCE and the console callback', async () => {
        const res = await app(new SignIn(CONFIG, tokenEndpoint([]))).request('/auth/login')
        const location = new URL(res.headers.get('location')!)
        expect(location.origin + location.pathname).toBe('https://azure.example.com/tenant-1/oauth2/v2.0/authorize')
        expect(location.searchParams.get('redirect_uri')).toBe('https://azure.example.com/console/auth/callback')
        expect(location.searchParams.get('client_id')).toBe('console-client')
        expect(location.searchParams.get('code_challenge_method')).toBe('S256')
    })

    test('an API call without a session is refused with where to sign in, health stays open', async () => {
        const signIn = new SignIn(CONFIG, tokenEndpoint([]))
        const res = await app(signIn).request('/api/whoami')
        expect(res.status).toBe(401)
        expect(await res.json()).toEqual({error: 'signin_required', login: '/console/auth/login'})
        expect((await app(signIn).request('/api/health')).status).toBe(200)
    })

    test('the callback redeems the code with the secret, and calls then run as the person', async () => {
        const sent: URLSearchParams[] = []
        const signIn = new SignIn(CONFIG, tokenEndpoint(sent))
        const cookie = await signedIn(signIn)
        expect(sent[0]!.get('client_secret')).toBe('console-secret')
        expect(sent[0]!.get('code_verifier')).toBeTruthy()
        const res = await app(signIn).request('/api/whoami', {headers: {cookie}})
        expect(await res.json()).toEqual({name: 'kim@example.com', storage: 'token-for-https://storage.azure.com/.default offline_access'})
    })

    test('a callback with an unknown state or a refused code signs nobody in', async () => {
        const signIn = new SignIn(CONFIG, tokenEndpoint([]))
        expect((await app(signIn).request('/auth/callback?code=good-code&state=guess')).status).toBe(400)
        const login = new URL((await app(signIn).request('/auth/login')).headers.get('location')!)
        const res = await app(signIn).request(`/auth/callback?code=bad&state=${login.searchParams.get('state')}`)
        expect(res.status).toBe(403)
        expect(res.headers.get('set-cookie')).toBeNull()
    })

    test('logout ends the session and lands on a page that does not sign in again by itself', async () => {
        const signIn = new SignIn(CONFIG, tokenEndpoint([]))
        const cookie = await signedIn(signIn)
        const logout = await app(signIn).request('/auth/logout', {headers: {cookie}})
        expect(logout.headers.get('location')).toBe('/console/auth/signed-out')
        expect(logout.headers.get('set-cookie')).toContain(`${SESSION_COOKIE}=;`)
        expect((await app(signIn).request('/api/whoami', {headers: {cookie}})).status).toBe(401)
        const page = await app(signIn).request('/auth/signed-out')
        expect(await page.text()).toContain('href="/console/auth/login"')
    })

    test('me names the person signed in', async () => {
        const signIn = new SignIn(CONFIG, tokenEndpoint([]))
        const cookie = await signedIn(signIn)
        expect(await (await app(signIn).request('/auth/me', {headers: {cookie}})).json())
            .toEqual({name: 'kim@example.com', objectId: 'oid-1'})
    })

    test('is off unless FLOCI_CONSOLE_SIGNIN=floci-az, and then needs its settings', () => {
        expect(signInConfigFromEnv({})).toBeNull()
        expect(() => signInConfigFromEnv({FLOCI_CONSOLE_SIGNIN: 'floci-az'})).toThrow('FLOCI_CONSOLE_PUBLIC_URL')
    })
})
