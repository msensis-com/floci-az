/**
 * Serving the console under a path prefix, such as `/console` behind a reverse proxy that
 * shares one host with the emulator (`BASE_PATH`). The prefix is stripped once, here, so the
 * app's routes, its path checks and its static files stay as they are at the root.
 */

/** `BASE_PATH` as `/console`: one leading slash, no trailing one; empty when unset. */
export function basePathFromEnv(value: string | undefined = process.env.BASE_PATH): string {
    const trimmed = (value ?? '').trim().replace(/^\/+|\/+$/g, '')
    return trimmed ? `/${trimmed}` : ''
}

type Fetch<S> = (request: Request, server?: S) => Response | Promise<Response>

/**
 * Hands `fetch` the request with `basePath` taken off its path. The bare prefix redirects to
 * the prefix with a trailing slash, so relative asset URLs resolve under it. A path without the
 * prefix is served as it is: a proxy that routes on the prefix may strip it before forwarding
 * (NetBird does), and the console answers the same either way.
 */
export function withBasePath<S>(fetch: Fetch<S>, basePath: string): Fetch<S> {
    if (!basePath) return fetch
    return (request, server) => {
        const url = new URL(request.url)
        if (url.pathname === basePath) {
            return new Response(null, {status: 308, headers: {location: `${basePath}/${url.search}`}})
        }
        if (!url.pathname.startsWith(`${basePath}/`)) {
            return fetch(request, server)
        }
        url.pathname = url.pathname.slice(basePath.length)
        return fetch(new Request(url, request), server)
    }
}
