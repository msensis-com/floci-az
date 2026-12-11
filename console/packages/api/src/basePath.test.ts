import {describe, expect, test} from 'bun:test'
import {basePathFromEnv, withBasePath} from './basePath'

describe('basePath', () => {
    test('normalizes BASE_PATH to one leading slash and no trailing one', () => {
        expect(basePathFromEnv('console/')).toBe('/console')
        expect(basePathFromEnv('/console')).toBe('/console')
        expect(basePathFromEnv('')).toBe('')
        expect(basePathFromEnv(undefined)).toBe('')
    })

    test('hands the app the path without the prefix', async () => {
        const seen: string[] = []
        const fetch = withBasePath((request: Request) => {
            seen.push(new URL(request.url).pathname + new URL(request.url).search)
            return new Response('ok')
        }, '/console')
        await fetch(new Request('http://host/console/api/health?x=1'))
        await fetch(new Request('http://host/console/'))
        expect(seen).toEqual(['/api/health?x=1', '/'])
    })

    test('redirects the bare prefix and refuses paths outside it', async () => {
        const fetch = withBasePath(() => new Response('ok'), '/console')
        const bare = await fetch(new Request('http://host/console'))
        expect(bare.status).toBe(308)
        expect(bare.headers.get('location')).toBe('/console/')
        expect((await fetch(new Request('http://host/consoleother'))).status).toBe(404)
        expect((await fetch(new Request('http://host/api/health'))).status).toBe(404)
    })

    test('serves at the root when no prefix is set', async () => {
        const fetch = withBasePath(() => new Response('ok'), '')
        expect((await fetch(new Request('http://host/api/health'))).status).toBe(200)
    })
})
