import {LogOut} from 'lucide-react'
import {useQuery} from '@tanstack/react-query'

interface SignedIn {
    name: string
    objectId: string
}

const AUTH_BASE = `${import.meta.env.BASE_URL}auth`

/** Who the console signed in, from the server; null when the console signs nobody in. */
async function fetchSignedIn(): Promise<SignedIn | null> {
    const res = await fetch(`${AUTH_BASE}/me`, {headers: {accept: 'application/json'}})
    // Without sign-in the path is not an API route, and the app's own page answers it.
    if (!res.ok || !res.headers.get('content-type')?.includes('application/json')) return null
    const body = (await res.json()) as Partial<SignedIn>
    return typeof body.name === 'string' ? {name: body.name, objectId: String(body.objectId ?? '')} : null
}

/**
 * The person a console that signs people in (FLOCI_CONSOLE_SIGNIN) is acting as, and the way to
 * sign out. Renders nothing for a console that does not sign people in.
 */
export function SignedInUser() {
    const {data} = useQuery({queryKey: ['auth', 'me'], queryFn: fetchSignedIn, staleTime: 5 * 60_000})
    if (!data) return null
    return (
        <a
            className="theme-toggle"
            href={`${AUTH_BASE}/logout`}
            title={`Signed in as ${data.name}. Sign out.`}
            aria-label={`Sign out ${data.name}`}
        >
            <LogOut size={14} aria-hidden="true"/>
            <span className="theme-toggle-label">
                <span>
                    <span className="theme-toggle-key">{data.name}</span>
                    <span className="theme-toggle-value">Sign out</span>
                </span>
            </span>
        </a>
    )
}
