import "dotenv/config";
import { createApiApp, createBunFetch } from "./app";
import { basePathFromEnv, withBasePath } from "./basePath";
import { SignIn, setActiveSignIn, signInConfigFromEnv } from "./auth/signin";
import { loadEmulatorManifest } from "./service/emulatorManifest";

// Console Contract v2: the emulator's defaults, when it publishes a manifest.
// Capped by the fetch timeout, and retried in the background if it is not up yet.
await loadEmulatorManifest();

// Served under BASE_PATH (such as /console behind a proxy that shares the emulator's host), and
// signing people in through Floci-AZ when FLOCI_CONSOLE_SIGNIN=floci-az.
const basePath = basePathFromEnv();
const signInConfig = signInConfigFromEnv(process.env, basePath);
setActiveSignIn(signInConfig ? new SignIn(signInConfig) : null);

const port = Number(process.env.PORT ?? 4501);
export default { port, fetch: withBasePath(createBunFetch(createApiApp()), basePath) };
