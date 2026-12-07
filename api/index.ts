import { createApiApp } from '../server/app.ts';

// Vercel Serverless Function entrypoint.
// vercel.json rewrites /api/* to this function; Express handles the route matching.
const app = createApiApp();

export default app;
