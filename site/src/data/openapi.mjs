import path from 'node:path';

// Docker builds pass the spec in through the "openapi" named context.
export const openApiSpecPath = path.resolve(process.env.OPENAPI_SPEC_PATH ?? '../openapi/o2router-public.yaml');
