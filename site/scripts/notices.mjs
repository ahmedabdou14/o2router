import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

export const notices = {
  LICENSE: new URL('../../LICENSE', import.meta.url),
  'notices/archivo-OFL.txt': require.resolve('@fontsource-variable/archivo/LICENSE'),
  'notices/fragment-mono-OFL.txt': require.resolve('@fontsource/fragment-mono/LICENSE'),
};
