import { copyFile, mkdir } from 'node:fs/promises';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import starlightOpenAPI, { openAPISidebarGroups } from 'starlight-openapi';
import { openApiSpecPath } from './src/data/openapi.mjs';
import { notices } from './scripts/notices.mjs';

export default defineConfig({
  output: 'static',
  devToolbar: { enabled: false },
  // The API reference moved from grouped pages to one page per operation.
  redirects: {
    '/docs/api/openai-compatible': '/docs/api/operations/tags/inference/',
    '/docs/api/anthropic-compatible': '/docs/api/operations/tags/anthropic/',
    '/docs/api/audio-and-images': '/docs/api/operations/tags/audio/',
    '/docs/api/mcp-and-health': '/docs/api/operations/tags/mcp/',
    '/docs/api/schemas': '/docs/api/',
  },
  build: {
    inlineStylesheets: 'never',
  },
  vite: {
    build: {
      assetsInlineLimit: 0,
    },
  },
  integrations: [
    {
      name: 'distribution-notices',
      hooks: {
        async 'astro:build:done'({ dir }) {
          await mkdir(new URL('notices/', dir), { recursive: true });
          for (const [file, source] of Object.entries(notices)) {
            await copyFile(source, new URL(file, dir));
          }
        },
      },
    },
    starlight({
      title: 'O2 Router',
      description: 'Documentation for O2 Router, the sovereign AI gateway for critical systems.',
      pagefind: true,
      components: { PageTitle: './src/components/DocTitle.astro' },
      plugins: [
        starlightOpenAPI([
          {
            base: 'docs/api',
            schema: openApiSpecPath,
            sidebar: { label: 'API Reference', collapsed: false, operations: { badges: true, labels: 'path' } },
            // Every operation carries a curated curl in x-codeSamples; generated examples guess at field values.
            snippets: { operation: false, requestBody: false, response: false },
          },
        ]),
        // Marketing pages and the generated API reference are not Starlight entries.
        // lychee checks their links and fragments in the built site.
        starlightLinksValidator({ exclude: ['/contact/', '/pricing/', '/docs/api/', '/docs/api/operations/**'] }),
      ],
      favicon: '/favicon.svg',
      logo: {
        dark: './src/assets/logo-nav-dark.svg',
        light: './src/assets/logo-nav-light.svg',
        replacesTitle: true,
      },
      // One dark chamber theme in both docs themes, matching the marketing chambers.
      expressiveCode: {
        themes: ['github-dark-default'],
        useStarlightDarkModeSwitch: false,
        useStarlightUiThemeColors: false,
        styleOverrides: {
          borderRadius: '10px',
          borderWidth: '1px',
          borderColor: 'var(--ec-frame-border)',
          codeBackground: '#111314',
          codeForeground: '#e6e8ea',
          codeFontFamily: 'var(--font-mono)',
          codeFontSize: '0.84375rem',
          codeLineHeight: '1.6',
          codePaddingBlock: '1rem',
          codePaddingInline: '1.25rem',
          uiFontFamily: 'var(--font-sans)',
          frames: {
            editorBackground: '#111314',
            editorTabBarBackground: '#1a1d1f',
            editorTabBarBorderBottomColor: '#2a2e31',
            editorActiveTabBackground: '#1a1d1f',
            editorActiveTabForeground: '#a9afb6',
            editorActiveTabIndicatorTopColor: 'transparent',
            editorActiveTabIndicatorBottomColor: 'transparent',
            terminalBackground: '#111314',
            terminalTitlebarBackground: '#1a1d1f',
            terminalTitlebarBorderBottomColor: '#2a2e31',
            terminalTitlebarForeground: '#a9afb6',
            terminalTitlebarDotsOpacity: '0',
            frameBoxShadowCssValue: 'none',
            inlineButtonBorder: '#2a2e31',
            inlineButtonForeground: '#a9afb6',
            tooltipSuccessBackground: '#1a1d1f',
            tooltipSuccessForeground: '#e6e8ea',
          },
          textMarkers: {
            markBackground: 'rgb(117 201 168 / 0.10)',
            markBorderColor: 'transparent',
          },
        },
      },
      customCss: ['./src/styles/tokens.css', './src/styles/starlight-theme.css'],
      sidebar: [
        {
          label: 'Start Here',
          items: [
            { label: 'Overview', slug: 'docs' },
            { label: 'Quickstart', slug: 'docs/quickstart' },
            { label: 'API Guide', slug: 'docs/guides/using-the-api' },
            { slug: 'docs/guides/model-catalog' },
            { slug: 'docs/operations/release-notice' },
          ],
        },
        {
          label: 'Build with the API',
          items: [
            { label: 'Streaming and Usage', slug: 'docs/guides/streaming' },
            { label: 'Tools and Structured Output', slug: 'docs/guides/tools-and-structured-output' },
            { label: 'Embeddings and Rerank', slug: 'docs/guides/embeddings-and-rerank' },
            { label: 'Coding Agents (Zero Telemetry)', slug: 'docs/guides/coding-agents' },
            { label: 'Configure a Plugin in Go', slug: 'docs/guides/configure-with-go' },
            { label: 'Build a Go Plugin (plugin)', slug: 'docs/guides/extend-with-go' },
          ],
        },
        { label: 'Plugin Recipes', collapsed: true, items: [{ autogenerate: { directory: 'docs/plugins' } }] },
        { label: 'Gateway and Dashboard Settings', collapsed: true, items: [{ autogenerate: { directory: 'docs/settings' } }] },
        {
          label: 'Operate and Deploy',
          items: [
            { label: 'Configuration', slug: 'docs/configuration' },
            { label: 'Architecture', slug: 'docs/architecture' },
            { label: 'Zero Data Retention and Operations', slug: 'docs/operations/zero-data-retention' },
            { slug: 'docs/operations/troubleshoot-a-request' },
            { label: 'Deploy on Kubernetes (Helm)', slug: 'docs/guides/kubernetes' },
          ],
        },
        ...openAPISidebarGroups,
      ],
    }),
  ],
});
